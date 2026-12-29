//! whole-request benchmark: from an encoded query to an encoded reply, without client sockets.
//!
//! run with `cargo run --release --example bench_request -p bulwark`. `BENCH_N` sets the queries per
//! scenario, and `BENCH_LISTS` takes comma-separated filter-list files to use instead of a synthetic
//! list.

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bulwark_config::{BlockingMode, ClientConfig};
use bulwark_engine::block::BlockSettings;
use bulwark_engine::cache::{CacheSettings, DnsCache};
use bulwark_engine::clients::ClientMatcher;
use bulwark_engine::querylog::{QueryLog, QueryLogSettings};
use bulwark_engine::stats::{Stats, StatsSettings};
use bulwark_engine::{Engine, EngineState};
use bulwark_filter::engine::FilterEngine;
use bulwark_filter::list::Compiler;
use bulwark_upstream::pool::{PoolEntry, PoolSettings, UpstreamPool};
use bulwark_wire::consts::{RCODE_NOERROR, TYPE_A};
use bulwark_wire::message::Message;
use bulwark_wire::query::{KeyFlags, QueryKey, ReplyTransport};
use bulwark_wire::response::Synthesized;
use tokio::net::UdpSocket;

const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 7));

/// answers every query with two addresses.
async fn mock_upstream() -> SocketAddr {
	let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
	let addr = sock.local_addr().unwrap();
	tokio::spawn(async move {
		let mut buf = [0; 4096];
		while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
			let query = Message::parse(&buf[..n]).unwrap();
			let key = QueryKey::new(query.question(), KeyFlags::default());
			let mut response = Synthesized::new(&key, RCODE_NOERROR)
				.answer(TYPE_A, 300, &[192, 0, 2, 1])
				.answer(TYPE_A, 300, &[192, 0, 2, 2])
				.finish()
				.bytes()
				.to_vec();
			response[..2].copy_from_slice(&buf[..2]);
			let _ = sock.send_to(&response, peer).await;
		}
	});
	addr
}

fn build_filter() -> FilterEngine {
	let mut compiler = Compiler::new();
	compiler.add_list(0, "custom", "||blocked.test^");
	let texts: Vec<String> = match std::env::var("BENCH_LISTS") {
		Ok(paths) => paths
			.split(',')
			.map(|p| std::fs::read_to_string(p).expect("readable list"))
			.collect(),
		Err(_) => vec![(0..150_000)
			.map(|i| format!("||ads{i}.example{}.com^\n", i % 997))
			.collect()],
	};
	let started = Instant::now();
	for (id, text) in (1..).zip(&texts) {
		compiler.add_list(id, "bench", text);
	}
	let (engine, _) = compiler.build();
	println!("compiled {} rules in {:?}", engine.len(), started.elapsed());
	engine
}

/// builds an engine whose query log is kept in memory.
fn build_engine(filter: Arc<FilterEngine>, upstream: SocketAddr, observed: bool) -> Arc<Engine> {
	let entry = PoolEntry {
		spec: format!("udp://{upstream}"),
		name: None,
	};
	let clients = [ClientConfig {
		id: "lan".into(),
		name: "lan".into(),
		ids: vec!["192.168.1.0/24".into()],
		tags: vec!["trusted".into()],
		filtering_enabled: true,
	}];
	let state = EngineState {
		filter,
		pool: Arc::new(UpstreamPool::build(&[entry], PoolSettings::default()).unwrap()),
		clients: Arc::new(ClientMatcher::build(&clients)),
		filtering_enabled: true,
		blocking: BlockSettings {
			mode: BlockingMode::NxDomain,
			v4: Ipv4Addr::UNSPECIFIED,
			v6: std::net::Ipv6Addr::UNSPECIFIED,
			ttl: 10,
		},
	};
	let engine = Engine::new(
		state,
		Arc::new(DnsCache::new(CacheSettings::default())),
		Arc::new(QueryLog::in_memory(QueryLogSettings {
			enabled: observed,
			..Default::default()
		})),
		Arc::new(Stats::new(StatsSettings {
			enabled: observed,
			..Default::default()
		})),
	);
	let writer = engine.clone();
	tokio::spawn(async move {
		loop {
			writer.log().wait_for_batch(Duration::from_secs(1)).await;
			writer.log().flush().unwrap();
		}
	});
	engine
}

async fn scenario(engine: &Engine, label: &str, names: impl Iterator<Item = String>) {
	let queries: Vec<Vec<u8>> = names
		.map(|n| QueryKey::for_name(&n, TYPE_A).unwrap().to_query())
		.collect();
	let mut ns = Vec::with_capacity(queries.len());
	for query in &queries {
		let started = Instant::now();
		let reply = engine.handle(query, CLIENT, ReplyTransport::Udp).await;
		ns.push(started.elapsed().as_nanos());
		assert!(reply.is_some());
	}
	ns.sort_unstable();
	let mean = ns.iter().sum::<u128>() / ns.len() as u128;
	let at = |percent: usize| ns[ns.len() * percent / 100];
	println!(
		"{label:<28} mean={mean:>6} ns  p50={:>6}  p90={:>6}  p99={:>6}",
		at(50),
		at(90),
		at(99)
	);
}

#[tokio::main]
async fn main() {
	let n: usize = std::env::var("BENCH_N")
		.ok()
		.and_then(|v| v.parse().ok())
		.unwrap_or(50_000);
	let upstream = mock_upstream().await;
	let filter = Arc::new(build_filter());

	for (suffix, observed) in [("", true), (" (no log, stats)", false)] {
		let engine = build_engine(filter.clone(), upstream, observed);
		let hot = |i: usize| format!("host{}.example.org", i % 500);
		scenario(&engine, "warm-up", (0..500).map(hot)).await;
		scenario(&engine, &format!("cached{suffix}"), (0..n).map(hot)).await;
		let blocked = (0..n).map(|i| format!("x{i}.blocked.test"));
		scenario(&engine, &format!("blocked{suffix}"), blocked).await;
		let missed = (0..n / 5).map(|i| format!("miss{i}.example.net"));
		scenario(&engine, &format!("forwarded{suffix}"), missed).await;
	}
}
