//! upstream transport benchmark and profiler.
//!
//! run with `cargo run --release --example bench_transports -p bulwark`.

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bulwark_config::BlockingMode;
use bulwark_engine::block::BlockSettings;
use bulwark_engine::cache::{CacheSettings, DnsCache};
use bulwark_engine::clients::ClientMatcher;
use bulwark_engine::querylog::{QueryLog, QueryLogSettings};
use bulwark_engine::stats::{Stats, StatsSettings};
use bulwark_engine::{Engine, EngineState};
use bulwark_filter::engine::FilterEngine;
use bulwark_filter::list::Compiler;
use bulwark_wire::query::ReplyTransport;

use mocks::{build_pool, env_usize, generate_certs, query, report, spawn_mock, TRANSPORTS};

mod mocks;

fn local() -> IpAddr {
	IpAddr::V4(Ipv4Addr::LOCALHOST)
}

const ADGUARD_URL: &str = "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt";
const OISD_URL: &str = "https://big.oisd.nl/";

fn data_dir() -> PathBuf {
	if let Ok(d) = std::env::var("BENCH_DATA_DIR") {
		return PathBuf::from(d);
	}
	let base = std::env::var("CARGO_MANIFEST_DIR")
		.map(|m| PathBuf::from(m).join(".."))
		.unwrap_or_else(|_| PathBuf::from("."));
	base.join("target").join("bench-data")
}

async fn fetch_list(url: &str, name: &str) -> Option<String> {
	let dir = data_dir();
	let _ = std::fs::create_dir_all(&dir);
	let path = dir.join(name);
	if let Ok(text) = std::fs::read_to_string(&path) {
		if !text.is_empty() {
			return Some(text);
		}
	}
	eprintln!("  downloading {name} from {url} ...");
	let resp = reqwest::Client::builder()
		.timeout(Duration::from_secs(60))
		.build()
		.ok()?
		.get(url)
		.send()
		.await
		.ok()?;
	let text = resp.text().await.ok()?;
	let _ = std::fs::write(&path, &text);
	Some(text)
}

async fn build_filter() -> FilterEngine {
	let mut compiler = Compiler::new();
	let mut got_real = false;
	if let Some(text) = fetch_list(ADGUARD_URL, "adguard_sdns.txt").await {
		let s = compiler.add_list(1, "AdGuard SDNS Filter", &text);
		println!("  AdGuard SDNS Filter: {} rules", s.rules);
		got_real = true;
	}
	if let Some(text) = fetch_list(OISD_URL, "oisd_big.txt").await {
		let s = compiler.add_list(2, "OISD Big", &text);
		println!("  OISD Big: {} rules", s.rules);
		got_real = true;
	}
	if !got_real {
		eprintln!("  network unavailable — using synthetic fallback list");
		let mut text = String::new();
		for i in 0..150_000 {
			text.push_str(&format!("||ads{i}.example{}.com^\n", i % 997));
		}
		compiler.add_list(1, "synthetic", &text);
	}
	let t0 = Instant::now();
	let (engine, _stats) = compiler.build();
	println!("  compiled {} rules in {:?}", engine.len(), t0.elapsed());
	engine
}

async fn measure_transport(name: &str, spec: &str, n: usize, concurrency: usize) {
	println!("\n-- {name}  ({spec}) --");
	let pool = build_pool(spec);
	let t = Instant::now();
	match pool.resolve(&query("cold-start.bench.example")).await {
		Ok(_) => println!(
			"    {:<26} {:>8.1}µs",
			"handshake (first query)",
			t.elapsed().as_nanos() as f64 / 1000.0
		),
		Err(e) => {
			println!("    FAILED: {e}");
			return;
		}
	}
	let mut ns = Vec::with_capacity(n);
	for i in 0..n {
		let q = query(&format!(
			"w{i}-{}.warm.bench.example",
			rand::random::<u32>()
		));
		let t = Instant::now();
		if pool.resolve(&q).await.is_ok() {
			ns.push(t.elapsed().as_nanos() as u64);
		}
	}
	report("warm (sequential)", ns);
	let idx = Arc::new(AtomicUsize::new(0));
	let lat = Arc::new(parking_lot::Mutex::new(Vec::<u64>::with_capacity(n)));
	let t0 = Instant::now();
	let mut workers = Vec::new();
	for _ in 0..concurrency {
		let pool = pool.clone();
		let idx = idx.clone();
		let lat = lat.clone();
		workers.push(tokio::spawn(async move {
			let mut local_lat = Vec::new();
			loop {
				let i = idx.fetch_add(1, Ordering::Relaxed);
				if i >= n {
					break;
				}
				let q = query(&format!(
					"c{i}-{}.conc.bench.example",
					rand::random::<u32>()
				));
				let t = Instant::now();
				if pool.resolve(&q).await.is_ok() {
					local_lat.push(t.elapsed().as_nanos() as u64);
				}
			}
			lat.lock().extend(local_lat);
		}));
	}
	for w in workers {
		let _ = w.await;
	}
	let elapsed = t0.elapsed();
	let lat = Arc::try_unwrap(lat).unwrap().into_inner();
	let qps = lat.len() as f64 / elapsed.as_secs_f64();
	println!(
		"    {:<26} {:>8.0} q/s  (concurrency={concurrency})",
		"throughput", qps
	);
	report("concurrent latency", lat);
}
async fn whole_chain(name: &str, spec: &str, filter: Arc<FilterEngine>, n: usize) {
	let pool = build_pool(spec);
	let state = EngineState {
		filter,
		pool,
		clients: Arc::new(ClientMatcher::default()),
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
		Arc::new(DnsCache::new(CacheSettings {
			capacity: 100_000,
			max_ttl: 3600,
			..Default::default()
		})),
		Arc::new(QueryLog::in_memory(QueryLogSettings::default())),
		Arc::new(Stats::new(StatsSettings {
			retention_days: 24,
			..Default::default()
		})),
	);
	for _ in 0..(n / 10).max(1) {
		let q = query(&format!("warm-{}.chain.example", rand::random::<u32>()));
		let _ = engine
			.handle(&q.to_query(), local(), ReplyTransport::Udp)
			.await;
	}
	let mut ns = Vec::with_capacity(n);
	for i in 0..n {
		let q = query(&format!("u{i}-{}.chain.example", rand::random::<u32>()));
		let q = q.to_query();
		let t = Instant::now();
		let _ = engine.handle(&q, local(), ReplyTransport::Udp).await;
		ns.push(t.elapsed().as_nanos() as u64);
	}
	report(&format!("whole-chain [{name}]"), ns);
}

#[tokio::main]
async fn main() {
	let n = env_usize("BENCH_N", 5_000);
	let concurrency = env_usize("BENCH_CONCURRENCY", 64);
	let delay = Duration::from_micros(env_usize("BENCH_UPSTREAM_DELAY_US", 0) as u64);
	let only: Option<Vec<String>> = std::env::var("BENCH_TRANSPORTS")
		.ok()
		.map(|s| s.split(',').map(|t| t.trim().to_lowercase()).collect());
	let want = |name: &str| only.as_ref().is_none_or(|v| v.iter().any(|t| t == name));
	if std::env::var("RUST_LOG").is_ok() {
		tracing_subscriber::fmt()
			.with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
			.init();
	}

	println!("== Bulwark per-transport benchmark ==");
	println!("  queries/measurement={n}  concurrency={concurrency}  upstream_delay={delay:?}");
	let certs = generate_certs();
	bulwark_upstream::tlsconf::test_roots::add_trust_root(certs.ca_der.clone());

	println!("\n== Loading filter lists ==");
	let filter = Arc::new(build_filter().await);
	let mut transports = Vec::new();
	for name in TRANSPORTS.into_iter().filter(|name| want(name)) {
		if let Some(spec) = spawn_mock(name, delay, &certs).await {
			transports.push((name, spec));
		}
	}

	println!("\n== Per-transport: handshake / warm / throughput ==");
	for (name, spec) in &transports {
		measure_transport(name, spec, n, concurrency).await;
	}

	println!("\n== Whole-chain through the engine (filter + cache + upstream) ==");
	for (name, spec) in &transports {
		whole_chain(name, spec, filter.clone(), n).await;
	}

	println!("\n== done ==");
}
