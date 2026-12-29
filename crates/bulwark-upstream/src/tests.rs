//! integration tests against an in-process mock UDP DNS server. no real network
//! access is required.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bulwark_wire::consts::{RCODE_NOERROR, RCODE_REFUSED, RCODE_SERVFAIL, TYPE_A, TYPE_AAAA};
use bulwark_wire::query::QueryKey;
use hickory_proto::op::{Message as Reference, MessageType, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, Record};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::pool::{PoolEntry, PoolSettings, UpstreamPool, UpstreamStat, PATIENCE};

struct Mock {
	addr: SocketAddr,
	received: Arc<AtomicU64>,
}

impl Mock {
	fn received(&self) -> u64 {
		self.received.load(Ordering::SeqCst)
	}

	fn spec(&self) -> String {
		format!("udp://{}", self.addr)
	}
}

#[derive(Clone, Copy)]
enum Behaviour {
	/// answers after a delay in milliseconds.
	Answer(u64),
	Code(ResponseCode),
	Silent,
	/// answers only the queries after the first ones.
	SilentUntil(u64),
	/// ignores names starting with "stuck".
	SilentIfStuck,
	Truncate,
	RejectEdns,
}

fn respond(query: &[u8]) -> Reference {
	let mut resp = Reference::from_vec(query).unwrap();
	resp.metadata.message_type = MessageType::Response;
	resp.metadata.recursion_available = true;
	resp
}

fn answer(query: &[u8]) -> Vec<u8> {
	let mut resp = respond(query);
	let name = resp.queries[0].name().clone();
	let address = RData::A(A(Ipv4Addr::new(1, 2, 3, 4)));
	resp.answers.push(Record::from_rdata(name, 60, address));
	resp.to_vec().unwrap()
}

/// answers one query from a TCP client.
async fn answer_tcp(stream: &mut TcpStream) {
	let len = stream.read_u16().await.unwrap();
	let mut query = vec![0; len.into()];
	stream.read_exact(&mut query).await.unwrap();
	let response = answer(&query);
	let len = u16::try_from(response.len()).unwrap().to_be_bytes();
	stream
		.write_all(&[&len, response.as_slice()].concat())
		.await
		.unwrap();
}

async fn spawn_mock(behaviour: Behaviour) -> Mock {
	let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
	let addr = sock.local_addr().unwrap();
	let received = Arc::new(AtomicU64::new(0));
	let counter = received.clone();
	tokio::spawn(async move {
		let mut buf = [0u8; 4096];
		while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
			let seen = counter.fetch_add(1, Ordering::SeqCst) + 1;
			let query = &buf[..n];
			let (delay, response) = match behaviour {
				Behaviour::Silent => continue,
				Behaviour::SilentUntil(count) if seen <= count => continue,
				Behaviour::SilentUntil(_) => (0, answer(query)),
				Behaviour::SilentIfStuck if query[13..].starts_with(b"stuck") => continue,
				Behaviour::SilentIfStuck => (0, answer(query)),
				Behaviour::Answer(delay) => (delay, answer(query)),
				Behaviour::Code(rcode) => {
					let mut resp = respond(query);
					resp.metadata.response_code = rcode;
					(0, resp.to_vec().unwrap())
				}
				Behaviour::RejectEdns if respond(query).edns.is_none() => (0, answer(query)),
				Behaviour::RejectEdns => {
					let mut resp = respond(query);
					resp.edns = None;
					resp.metadata.response_code = ResponseCode::FormErr;
					(0, resp.to_vec().unwrap())
				}
				Behaviour::Truncate => {
					let mut resp = respond(query);
					resp.metadata.truncation = true;
					(0, resp.to_vec().unwrap())
				}
			};
			let sock = sock.clone();
			tokio::spawn(async move {
				tokio::time::sleep(Duration::from_millis(delay)).await;
				let _ = sock.send_to(&response, peer).await;
			});
		}
	});
	Mock { addr, received }
}

fn key(name: &str) -> QueryKey {
	QueryKey::for_name(name, TYPE_A).unwrap()
}

const TIMEOUT: Duration = Duration::from_millis(400);

fn pool_with_timeout(mocks: &[&Mock], query_timeout: Duration) -> UpstreamPool {
	let entries: Vec<PoolEntry> = mocks
		.iter()
		.map(|m| PoolEntry {
			spec: m.spec(),
			name: None,
		})
		.collect();
	let settings = PoolSettings {
		query_timeout,
		..Default::default()
	};
	UpstreamPool::build(&entries, settings).unwrap()
}

fn pool_of(mocks: &[&Mock]) -> UpstreamPool {
	pool_with_timeout(mocks, TIMEOUT)
}

fn stat_for(pool: &UpstreamPool, mock: &Mock) -> UpstreamStat {
	let mut stats = pool.stats().into_iter();
	stats
		.find(|s| s.spec.contains(&mock.addr.to_string()))
		.unwrap()
}

/// asks `count` distinct questions one after another.
async fn resolve_many(pool: &UpstreamPool, prefix: &str, count: usize) {
	for i in 0..count {
		pool.resolve(&key(&format!("{prefix}{i}.test")))
			.await
			.unwrap();
	}
}

#[tokio::test]
async fn resolves_and_normalizes() {
	let mock = spawn_mock(Behaviour::Answer(0)).await;
	let pool = pool_of(&[&mock]);

	let resolved = pool.resolve(&key("example.com")).await.unwrap();

	let message = resolved.response.message();
	assert_eq!(message.question(), key("example.com").question());
	assert_eq!(message.answers().next().unwrap().data, [1, 2, 3, 4]);
	assert_eq!(*resolved.upstream, *mock.spec());
	assert_eq!(mock.received(), 1);
	let stat = stat_for(&pool, &mock);
	assert!(stat.up && stat.avg_rtt_ms.is_some());
}

#[tokio::test]
async fn single_flight_coalesces_identical_queries() {
	let mock = spawn_mock(Behaviour::Answer(150)).await;
	let pool = pool_of(&[&mock]);
	let (same, other) = (
		key("dedup.test"),
		QueryKey::for_name("dedup.test", TYPE_AAAA).unwrap(),
	);

	let results = futures::future::join_all((0..16).map(|_| pool.resolve(&same))).await;
	assert!(results.iter().all(|r| r.is_ok()));
	assert_eq!(mock.received(), 1);

	pool.resolve(&other).await.unwrap();
	pool.resolve(&same).await.unwrap();
	assert_eq!(mock.received(), 3, "only concurrent queries are joined");
}

#[tokio::test]
async fn silent_upstream_is_backed_up_early_and_taken_out() {
	let silent = spawn_mock(Behaviour::Silent).await;
	let good = spawn_mock(Behaviour::Answer(0)).await;
	let pool = pool_with_timeout(&[&silent, &good], Duration::from_secs(5));

	let start = Instant::now();
	let resolved = pool.resolve(&key("a.test")).await.unwrap();
	assert_eq!(*resolved.upstream, *good.spec());
	assert!(
		start.elapsed() < Duration::from_secs(2),
		"well before the query timeout"
	);
	assert!(!stat_for(&pool, &silent).up);
	assert_eq!(stat_for(&pool, &silent).total_failures, 1);

	let before = silent.received();
	resolve_many(&pool, "b", 3).await;
	assert_eq!(silent.received(), before, "a down upstream gets no queries");
}

#[tokio::test]
async fn slow_answer_beats_a_slower_backup() {
	let slow = spawn_mock(Behaviour::Answer(1200)).await;
	let slower = spawn_mock(Behaviour::Answer(600)).await;
	let pool = pool_with_timeout(&[&slow, &slower], Duration::from_secs(5));

	let resolved = pool.resolve(&key("a.test")).await.unwrap();

	assert_eq!(
		*resolved.upstream,
		*slow.spec(),
		"the first attempt stays in the race"
	);
	assert_eq!(slower.received(), 1);
	assert!(stat_for(&pool, &slow).up && stat_for(&pool, &slower).up);
}

#[tokio::test]
async fn upstreams_asked_after_the_winner_are_not_blamed() {
	let a = spawn_mock(Behaviour::Answer(2500)).await;
	let b = spawn_mock(Behaviour::Answer(2500)).await;
	let c = spawn_mock(Behaviour::Answer(2500)).await;
	let pool = pool_with_timeout(&[&a, &b, &c], Duration::from_secs(5));
	pool.resolve(&key("slow.test")).await.unwrap();
	assert!(pool.stats().iter().all(|s| s.up));
}

#[tokio::test]
async fn unanswerable_name_leaves_every_upstream_in_rotation() {
	let a = spawn_mock(Behaviour::SilentUntil(1)).await;
	let b = spawn_mock(Behaviour::SilentUntil(1)).await;
	let pool = pool_of(&[&a, &b]);
	assert!(pool.resolve(&key("lame.test")).await.is_err());
	assert_eq!((a.received(), b.received()), (1, 1));
	assert!(stat_for(&pool, &a).up && stat_for(&pool, &b).up);
	assert_eq!(stat_for(&pool, &a).total_failures, 1);
	pool.resolve(&key("good.test")).await.unwrap();
}

#[tokio::test]
async fn a_name_that_only_one_upstream_is_stuck_on_does_not_take_it_down() {
	let leader = spawn_mock(Behaviour::SilentIfStuck).await;
	let backup = spawn_mock(Behaviour::Answer(50)).await;
	let pool = pool_with_timeout(&[&leader, &backup], Duration::from_secs(5));
	// long enough to end the trial of the backup.
	resolve_many(&pool, "warm", 20).await;

	let others = async {
		tokio::time::sleep(PATIENCE / 2).await;
		resolve_many(&pool, "fine", 10).await;
	};
	let stuck = key("stuck.test");
	let (resolved, ()) = tokio::join!(pool.resolve(&stuck), others);

	assert_eq!(*resolved.unwrap().upstream, *backup.spec());
	let stat = stat_for(&pool, &leader);
	assert!(stat.up);
	assert_eq!(stat.total_failures, 1);
}

#[tokio::test]
async fn learns_the_fastest_upstream_from_live_queries() {
	let slow = spawn_mock(Behaviour::Answer(60)).await;
	let fast = spawn_mock(Behaviour::Answer(0)).await;
	let pool = pool_of(&[&slow, &fast]);

	resolve_many(&pool, "learn", 30).await;
	let before = slow.received();
	resolve_many(&pool, "settled", 20).await;

	assert_eq!(slow.received(), before);
	assert!(stat_for(&pool, &fast).avg_rtt_ms < stat_for(&pool, &slow).avg_rtt_ms);
}

#[tokio::test]
async fn fails_over_past_error_responses_without_marking_down() {
	for rcode in [ResponseCode::ServFail, ResponseCode::Refused] {
		let failing = spawn_mock(Behaviour::Code(rcode)).await;
		let good = spawn_mock(Behaviour::Answer(50)).await;
		let pool = pool_of(&[&failing, &good]);

		for name in ["a.test", "b.test"] {
			let start = Instant::now();
			let resolved = pool.resolve(&key(name)).await.unwrap();
			assert_eq!(*resolved.upstream, *good.spec());
			assert!(start.elapsed() < TIMEOUT, "errors need no patience");
		}

		let stat = stat_for(&pool, &failing);
		assert!(stat.up, "{rcode} may be specific to the query");
		assert!(stat.total_failures >= 1);
		assert!(stat.avg_rtt_ms.is_none(), "errors are not latency samples");
	}
}

#[tokio::test]
async fn returns_the_error_response_if_nothing_better_comes() {
	let servfail = spawn_mock(Behaviour::Code(ResponseCode::ServFail)).await;
	let refused = spawn_mock(Behaviour::Code(ResponseCode::Refused)).await;
	let pool = pool_of(&[&servfail, &refused]);
	let resolved = pool.resolve(&key("a.test")).await.unwrap();
	let rcode = resolved.response.message().rcode();
	assert!([RCODE_SERVFAIL, RCODE_REFUSED].contains(&rcode));
	assert_ne!(rcode, RCODE_NOERROR);
}

/// an address where nothing listens, so that queries fail at once.
async fn unreachable() -> Mock {
	let addr = UdpSocket::bind("127.0.0.1:0")
		.await
		.unwrap()
		.local_addr()
		.unwrap();
	Mock {
		addr,
		received: Arc::default(),
	}
}

#[tokio::test]
async fn all_down_tries_only_one_upstream() {
	let (a, b) = (unreachable().await, unreachable().await);
	let pool = pool_of(&[&a, &b]);
	let failures = || {
		let stats = pool.stats();
		assert!(stats.iter().all(|s| !s.up));
		stats.iter().map(|s| s.total_failures).sum::<u64>()
	};
	assert!(pool.resolve(&key("a.test")).await.is_err());
	assert_eq!(failures(), 2);
	assert!(pool.resolve(&key("b.test")).await.is_err());
	assert_eq!(failures(), 3);
}

#[tokio::test]
async fn retries_without_edns_after_formerr() {
	let old = spawn_mock(Behaviour::RejectEdns).await;
	let pool = pool_of(&[&old]);
	let resolved = pool.resolve(&key("a.test")).await.unwrap();
	assert_eq!(resolved.response.message().answers().count(), 1);
}

#[tokio::test]
async fn tcp_servers_may_close_after_one_response() {
	let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let spec = format!("tcp://{}", listener.local_addr().unwrap());
	tokio::spawn(async move {
		while let Ok((mut stream, _)) = listener.accept().await {
			tokio::spawn(async move { answer_tcp(&mut stream).await });
		}
	});
	let entry = PoolEntry { spec, name: None };
	let pool = UpstreamPool::build(&[entry], PoolSettings::default()).unwrap();
	let keys: Vec<QueryKey> = (0..8).map(|i| key(&format!("t{i}.test"))).collect();
	let results = futures::future::join_all(keys.iter().map(|k| pool.resolve(k))).await;
	assert!(results.iter().all(|r| r.is_ok()));
}

#[tokio::test]
async fn empty_pool_errors() {
	assert!(pool_of(&[]).resolve(&key("a.test")).await.is_err());
}

#[tokio::test]
async fn recovery_probe_brings_an_upstream_back() {
	let flaky = spawn_mock(Behaviour::SilentUntil(1)).await;
	let good = spawn_mock(Behaviour::Answer(0)).await;
	let pool = pool_of(&[&flaky, &good]);
	pool.resolve(&key("a.test")).await.unwrap();
	assert!(!stat_for(&pool, &flaky).up);

	tokio::time::sleep(Duration::from_secs(7)).await;
	assert_eq!(flaky.received(), 1, "no probes on an idle network");
	pool.resolve(&key("b.test")).await.unwrap();
	let start = Instant::now();
	while !stat_for(&pool, &flaky).up {
		assert!(
			start.elapsed() < Duration::from_secs(1),
			"probed as soon as there is a query"
		);
		tokio::time::sleep(Duration::from_millis(5)).await;
	}
	assert_eq!(
		stat_for(&pool, &flaky).total_queries,
		1,
		"probes are not live queries"
	);
}

#[tokio::test]
async fn recovery_stops_with_its_pool() {
	let silent = spawn_mock(Behaviour::Silent).await;
	let good = spawn_mock(Behaviour::Answer(0)).await;
	let pool = pool_of(&[&silent, &good]);
	pool.resolve(&key("a.test")).await.unwrap();
	assert!(!stat_for(&pool, &silent).up);
	pool.resolve(&key("b.test")).await.unwrap();
	let before = silent.received();
	drop(pool);
	tokio::time::sleep(Duration::from_secs(7)).await;
	assert_eq!(silent.received(), before);
}

#[tokio::test]
async fn reload_carries_health_by_endpoint() {
	let mock = spawn_mock(Behaviour::Answer(0)).await;
	let old = pool_of(&[&mock]);
	old.resolve(&key("a.test")).await.unwrap();

	let added = spawn_mock(Behaviour::Answer(0)).await;
	let entry = |spec: String| PoolEntry { spec, name: None };
	// without the `udp://` scheme.
	let entries = [entry(mock.addr.to_string()), entry(added.spec())];
	let new = UpstreamPool::build(&entries, PoolSettings::default()).unwrap();
	new.adopt_health_from(&old);

	assert_eq!(stat_for(&new, &mock).total_queries, 1);
	assert!(stat_for(&new, &mock).avg_rtt_ms.is_some());
	assert_eq!(stat_for(&new, &added).total_queries, 0);
}

#[tokio::test]
async fn truncated_udp_response_is_fetched_over_tcp() {
	let mock = spawn_mock(Behaviour::Truncate).await;
	let listener = TcpListener::bind(mock.addr).await.unwrap();
	tokio::spawn(async move {
		let (mut stream, _) = listener.accept().await.unwrap();
		answer_tcp(&mut stream).await;
	});
	let pool = pool_of(&[&mock]);
	let resolved = pool.resolve(&key("big.test")).await.unwrap();
	assert_eq!(resolved.response.message().answers().count(), 1);
}

async fn live_resolve(spec: &str) {
	let entry = PoolEntry {
		spec: spec.into(),
		name: None,
	};
	let pool = UpstreamPool::build(&[entry], PoolSettings::default()).unwrap();
	for name in ["example.com", "example.org"] {
		let resolved = pool
			.resolve(&key(name))
			.await
			.unwrap_or_else(|e| panic!("{spec} failed: {e}"));
		let message = resolved.response.message();
		assert!(message.answers().any(|r| r.rtype == TYPE_A), "{spec}");
		println!("{spec}: {:.1} ms", resolved.rtt_ms);
	}
}

#[tokio::test]
#[ignore = "needs network access"]
async fn live_udp() {
	live_resolve("1.1.1.1").await;
}

#[tokio::test]
#[ignore = "needs network access"]
async fn live_tcp() {
	live_resolve("tcp://1.1.1.1").await;
}

#[tokio::test]
#[ignore = "needs network access"]
async fn live_dot() {
	live_resolve("tls://1.1.1.1").await;
}

#[tokio::test]
#[ignore = "needs network access"]
async fn live_doh() {
	live_resolve("https://cloudflare-dns.com/dns-query").await;
}

#[tokio::test]
#[ignore = "needs network access"]
async fn live_doh3() {
	live_resolve("h3://cloudflare-dns.com/dns-query").await;
}

#[tokio::test]
#[ignore = "needs network access"]
async fn live_doq() {
	live_resolve("quic://dns.adguard-dns.com").await;
}
