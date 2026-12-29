//! transport idle-footprint and burst-latency probe.
//!
//! run with `cargo run --release --example transport_footprint -p bulwark`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use mocks::{build_pool, env_usize, generate_certs, query, report, spawn_mock, TRANSPORTS};

mod mocks;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn rss_bytes() -> u64 {
	let Ok(statm) = std::fs::read_to_string("/proc/self/statm") else {
		return 0;
	};
	let resident_pages: u64 = statm
		.split_whitespace()
		.nth(1)
		.and_then(|s| s.parse().ok())
		.unwrap_or(0);
	resident_pages * 4096
}

fn kib(bytes: u64) -> String {
	format!("{:.0} KiB", bytes as f64 / 1024.0)
}
fn mark(label: &str, prev: &mut u64) {
	let now = rss_bytes();
	let delta = now as i64 - *prev as i64;
	let sign = if delta >= 0 { "+" } else { "-" };
	println!(
		"  RSS {label:<28} {:>10}   (Δ {sign}{})",
		kib(now),
		kib(delta.unsigned_abs())
	);
	*prev = now;
}

#[tokio::main]
async fn main() {
	let transport = std::env::var("FOOT_TRANSPORT").unwrap_or_else(|_| "udp".into());
	let burst = env_usize("FOOT_BURST", 50);
	let idle_secs = env_usize("FOOT_IDLE_SECS", 5) as u64;
	let delay = Duration::from_micros(env_usize("FOOT_DELAY_US", 0) as u64);

	println!("== transport footprint probe ==");
	println!(
		"  transport={transport}  burst={burst}  idle={idle_secs}s  upstream_delay={delay:?}\n"
	);

	let mut rss = rss_bytes();
	mark("baseline", &mut rss);

	let certs = generate_certs();
	bulwark_upstream::tlsconf::test_roots::add_trust_root(certs.ca_der.clone());
	let Some(spec) = spawn_mock(&transport, delay, &certs).await else {
		eprintln!(
			"unknown FOOT_TRANSPORT={transport} (use: {})",
			TRANSPORTS.join(" | ")
		);
		return;
	};
	mark("mock upstream up", &mut rss);

	let pool = build_pool(&spec);
	mark("pool built (not yet dialed)", &mut rss);
	let t = Instant::now();
	let cold = pool.resolve(&query("cold-start.probe.example")).await;
	if cold.is_err() {
		eprintln!(
			"  cold resolve FAILED ({:?}) — are loopback sockets allowed here?",
			cold.err()
		);
		return;
	}
	println!(
		"  cold first-miss latency        {:>7.1}µs  (incl. connection dial)",
		t.elapsed().as_nanos() as f64 / 1000.0
	);
	mark("after first miss (dialed)", &mut rss);
	let idx = Arc::new(AtomicUsize::new(0));
	let lat = Arc::new(parking_lot::Mutex::new(Vec::<u64>::with_capacity(burst)));
	let t0 = Instant::now();
	let mut workers = Vec::new();
	for _ in 0..burst.min(16) {
		let pool = pool.clone();
		let idx = idx.clone();
		let lat = lat.clone();
		workers.push(tokio::spawn(async move {
			loop {
				let i = idx.fetch_add(1, Ordering::Relaxed);
				if i >= burst {
					break;
				}
				let q = query(&format!(
					"b{i}-{}.burst.probe.example",
					rand::random::<u32>()
				));
				let t = Instant::now();
				if pool.resolve(&q).await.is_ok() {
					lat.lock().push(t.elapsed().as_nanos() as u64);
				}
			}
		}));
	}
	for w in workers {
		let _ = w.await;
	}
	let burst_elapsed = t0.elapsed();
	let lat = Arc::try_unwrap(lat).unwrap().into_inner();
	println!("  burst of {burst} misses in {burst_elapsed:?}");
	report("burst per-miss latency", lat);
	mark("after burst", &mut rss);
	println!("\n  idling {idle_secs}s with zero traffic ...");
	tokio::time::sleep(Duration::from_secs(idle_secs)).await;
	mark("after idle (retained)", &mut rss);

	println!(
		"\n  Read the (Δ) on 'after first miss' as the per-upstream cost the\n  \
         {transport} transport allocates on first use, and the 'after idle' line\n  \
         as how much of it stays resident at rest. Both include the mock's side."
	);
	println!("\n== done ==");
}
