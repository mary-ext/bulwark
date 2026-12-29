//! stats-subsystem retained-heap probe.
//!
//! run with `cargo run --release --example statsprobe -p bulwark-engine [DISTINCT] [LEGACY_CAP]`.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::Duration;

use bulwark_engine::clients::ClientMatcher;
use bulwark_engine::querylog::{QueryAction, QueryLogEntry};
use bulwark_engine::stats::{Stats, StatsSettings};
use bulwark_wire::consts::{RCODE_NOERROR, TYPE_A};
use bulwark_wire::query::QueryKey;
use bulwark_wire::response::Synthesized;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn allocated() -> usize {
	use tikv_jemalloc_ctl::{epoch, stats};
	epoch::advance().unwrap();
	stats::allocated::read().unwrap()
}

fn entry(client: u32, action: QueryAction) -> QueryLogEntry {
	let key = QueryKey::for_name("example.com", TYPE_A).unwrap();
	QueryLogEntry {
		time_ms: 0,
		client_ip: Some(Ipv4Addr::from((10 << 24) | client).into()),
		action,
		allowlisted: false,
		response: Synthesized::new(&key, RCODE_NOERROR).finish(),
		elapsed: Duration::from_millis(1),
	}
}

fn main() {
	let mut args = std::env::args().skip(1);
	let distinct: u32 = args.next().and_then(|s| s.parse().ok()).unwrap_or(200_000);
	let legacy_cap: usize = args.next().and_then(|s| s.parse().ok()).unwrap_or(50_000);
	let base = allocated();
	let stats = Stats::new(StatsSettings::default());
	for i in 0..distinct {
		let domain = format!("name{i}.example.com");
		let action = if i % 5 == 0 {
			QueryAction::Blocked {
				rule: "||ads^".into(),
				list_id: 0,
			}
		} else {
			QueryAction::Forwarded {
				upstream: "1.1.1.1".into(),
			}
		};
		stats.record(&domain, &entry(i & 0xff_ffff, action), Some(1.0));
	}
	let new_retained = allocated().saturating_sub(base);
	let snap = stats.snapshot(20, &ClientMatcher::default());
	std::hint::black_box(&snap);
	let base2 = allocated();
	let mut resolved: HashMap<String, u64> = HashMap::new();
	let mut blocked: HashMap<String, u64> = HashMap::new();
	for i in 0..legacy_cap {
		resolved.insert(format!("name{i}.example.com."), 1);
		blocked.insert(format!("blk{i}.example.com."), 1);
	}
	let legacy_retained = allocated().saturating_sub(base2);
	std::hint::black_box((&resolved, &blocked));

	let mb = |b: usize| b as f64 / (1024.0 * 1024.0);
	println!("statsprobe (jemalloc retained heap)");
	println!("  stream:            {distinct} distinct domains + clients");
	println!(
		"  NEW bounded stats: {:>8.2} MiB  (top_resolved={}, top_clients={})",
		mb(new_retained),
		snap.top_resolved_domains.len(),
		snap.top_clients.len(),
	);
	println!(
		"  OLD domain maps:   {:>8.2} MiB  (2 × {legacy_cap} distinct keys)",
		mb(legacy_retained),
	);
	if new_retained > 0 {
		println!(
			"  domain-map ratio:  {:>8.1}×  smaller (new total vs old two domain maps alone)",
			legacy_retained as f64 / new_retained as f64,
		);
	}
}
