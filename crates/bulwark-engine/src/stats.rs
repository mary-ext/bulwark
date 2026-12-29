//! query statistics and persistence.

use std::collections::HashMap;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::cache::CacheCounters;
use crate::clients::ClientMatcher;
use crate::querylog::{QueryAction, QueryLogEntry};

/// maximum distinct keys retained by each top-N estimator. counts are off by at most the total divided
/// by half of this.
const TOPK_KEYS: usize = 1_024;

/// latency histogram bucket upper-bounds in milliseconds (last bucket = +inf).
const LATENCY_BUCKETS_MS: &[f64] = &[1.0, 2.0, 5.0, 10.0, 20.0, 50.0, 100.0, 200.0, 500.0, 1000.0];

fn hist_index(ms: f64) -> usize {
	LATENCY_BUCKETS_MS
		.iter()
		.position(|&b| ms <= b)
		.unwrap_or(LATENCY_BUCKETS_MS.len())
}

// #region counters

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Bucket {
	/// Unix epoch hour (seconds / 3600).
	hour: i64,
	total: u64,
	blocked: u64,
	cached: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct StatsInner {
	total: u64,
	blocked: u64,
	cached: u64,
	rewritten: u64,
	errors: u64,

	/// whole-query latency histogram excluding errors.
	#[serde(default)]
	proc_time_hist: Vec<u64>,

	// Space-Saving bounds untrusted key cardinality.
	#[serde(default)]
	resolved_domains: HeavyHitters,
	blocked_domains: HeavyHitters,
	clients: HeavyHitters,
	// upstream maps share exact keys.
	upstreams: HashMap<String, u64>,
	upstream_rtt_sum: HashMap<String, f64>,
	upstream_rtt_count: HashMap<String, u64>,
	/// per-upstream latency histograms.
	#[serde(default)]
	upstream_latency_hist: HashMap<String, Vec<u64>>,

	#[serde(default)]
	series: Vec<Bucket>,

	// cache counters are stored here only for persistence.
	#[serde(default)]
	cache_hits: u64,
	#[serde(default)]
	cache_misses: u64,
	#[serde(default)]
	cache_stale_hits: u64,
	#[serde(default)]
	cache_refreshes: u64,
	#[serde(default)]
	cache_refresh_failures: u64,
}

/// counts `key` in `map`, ignoring new keys once `map` holds [`TOPK_KEYS`] of them.
fn bump(map: &mut HashMap<String, u64>, key: &str) {
	if let Some(v) = map.get_mut(key) {
		*v += 1;
	} else if map.len() < TOPK_KEYS {
		map.insert(key.to_string(), 1);
	}
}

/// bounded frequency estimator. like Space-Saving, it lets new keys start from the count of evicted
/// ones, so that late but frequent keys can still climb. it evicts half of its keys at a time, which
/// keeps the cost per key constant.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(from = "HashMap<String, u64>", into = "HashMap<String, u64>")]
struct HeavyHitters {
	counts: HashMap<String, u64>,
	/// highest count evicted so far.
	floor: u64,
}

impl From<HashMap<String, u64>> for HeavyHitters {
	fn from(counts: HashMap<String, u64>) -> Self {
		Self { counts, floor: 0 }
	}
}

impl From<HeavyHitters> for HashMap<String, u64> {
	fn from(keys: HeavyHitters) -> Self {
		keys.counts
	}
}

impl HeavyHitters {
	/// counts `key`, holding the live key set at `cap`.
	fn bump(&mut self, key: &str, cap: usize) {
		if let Some(v) = self.counts.get_mut(key) {
			*v += 1;
			return;
		}
		if self.counts.len() >= cap {
			self.evict_down_to(cap / 2);
		}
		self.counts.insert(key.to_string(), self.floor + 1);
	}

	/// evicts the least frequent keys, keeping at most `target`.
	fn evict_down_to(&mut self, target: usize) {
		let mut counts: Vec<u64> = self.counts.values().copied().collect();
		if counts.len() <= target {
			return;
		}
		let (_, floor, _) = counts.select_nth_unstable_by(target, |a, b| b.cmp(a));
		self.floor = *floor;
		self.counts.retain(|_, count| *count > self.floor);
	}
}

// #endregion

// #region settings

/// collection settings for [`Stats`].
#[derive(Debug, Clone, Copy)]
pub struct StatsSettings {
	/// whether queries are counted.
	pub enabled: bool,
	/// omits per-client counters.
	pub anonymize: bool,
	/// days of hourly history to keep; treated as at least one.
	pub retention_days: u32,
}

impl StatsSettings {
	fn max_buckets(&self) -> usize {
		(self.retention_days.max(1) * 24) as usize
	}
}

impl Default for StatsSettings {
	fn default() -> Self {
		Self {
			enabled: true,
			anonymize: false,
			retention_days: 30,
		}
	}
}

// #endregion

// #region stats

struct State {
	data: StatsInner,
	settings: StatsSettings,
}

/// aggregated statistics.
pub struct Stats {
	state: Mutex<State>,
}

/// drops hourly buckets beyond the retention window, oldest first.
fn trim_series(series: Vec<Bucket>, settings: &StatsSettings) -> Vec<Bucket> {
	let excess = series.len().saturating_sub(settings.max_buckets());
	series.into_iter().skip(excess).collect()
}

impl Stats {
	/// creates empty statistics.
	pub fn new(settings: StatsSettings) -> Self {
		Self {
			state: Mutex::new(State {
				data: StatsInner::default(),
				settings,
			}),
		}
	}

	/// applies new settings at runtime, dropping history beyond the retention window.
	pub fn reconfigure(&self, settings: StatsSettings) {
		let mut state = self.state.lock();
		state.data.series = trim_series(std::mem::take(&mut state.data.series), &settings);
		state.settings = settings;
	}

	/// whether queries are counted.
	pub fn is_enabled(&self) -> bool {
		self.state.lock().settings.enabled
	}

	/// records a completed query for `domain`, with the round-trip time of the upstream if one was asked.
	pub fn record(&self, domain: &str, entry: &QueryLogEntry, upstream_rtt_ms: Option<f64>) {
		let mut state = self.state.lock();
		let settings = state.settings;
		if !settings.enabled {
			return;
		}
		let s = &mut state.data;

		let blocked = matches!(entry.action, QueryAction::Blocked { .. });
		let elapsed_ms = entry.elapsed.as_secs_f64() * 1000.0;
		let up_ms = upstream_rtt_ms.unwrap_or(elapsed_ms);
		let up_idx = hist_index(up_ms);
		let hour = entry.time_ms / 1000 / 3600;

		s.total += 1;

		match entry.action {
			QueryAction::Cached => s.cached += 1,
			QueryAction::Rewritten { .. } => s.rewritten += 1,
			QueryAction::Error => s.errors += 1,
			_ => {}
		}
		if blocked {
			s.blocked += 1;
		}

		// errors have a separate signal and do not skew latency.
		if !matches!(entry.action, QueryAction::Error) {
			if s.proc_time_hist.is_empty() {
				s.proc_time_hist = vec![0; LATENCY_BUCKETS_MS.len() + 1];
			}
			s.proc_time_hist[hist_index(elapsed_ms)] += 1;
		}

		if blocked {
			s.blocked_domains.bump(domain, TOPK_KEYS);
		} else {
			s.resolved_domains.bump(domain, TOPK_KEYS);
		}
		if let Some(client) = entry.client_ip.filter(|_| !settings.anonymize) {
			s.clients.bump(&client.to_string(), TOPK_KEYS);
		}
		if let QueryAction::Forwarded { upstream } = &entry.action {
			let up = &**upstream;
			bump(&mut s.upstreams, up);
			match s.upstream_rtt_sum.get_mut(up) {
				Some(v) => *v += up_ms,
				None => {
					s.upstream_rtt_sum.insert(up.to_string(), up_ms);
				}
			}
			match s.upstream_rtt_count.get_mut(up) {
				Some(v) => *v += 1,
				None => {
					s.upstream_rtt_count.insert(up.to_string(), 1);
				}
			}
			match s.upstream_latency_hist.get_mut(up) {
				Some(h) => h[up_idx] += 1,
				None => {
					let mut h = vec![0; LATENCY_BUCKETS_MS.len() + 1];
					h[up_idx] += 1;
					s.upstream_latency_hist.insert(up.to_string(), h);
				}
			}
		}

		match s.series.last_mut() {
			Some(b) if b.hour == hour => {
				b.total += 1;
				if blocked {
					b.blocked += 1;
				}
				if matches!(entry.action, QueryAction::Cached) {
					b.cached += 1;
				}
			}
			_ => {
				s.series.push(Bucket {
					hour,
					total: 1,
					blocked: u64::from(blocked),
					cached: u64::from(matches!(entry.action, QueryAction::Cached)),
				});
				s.series = trim_series(std::mem::take(&mut s.series), &settings);
			}
		}
	}

	/// resets all statistics.
	pub fn reset(&self) {
		self.state.lock().data = StatsInner::default();
	}

	/// builds an API snapshot with current client names.
	pub fn snapshot(&self, top_n: usize, clients: &ClientMatcher) -> StatsSummary {
		let s = self.state.lock().data.clone();
		let proc_total: u64 = s.proc_time_hist.iter().sum();
		let p95_proc = quantile(&s.proc_time_hist, proc_total, 0.95);
		let upstream_rtt = s
			.upstream_rtt_count
			.iter()
			.map(|(k, &c)| {
				let sum = s.upstream_rtt_sum.get(k).copied().unwrap_or(0.0);
				(k.clone(), if c > 0 { sum / c as f64 } else { 0.0 })
			})
			.collect();
		let upstream_latency_pct = s
			.upstream_latency_hist
			.iter()
			.map(|(k, hist)| (k.clone(), percentiles(hist)))
			.collect();

		StatsSummary {
			total: s.total,
			blocked: s.blocked,
			cached: s.cached,
			rewritten: s.rewritten,
			errors: s.errors,
			block_rate: if s.total > 0 {
				s.blocked as f64 / s.total as f64
			} else {
				0.0
			},
			p95_processing_ms: p95_proc,
			top_resolved_domains: top_n_of(&s.resolved_domains.counts, top_n),
			top_blocked_domains: top_n_of(&s.blocked_domains.counts, top_n),
			top_clients: top_clients_resolved(&s.clients.counts, clients, top_n),
			top_upstreams: top_n_of(&s.upstreams, top_n),
			upstream_avg_rtt_ms: upstream_rtt,
			upstream_latency_pct,
			series: s
				.series
				.iter()
				.map(|b| SeriesPoint {
					hour: b.hour,
					total: b.total,
					blocked: b.blocked,
					cached: b.cached,
				})
				.collect(),
		}
	}

	/// serializes statistics and cache counters.
	pub fn export(&self, cache: CacheCounters) -> String {
		let mut data = self.state.lock().data.clone();
		data.cache_hits = cache.hits;
		data.cache_misses = cache.misses;
		data.cache_stale_hits = cache.stale_hits;
		data.cache_refreshes = cache.refreshes;
		data.cache_refresh_failures = cache.refresh_failures;
		serde_json::to_string(&data).unwrap_or_default()
	}

	/// restores statistics and returns persisted cache counters.
	pub fn import(&self, json: &str) -> CacheCounters {
		let Ok(mut loaded) = serde_json::from_str::<StatsInner>(json) else {
			return CacheCounters::default();
		};
		let cache = CacheCounters {
			hits: loaded.cache_hits,
			misses: loaded.cache_misses,
			stale_hits: loaded.cache_stale_hits,
			refreshes: loaded.cache_refreshes,
			refresh_failures: loaded.cache_refresh_failures,
		};
		for keys in [
			&mut loaded.resolved_domains,
			&mut loaded.blocked_domains,
			&mut loaded.clients,
		] {
			keys.evict_down_to(TOPK_KEYS);
		}
		self.state.lock().data = loaded;
		cache
	}
}

// #endregion

// #region aggregation

/// inclusive lower / exclusive upper bound (ms) of histogram bucket `i`. the
/// final bucket is unbounded above (`+inf`).
fn bucket_bounds(i: usize) -> (f64, f64) {
	let lower = if i == 0 {
		0.0
	} else {
		LATENCY_BUCKETS_MS[i - 1]
	};
	let upper = LATENCY_BUCKETS_MS.get(i).copied().unwrap_or(f64::INFINITY);
	(lower, upper)
}

/// approximates a histogram quantile by bucket interpolation.
fn quantile(hist: &[u64], total: u64, q: f64) -> f64 {
	if total == 0 {
		return 0.0;
	}
	let target = q * total as f64;
	let mut cum = 0u64;
	for (i, &c) in hist.iter().enumerate() {
		if c == 0 {
			continue;
		}
		if (cum + c) as f64 >= target {
			let (lower, upper) = bucket_bounds(i);
			if !upper.is_finite() {
				return lower;
			}
			let within = (target - cum as f64) / c as f64;
			return lower + (upper - lower) * within;
		}
		cum += c;
	}
	*LATENCY_BUCKETS_MS.last().unwrap()
}

fn percentiles(hist: &[u64]) -> LatencyPercentiles {
	let total: u64 = hist.iter().sum();
	LatencyPercentiles {
		p50: quantile(hist, total, 0.50),
		p90: quantile(hist, total, 0.90),
		p99: quantile(hist, total, 0.99),
	}
}

fn top_n_of(map: &HashMap<String, u64>, n: usize) -> Vec<TopEntry> {
	let mut v: Vec<TopEntry> = map
		.iter()
		.map(|(k, &count)| TopEntry {
			name: k.clone(),
			count,
		})
		.collect();
	v.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
	v.truncate(n);
	v
}

/// resolves stored IP counts to current client names.
fn top_clients_resolved(
	counts: &HashMap<String, u64>,
	clients: &ClientMatcher,
	n: usize,
) -> Vec<TopEntry> {
	let mut by_label: HashMap<&str, u64> = HashMap::with_capacity(counts.len());
	for (ip, &count) in counts {
		let label = clients.name_for_str(ip).unwrap_or(ip.as_str());
		*by_label.entry(label).or_insert(0) += count;
	}
	let mut v: Vec<TopEntry> = by_label
		.into_iter()
		.map(|(name, count)| TopEntry {
			name: name.to_string(),
			count,
		})
		.collect();
	v.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
	v.truncate(n);
	v
}

// #endregion

// #region summary

/// a name + count pair for top-N lists.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopEntry {
	/// domain, client, or upstream name.
	pub name: String,
	/// number of queries.
	pub count: u64,
}

/// a point in the hourly time series.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeriesPoint {
	/// Unix epoch hour (seconds / 3600).
	pub hour: i64,
	/// queries in this hour.
	pub total: u64,
	/// blocked queries in this hour.
	pub blocked: u64,
	/// queries served from cache in this hour.
	pub cached: u64,
}

/// a snapshot of statistics for the API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatsSummary {
	/// all recorded queries.
	pub total: u64,
	/// queries blocked by a rule.
	pub blocked: u64,
	/// queries served from cache.
	pub cached: u64,
	/// queries rewritten by a rule.
	pub rewritten: u64,
	/// queries answered with an error.
	pub errors: u64,
	/// blocked share of all queries, from 0 to 1.
	pub block_rate: f64,
	/// p95 of successful-query processing latency (ms). excludes errored queries
	/// and ignores the top 5% tail, so transient upstream failures don't skew it.
	pub p95_processing_ms: f64,
	/// most-resolved (non-blocked) query names.
	pub top_resolved_domains: Vec<TopEntry>,
	/// most-blocked query names.
	pub top_blocked_domains: Vec<TopEntry>,
	/// clients with the most queries.
	pub top_clients: Vec<TopEntry>,
	/// upstreams with the most forwarded queries.
	pub top_upstreams: Vec<TopEntry>,
	/// mean response time by upstream, in milliseconds.
	pub upstream_avg_rtt_ms: HashMap<String, f64>,
	/// response-time percentiles by upstream.
	pub upstream_latency_pct: HashMap<String, LatencyPercentiles>,
	/// hourly counts, oldest first.
	pub series: Vec<SeriesPoint>,
}

/// approximate latency percentiles (milliseconds) derived from a bucketed
/// histogram. accuracy is bounded by the histogram bucket widths.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencyPercentiles {
	/// median.
	pub p50: f64,
	/// 90th percentile.
	pub p90: f64,
	/// 99th percentile.
	pub p99: f64,
}

// #endregion

#[cfg(test)]
mod tests {
	use std::net::IpAddr;
	use std::time::Duration;

	use bulwark_wire::consts::{RCODE_NOERROR, TYPE_A};
	use bulwark_wire::query::QueryKey;
	use bulwark_wire::response::Synthesized;

	use super::*;

	fn entry(action: QueryAction, ms: f64) -> QueryLogEntry {
		let key = QueryKey::for_name("x.com", TYPE_A).unwrap();
		QueryLogEntry {
			time_ms: 1_700_000_000_000,
			client_ip: Some(IpAddr::from([10, 0, 0, 1])),
			action,
			allowlisted: false,
			response: Synthesized::new(&key, RCODE_NOERROR).finish(),
			elapsed: Duration::from_secs_f64(ms / 1000.0),
		}
	}

	fn blocked() -> QueryAction {
		QueryAction::Blocked {
			rule: "||ads^".into(),
			list_id: 0,
		}
	}

	fn forwarded(up: &str) -> QueryAction {
		QueryAction::Forwarded {
			upstream: up.into(),
		}
	}

	#[test]
	fn counts_and_top_n() {
		let s = Stats::new(StatsSettings::default());
		s.record("ads.com", &entry(blocked(), 0.5), None);
		s.record("ads.com", &entry(blocked(), 0.5), None);
		s.record("good.com", &entry(forwarded("1.1.1.1"), 12.0), Some(12.0));
		s.record("good.com", &entry(QueryAction::Cached, 0.1), None);

		let snap = s.snapshot(10, &ClientMatcher::default());
		assert_eq!(snap.total, 4);
		assert_eq!(snap.blocked, 2);
		assert_eq!(snap.cached, 1);
		assert_eq!(snap.top_resolved_domains[0].name, "good.com");
		assert_eq!(snap.top_resolved_domains[0].count, 2);
		assert!(snap
			.top_resolved_domains
			.iter()
			.all(|t| t.name != "ads.com"));
		assert_eq!(snap.top_blocked_domains[0].count, 2);
		assert!(snap.upstream_avg_rtt_ms.contains_key("1.1.1.1"));
	}

	fn entry_ip(ip: &str, action: QueryAction) -> QueryLogEntry {
		QueryLogEntry {
			client_ip: Some(ip.parse().unwrap()),
			..entry(action, 1.0)
		}
	}

	#[test]
	fn top_clients_resolve_names_retroactively() {
		use bulwark_config::ClientConfig;

		let s = Stats::new(StatsSettings::default());
		s.record("x.com", &entry_ip("10.0.0.1", forwarded("u")), None);
		s.record("x.com", &entry_ip("10.0.0.2", forwarded("u")), None);
		s.record("x.com", &entry_ip("10.0.0.2", forwarded("u")), None);
		s.record("x.com", &entry_ip("192.168.1.5", forwarded("u")), None);
		let bare = s.snapshot(10, &ClientMatcher::default());
		assert_eq!(bare.top_clients.len(), 3);
		let m = ClientMatcher::build(&[ClientConfig {
			id: "lan".into(),
			name: "lan".into(),
			ids: vec!["10.0.0.0/24".into()],
			tags: vec![],
			filtering_enabled: true,
		}]);
		let named = s.snapshot(10, &m);
		assert_eq!(named.top_clients.len(), 2);
		let lan = named
			.top_clients
			.iter()
			.find(|t| t.name == "lan")
			.expect("named row present");
		assert_eq!(lan.count, 3);
		assert!(named.top_clients.iter().any(|t| t.name == "192.168.1.5"));
	}

	#[test]
	fn anonymize_skips_client_counts() {
		let s = Stats::new(StatsSettings {
			anonymize: true,
			..Default::default()
		});
		s.record("x.com", &entry_ip("10.0.0.1", forwarded("u")), None);
		s.record("x.com", &entry_ip("10.0.0.2", forwarded("u")), None);
		let snap = s.snapshot(10, &ClientMatcher::default());
		assert_eq!(snap.total, 2, "queries are still counted");
		assert!(
			snap.top_clients.is_empty(),
			"no client IP is retained when anonymizing"
		);
	}

	#[test]
	fn export_import_roundtrip() {
		let s = Stats::new(StatsSettings::default());
		s.record("x.com", &entry(forwarded("8.8.8.8"), 3.0), Some(3.0));
		let dump = s.export(CacheCounters::default());
		let s2 = Stats::new(StatsSettings::default());
		s2.import(&dump);
		assert_eq!(s2.snapshot(10, &ClientMatcher::default()).total, 1);
	}

	#[test]
	fn cache_counters_survive_export_import() {
		let s = Stats::new(StatsSettings::default());
		let counters = CacheCounters {
			hits: 900,
			misses: 100,
			stale_hits: 120,
			refreshes: 118,
			refresh_failures: 4,
		};
		let dump = s.export(counters);

		let s2 = Stats::new(StatsSettings::default());
		let restored = s2.import(&dump);
		assert_eq!(restored.hits, 900);
		assert_eq!(restored.misses, 100);
		assert_eq!(restored.stale_hits, 120);
		assert_eq!(restored.refreshes, 118);
		assert_eq!(restored.refresh_failures, 4);
	}

	#[test]
	fn import_of_legacy_blob_without_cache_counters_is_zero() {
		let s = Stats::new(StatsSettings::default());
		let legacy = r#"{"total":5,"blocked":1,"cached":2,"rewritten":0,"errors":0,
            "blocked_domains":{},"clients":{},"upstreams":{},
            "upstream_rtt_sum":{},"upstream_rtt_count":{}}"#;
		let restored = s.import(legacy);
		assert_eq!(restored.hits, 0);
		assert_eq!(restored.refreshes, 0);
		assert_eq!(s.snapshot(10, &ClientMatcher::default()).total, 5);
	}

	#[test]
	fn per_upstream_percentiles() {
		let s = Stats::new(StatsSettings::default());
		for _ in 0..95 {
			s.record("a.com", &entry(forwarded("up"), 5.0), Some(5.0));
		}
		for _ in 0..5 {
			s.record("a.com", &entry(forwarded("up"), 300.0), Some(300.0));
		}
		let snap = s.snapshot(10, &ClientMatcher::default());
		let p = snap
			.upstream_latency_pct
			.get("up")
			.expect("upstream present");
		assert!(p.p50 <= 5.0, "p50 = {}", p.p50);
		assert!(p.p90 <= 5.0, "p90 = {}", p.p90);
		assert!(p.p99 > 200.0, "p99 = {}", p.p99);
	}

	#[test]
	fn per_upstream_latency_ignores_failover_wall_clock() {
		let s = Stats::new(StatsSettings::default());
		for _ in 0..100 {
			s.record("a.com", &entry(forwarded("fast"), 1010.0), Some(5.0));
		}
		let snap = s.snapshot(10, &ClientMatcher::default());
		let p = snap
			.upstream_latency_pct
			.get("fast")
			.expect("upstream present");
		assert!(
			p.p99 <= 5.0,
			"p99 = {} (should track RTT, not timeout)",
			p.p99
		);
		assert!(
			snap.upstream_avg_rtt_ms["fast"] <= 5.0,
			"avg = {}",
			snap.upstream_avg_rtt_ms["fast"]
		);
		assert!(
			snap.p95_processing_ms >= 1000.0,
			"p95_proc = {}",
			snap.p95_processing_ms
		);
	}

	#[test]
	fn errored_queries_excluded_from_processing_latency() {
		let s = Stats::new(StatsSettings::default());
		for _ in 0..100 {
			s.record("ok.com", &entry(forwarded("1.1.1.1"), 3.0), Some(3.0));
		}
		for _ in 0..10 {
			s.record("dead.com", &entry(QueryAction::Error, 5000.0), None);
		}
		let snap = s.snapshot(10, &ClientMatcher::default());
		assert_eq!(snap.errors, 10);
		assert!(
			snap.p95_processing_ms <= 5.0,
			"p95 should ignore errored timeouts, got {}",
			snap.p95_processing_ms
		);
	}

	#[test]
	fn time_series_buckets_by_hour() {
		let s = Stats::new(StatsSettings {
			retention_days: 1,
			..Default::default()
		});
		s.record("x.com", &entry(forwarded("1.1.1.1"), 1.0), Some(1.0));
		s.record("y.com", &entry(blocked(), 1.0), None);
		let snap = s.snapshot(10, &ClientMatcher::default());
		assert_eq!(snap.series.len(), 1);
		assert_eq!(snap.series[0].total, 2);
		assert_eq!(snap.series[0].blocked, 1);
	}

	#[test]
	fn heavy_hitters_bound_memory_under_high_cardinality() {
		let s = Stats::new(StatsSettings::default());
		for i in 0..10_000u32 {
			let name = format!("h{i}.example");
			s.record(&name, &entry(forwarded("u"), 1.0), Some(1.0));
		}
		assert!(s.state.lock().data.resolved_domains.counts.len() <= TOPK_KEYS);
	}

	#[test]
	fn import_keeps_the_most_frequent_keys() {
		let counts: HashMap<String, u64> = (0..5000).map(|i| (format!("d{i}"), i)).collect();
		let mut keys = HeavyHitters::from(counts);
		keys.evict_down_to(TOPK_KEYS);
		assert_eq!(keys.counts.len(), TOPK_KEYS);
		assert!(keys.counts.contains_key("d4999") && !keys.counts.contains_key("d0"));
	}

	#[test]
	fn late_heavy_hitter_still_ranks() {
		let s = Stats::new(StatsSettings::default());
		for i in 0..(TOPK_KEYS * 2) {
			let name = format!("noise{i}.example");
			s.record(&name, &entry(forwarded("u"), 1.0), Some(1.0));
		}
		for _ in 0..500 {
			s.record(
				"late-popular.example",
				&entry(forwarded("u"), 1.0),
				Some(1.0),
			);
		}
		let snap = s.snapshot(10, &ClientMatcher::default());
		assert!(
			snap.top_resolved_domains
				.iter()
				.any(|t| t.name == "late-popular.example"),
			"late heavy hitter missing from top-N: {:?}",
			snap.top_resolved_domains
		);
	}

	#[test]
	fn heavy_hitters_evict_the_least_frequent() {
		let mut h = HeavyHitters::default();
		for (key, count) in [("a", 5), ("b", 1), ("c", 3), ("hot", 10)] {
			(0..count).for_each(|_| h.bump(key, 4));
		}
		h.bump("new", 4);
		let expected = [("a", 5), ("hot", 10), ("new", 4)];
		let expected: HashMap<String, u64> =
			expected.into_iter().map(|(k, v)| (k.into(), v)).collect();
		assert_eq!(
			h.counts, expected,
			"the newcomer inherits the evicted count"
		);

		let json = serde_json::to_string(&h).unwrap();
		let bare: HashMap<String, u64> = serde_json::from_str(&json).unwrap();
		assert_eq!(bare, expected, "stored as a bare map");
	}
}
