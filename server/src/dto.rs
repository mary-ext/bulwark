//! API data-transfer objects for engine and upstream state.

use std::collections::HashMap;

use bulwark_engine::cache::CacheCounters;
use bulwark_engine::clients::ClientMatcher;
use bulwark_engine::querylog::{QueryAction, StoredEntry};
use bulwark_engine::stats::{LatencyPercentiles, SeriesPoint, StatsSummary, TopEntry};
use bulwark_upstream::pool::UpstreamStat;
use bulwark_upstream::spec::TransportKind;
use bulwark_wire::query::{KeyFlags, QueryKey};
use bulwark_wire::text::{describe_answers, rcode_label, rtype_label};
use serde::Serialize;
use utoipa::ToSchema;

/// a name + count pair for top-N lists.
#[derive(Serialize, ToSchema)]
pub struct TopEntryDto {
	/// domain, client, or upstream name.
	pub name: String,
	/// number of queries.
	pub count: u64,
}

impl From<TopEntry> for TopEntryDto {
	fn from(e: TopEntry) -> Self {
		Self {
			name: e.name,
			count: e.count,
		}
	}
}

/// a point in the hourly time series.
#[derive(Serialize, ToSchema)]
pub struct SeriesPointDto {
	/// Unix epoch hour (seconds / 3600).
	pub hour: i64,
	/// queries in this hour.
	pub total: u64,
	/// blocked queries in this hour.
	pub blocked: u64,
	/// queries served from cache in this hour.
	pub cached: u64,
}

impl From<SeriesPoint> for SeriesPointDto {
	fn from(p: SeriesPoint) -> Self {
		Self {
			hour: p.hour,
			total: p.total,
			blocked: p.blocked,
			cached: p.cached,
		}
	}
}

/// approximate latency percentiles (milliseconds).
#[derive(Serialize, ToSchema)]
pub struct LatencyPercentilesDto {
	/// median.
	pub p50: f64,
	/// 90th percentile.
	pub p90: f64,
	/// 99th percentile.
	pub p99: f64,
}

impl From<LatencyPercentiles> for LatencyPercentilesDto {
	fn from(l: LatencyPercentiles) -> Self {
		Self {
			p50: l.p50,
			p90: l.p90,
			p99: l.p99,
		}
	}
}

/// a statistics snapshot plus the current cache entry count.
#[derive(Serialize, ToSchema)]
pub struct StatsResponse {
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
	/// 95th percentile processing time of successful queries, in milliseconds.
	pub p95_processing_ms: f64,
	/// most-resolved (non-blocked) query names.
	pub top_resolved_domains: Vec<TopEntryDto>,
	/// most-blocked query names.
	pub top_blocked_domains: Vec<TopEntryDto>,
	/// clients with the most queries.
	pub top_clients: Vec<TopEntryDto>,
	/// upstreams with the most forwarded queries.
	pub top_upstreams: Vec<TopEntryDto>,
	/// mean response time by upstream, in milliseconds.
	pub upstream_avg_rtt_ms: HashMap<String, f64>,
	/// response-time percentiles by upstream.
	pub upstream_latency_pct: HashMap<String, LatencyPercentilesDto>,
	/// hourly counts, oldest first.
	pub series: Vec<SeriesPointDto>,
	/// current number of cached entries.
	pub cache_size: usize,
	/// lifetime fresh and stale cache hits.
	pub cache_hits: u64,
	/// cache lookups that found nothing servable and went upstream.
	pub cache_misses: u64,
	/// stale hits that triggered background refreshes.
	pub cache_stale_hits: u64,
	/// background refreshes dispatched upstream.
	pub cache_refreshes: u64,
	/// background refreshes that failed to resolve upstream.
	pub cache_refresh_failures: u64,
}

fn top(entries: Vec<TopEntry>) -> Vec<TopEntryDto> {
	entries.into_iter().map(Into::into).collect()
}

impl StatsResponse {
	/// combines a statistics snapshot with the cache's size and counters.
	pub fn new(s: StatsSummary, cache_size: usize, cache: CacheCounters) -> Self {
		Self {
			total: s.total,
			blocked: s.blocked,
			cached: s.cached,
			rewritten: s.rewritten,
			errors: s.errors,
			block_rate: s.block_rate,
			p95_processing_ms: s.p95_processing_ms,
			top_resolved_domains: top(s.top_resolved_domains),
			top_blocked_domains: top(s.top_blocked_domains),
			top_clients: top(s.top_clients),
			top_upstreams: top(s.top_upstreams),
			upstream_avg_rtt_ms: s.upstream_avg_rtt_ms,
			upstream_latency_pct: s
				.upstream_latency_pct
				.into_iter()
				.map(|(k, v)| (k, v.into()))
				.collect(),
			series: s.series.into_iter().map(Into::into).collect(),
			cache_size,
			cache_hits: cache.hits,
			cache_misses: cache.misses,
			cache_stale_hits: cache.stale_hits,
			cache_refreshes: cache.refreshes,
			cache_refresh_failures: cache.refresh_failures,
		}
	}
}

/// outcome of a query.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ActionDto {
	/// resolved via an upstream.
	Forwarded,
	/// served from cache.
	Cached,
	/// blocked by a filtering rule.
	Blocked,
	/// rewritten by a rule.
	Rewritten,
	/// answered with an error because no upstream did better.
	Error,
}

/// flattened query-log entry for the API.
#[derive(Serialize, ToSchema)]
pub struct LogEntryView {
	/// entry id.
	pub id: u64,
	/// Unix epoch milliseconds.
	pub time_ms: i64,
	/// source address, or empty when anonymized.
	pub client_ip: String,
	/// current display name of the client, if configured.
	pub client_name: Option<String>,
	/// queried name in lowercase.
	pub question: String,
	/// record type label.
	pub qtype: String,
	/// outcome.
	pub action: ActionDto,
	/// upstream that answered (forwarded queries only).
	#[serde(skip_serializing_if = "Option::is_none")]
	pub upstream: Option<String>,
	/// matching rule text (blocked/rewritten queries only).
	#[serde(skip_serializing_if = "Option::is_none")]
	pub rule: Option<String>,
	/// filter list id responsible (blocked/rewritten queries only).
	#[serde(skip_serializing_if = "Option::is_none")]
	pub list_id: Option<u32>,
	/// matching filter-list name.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub list_name: Option<String>,
	/// true if an `@@` exception allowed an otherwise-blocked query.
	pub allowlisted: bool,
	/// response code label.
	pub rcode: &'static str,
	/// short summary of answer records (e.g. `["A 1.2.3.4"]`).
	pub answers: Vec<String>,
	/// whole-query processing time in milliseconds.
	pub elapsed_ms: f64,
}

impl LogEntryView {
	/// builds a row from a stored entry, with the current names of its client and filter list.
	pub fn new(
		stored: StoredEntry,
		clients: &ClientMatcher,
		list_names: &HashMap<u32, String>,
	) -> Self {
		let StoredEntry { id, entry } = stored;
		let (action, upstream, rule, list_id) = match entry.action {
			QueryAction::Forwarded { upstream } => {
				(ActionDto::Forwarded, Some(upstream.to_string()), None, None)
			}
			QueryAction::Cached => (ActionDto::Cached, None, None, None),
			QueryAction::Blocked { rule, list_id } => {
				(ActionDto::Blocked, None, Some(rule), Some(list_id))
			}
			QueryAction::Rewritten { rule, list_id } => {
				(ActionDto::Rewritten, None, Some(rule), Some(list_id))
			}
			QueryAction::Error => (ActionDto::Error, None, None, None),
		};
		let message = entry.response.message();
		let key = QueryKey::new(message.question(), KeyFlags::default());
		let ip = entry.client_ip;
		Self {
			id,
			time_ms: entry.time_ms,
			client_ip: ip.map(|ip| ip.to_string()).unwrap_or_default(),
			client_name: ip.and_then(|ip| clients.name_for(ip)).map(str::to_string),
			question: key.name(),
			qtype: rtype_label(key.rtype()).into_owned(),
			action,
			upstream,
			rule,
			list_name: list_id.and_then(|id| list_names.get(&id).cloned()),
			list_id,
			allowlisted: entry.allowlisted,
			rcode: rcode_label(message.rcode()),
			answers: describe_answers(&message),
			elapsed_ms: entry.elapsed.as_secs_f64() * 1000.0,
		}
	}
}

/// a page of query-log entries.
#[derive(Serialize, ToSchema)]
pub struct QueryLogResponse {
	/// matching entries, newest first.
	pub entries: Vec<LogEntryView>,
	/// `after` for continuing with newer entries. absent if there are no entries in the range, matching
	/// or not.
	pub newest: Option<u64>,
	/// `before` for continuing with older entries, if there may be more. set even if the page is not
	/// full when looking for matches takes long.
	pub next: Option<u64>,
}

/// the wire protocol used to reach an upstream.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum TransportKindDto {
	/// plain DNS over UDP, with TCP fallback.
	Udp,
	/// plain DNS over TCP.
	Tcp,
	/// DNS-over-TLS.
	Tls,
	/// DNS-over-HTTPS.
	Https,
	/// DNS-over-QUIC.
	Quic,
}

impl From<TransportKind> for TransportKindDto {
	fn from(k: TransportKind) -> Self {
		match k {
			TransportKind::Udp => TransportKindDto::Udp,
			TransportKind::Tcp => TransportKindDto::Tcp,
			TransportKind::Tls => TransportKindDto::Tls,
			TransportKind::Https => TransportKindDto::Https,
			TransportKind::Quic => TransportKindDto::Quic,
		}
	}
}

/// per-upstream statistics for the UI.
#[derive(Serialize, ToSchema)]
pub struct UpstreamStatDto {
	/// protocol used to reach the upstream.
	pub kind: TransportKindDto,
	/// upstream spec as configured.
	pub spec: String,
	/// display name.
	pub name: String,
	/// whether the upstream is considered healthy.
	pub up: bool,
	/// smoothed time to answer live queries in milliseconds; `null` until it answered one.
	pub avg_rtt_ms: Option<f64>,
	/// live queries sent, excluding probes.
	pub total_queries: u64,
	/// live queries that failed.
	pub total_failures: u64,
	/// latest failure, cleared on recovery.
	pub last_error: Option<String>,
}

impl From<UpstreamStat> for UpstreamStatDto {
	fn from(s: UpstreamStat) -> Self {
		Self {
			kind: s.kind.into(),
			spec: s.spec,
			name: s.name,
			up: s.up,
			avg_rtt_ms: s.avg_rtt_ms,
			total_queries: s.total_queries,
			total_failures: s.total_failures,
			last_error: s.last_error,
		}
	}
}
