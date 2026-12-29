//! API data-transfer objects for engine and upstream state.

use std::collections::HashMap;

use bulwark_engine::cache::CacheCounters;
use bulwark_engine::querylog::{QueryAction, QueryLogEntry};
use bulwark_engine::stats::{LatencyPercentiles, SeriesPoint, StatsSummary, TopEntry};
use bulwark_upstream::pool::UpstreamStat;
use bulwark_upstream::spec::TransportKind;
use serde::Serialize;
use utoipa::ToSchema;

/// a name + count pair for top-N lists.
#[derive(Serialize, ToSchema)]
pub struct TopEntryDto {
	pub name: String,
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
	pub hour: i64,
	pub total: u64,
	pub blocked: u64,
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
	pub p50: f64,
	pub p90: f64,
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
	pub total: u64,
	pub blocked: u64,
	pub cached: u64,
	pub rewritten: u64,
	pub errors: u64,
	pub block_rate: f64,
	pub p95_processing_ms: f64,
	pub top_resolved_domains: Vec<TopEntryDto>,
	pub top_blocked_domains: Vec<TopEntryDto>,
	pub top_clients: Vec<TopEntryDto>,
	pub top_upstreams: Vec<TopEntryDto>,
	pub upstream_avg_rtt_ms: HashMap<String, f64>,
	pub upstream_latency_pct: HashMap<String, LatencyPercentilesDto>,
	pub series: Vec<SeriesPointDto>,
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

/// flattened query-log entry for the API.
#[derive(Serialize, ToSchema)]
pub struct LogEntryView {
	pub id: u64,
	/// Unix epoch milliseconds.
	pub time_ms: i64,
	pub client_ip: String,
	pub client_name: Option<String>,
	pub question: String,
	pub qtype: String,
	/// one of `forwarded`, `cached`, `blocked`, `rewritten`, or `error`.
	pub action: String,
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
	pub rcode: String,
	/// short summary of answer records (e.g. `["A 1.2.3.4"]`).
	pub answers: Vec<String>,
	pub elapsed_ms: f64,
}

/// current display names for the ids stored in a query-log entry.
pub struct LogEntryNames {
	/// name of the client, if configured.
	pub client: Option<String>,
	/// name of the matching filter list, if it still exists.
	pub list: Option<String>,
}

impl LogEntryView {
	/// builds a row from a stored entry and its current display names.
	pub fn new(e: QueryLogEntry, names: LogEntryNames) -> Self {
		let (action, upstream, rule, list_id) = match e.action {
			QueryAction::Forwarded { upstream } => ("forwarded", Some(upstream), None, None),
			QueryAction::Cached => ("cached", None, None, None),
			QueryAction::Blocked { rule, list_id } => ("blocked", None, Some(rule), Some(list_id)),
			QueryAction::Rewritten { rule, list_id } => {
				("rewritten", None, Some(rule), Some(list_id))
			}
			QueryAction::Error => ("error", None, None, None),
		};
		Self {
			id: e.id,
			time_ms: e.time_ms,
			client_ip: e.client_ip,
			client_name: names.client,
			question: e.question,
			qtype: e.qtype.into_owned(),
			action: action.to_string(),
			upstream,
			rule,
			list_id,
			list_name: names.list,
			allowlisted: e.allowlisted,
			rcode: e.rcode.into_owned(),
			answers: e.answers.to_vec(),
			elapsed_ms: e.elapsed_ms,
		}
	}
}

/// a page of query-log entries.
#[derive(Serialize, ToSchema)]
pub struct QueryLogResponse {
	pub entries: Vec<LogEntryView>,
	/// total entries matching the filter (across all pages), for pagination.
	pub total: usize,
}

/// the wire protocol used to reach an upstream.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum TransportKindDto {
	Udp,
	Tcp,
	Tls,
	Https,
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
	pub name: String,
	/// whether the upstream is considered healthy.
	pub up: bool,
	pub avg_rtt_ms: Option<f64>,
	pub total_queries: u64,
	pub total_failures: u64,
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
