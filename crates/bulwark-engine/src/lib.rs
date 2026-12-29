//! DNS filtering, caching, upstream resolution, logging, and statistics.

#![forbid(unsafe_code)]

pub mod block;
pub mod cache;
pub mod clients;
pub mod querylog;
pub mod server;
pub mod stats;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use bulwark_filter::engine::{FilterEngine, MatchInfo, Verdict};
use bulwark_filter::rule::{ClientInfo, RewriteData};
use bulwark_upstream::pool::UpstreamPool;
use bulwark_wire::consts::{RCODE_SERVFAIL, TYPE_CNAME, TYPE_HTTPS, TYPE_SVCB};
use bulwark_wire::message::Message;
use bulwark_wire::name;
use bulwark_wire::query::{Query, QueryKey, Rejection, ReplyTransport};
use bulwark_wire::response::Synthesized;

use crate::block::{append_addresses, block_response, rewrite_response, BlockSettings, Rewritten};
use crate::cache::{DnsCache, HitFreshness};
use crate::clients::{ClientMatcher, ResolvedClient};
use crate::querylog::{
	rcode_label, rtype_label, summarize_answers, QueryAction, QueryLog, QueryLogEntry,
};
use crate::stats::Stats;

// #region state

/// the hot-swappable part of the engine's configuration.
pub struct EngineState {
	/// compiled filter rules.
	pub filter: Arc<FilterEngine>,
	/// upstream resolvers.
	pub pool: Arc<UpstreamPool>,
	/// client names, tags, and policies.
	pub clients: Arc<ClientMatcher>,
	/// whether filtering applies at all.
	pub filtering_enabled: bool,
	/// how blocked queries are answered.
	pub blocking: BlockSettings,
}

/// the DNS engine.
pub struct Engine {
	state: ArcSwap<EngineState>,
	cache: Arc<DnsCache>,
	log: Arc<QueryLog>,
	stats: Arc<Stats>,
}

// #endregion

// #region answers

/// the outcome of a query.
struct Answer {
	/// response to the query's key, in the form that is cached.
	response: Arc<[u8]>,
	/// replaces the TTL of every record, if set.
	ttl: Option<u32>,
	action: QueryAction,
	/// whether an `@@` exception matched.
	allowlisted: bool,
	/// answering upstream's round-trip time.
	upstream_rtt_ms: Option<f64>,
}

impl Answer {
	/// an answer that is made up rather than resolved.
	fn synthesized(response: Vec<u8>, action: QueryAction) -> Self {
		Self {
			response: response.into(),
			ttl: None,
			action,
			allowlisted: false,
			upstream_rtt_ms: None,
		}
	}

	fn blocked(key: &QueryKey, info: MatchInfo, settings: &BlockSettings) -> Self {
		let action = QueryAction::Blocked {
			rule: info.rule,
			list_id: info.list_id,
		};
		Self::synthesized(block_response(key, settings), action)
	}
}

fn client_info(client: &ResolvedClient) -> ClientInfo<'_> {
	ClientInfo {
		ip: Some(client.ip),
		name: client.name.as_deref(),
		tags: &client.tags,
	}
}

/// checks the aliases and addresses in a response against the filter.
fn blocked_answer(
	filter: &FilterEngine,
	client: &ResolvedClient,
	response: &[u8],
) -> Option<MatchInfo> {
	let ci = client_info(client);
	Message::parse(response)?.answers().find_map(|record| {
		if record.rtype == TYPE_CNAME {
			let target = name::to_text(response, record.data_offset)?;
			return blocking_rule(filter.check(&target, "CNAME", &ci));
		}
		let rtype = match record.rtype {
			TYPE_SVCB => TYPE_HTTPS,
			other => other,
		};
		record
			.addresses()
			.find_map(|ip| blocking_rule(filter.check(&ip.to_string(), &rtype_label(rtype), &ci)))
	})
}

fn blocking_rule(verdict: Verdict) -> Option<MatchInfo> {
	match verdict {
		Verdict::Block(info) => Some(info),
		_ => None,
	}
}

// #endregion

// #region engine

impl Engine {
	/// creates an engine from its initial state and shared stores.
	pub fn new(
		state: EngineState,
		cache: Arc<DnsCache>,
		log: Arc<QueryLog>,
		stats: Arc<Stats>,
	) -> Arc<Self> {
		Arc::new(Self {
			state: ArcSwap::from_pointee(state),
			cache,
			log,
			stats,
		})
	}

	/// replace the hot-swappable state (used on config reload).
	pub fn swap_state(&self, state: EngineState) {
		self.state.store(Arc::new(state));
	}

	/// the response cache.
	pub fn cache(&self) -> &Arc<DnsCache> {
		&self.cache
	}

	/// the query log.
	pub fn log(&self) -> &Arc<QueryLog> {
		&self.log
	}

	/// the query statistics.
	pub fn stats(&self) -> &Arc<Stats> {
		&self.stats
	}

	/// returns the current client matcher.
	pub fn clients(&self) -> Arc<ClientMatcher> {
		self.state.load().clients.clone()
	}

	/// returns the current upstream pool.
	pub fn pool(&self) -> Arc<UpstreamPool> {
		self.state.load().pool.clone()
	}

	/// returns the current compiled filter.
	pub fn filter_snapshot(&self) -> Arc<FilterEngine> {
		self.state.load().filter.clone()
	}

	/// processes a client's message and records its outcome. returns the reply to send, if any.
	pub async fn handle(
		&self,
		message: &[u8],
		client_ip: IpAddr,
		transport: ReplyTransport,
	) -> Option<Vec<u8>> {
		let start = Instant::now();
		let query = match Query::parse(message) {
			Ok(query) => query,
			Err(Rejection::Ignore) => return None,
			Err(Rejection::Reply(reply)) => return Some(reply),
		};
		let state = self.state.load_full();
		let client = state.clients.identify(client_ip);
		let key = query.key();

		let answer = self.answer(&state, &client, &key).await;

		let reply = query.reply(&answer.response, answer.ttl, transport);
		self.record(&query, &key, client_ip, answer, start.elapsed());
		reply
	}

	async fn answer(&self, state: &EngineState, client: &ResolvedClient, key: &QueryKey) -> Answer {
		let filter = (state.filtering_enabled && client.filtering_enabled).then_some(&state.filter);

		let mut allowlisted = false;
		if let Some(filter) = filter {
			let rtype = rtype_label(key.rtype());
			match filter.check(&key.name(), &rtype, &client_info(client)) {
				Verdict::Block(info) => return Answer::blocked(key, info, &state.blocking),
				Verdict::Rewrite { info, data } => {
					let response = self.rewrite(state, key, &data).await;
					let action = QueryAction::Rewritten {
						rule: info.rule,
						list_id: info.list_id,
					};
					return Answer::synthesized(response, action);
				}
				Verdict::Allow { rule } => allowlisted = rule.is_some(),
			}
		}

		let answer = self.resolve(state, key).await;
		if allowlisted {
			return Answer {
				allowlisted,
				..answer
			};
		}
		// responses are cached unfiltered, since rules and clients differ between hits.
		match filter.and_then(|f| blocked_answer(f, client, &answer.response)) {
			Some(info) => Answer {
				upstream_rtt_ms: answer.upstream_rtt_ms,
				..Answer::blocked(key, info, &state.blocking)
			},
			None => answer,
		}
	}

	async fn rewrite(&self, state: &EngineState, key: &QueryKey, data: &RewriteData) -> Vec<u8> {
		match rewrite_response(key, data, state.blocking.ttl) {
			Rewritten::Done(response) => response,
			Rewritten::ResolveCname { response, target } => {
				let response = match state.pool.resolve(&target).await {
					Ok(resolved) => append_addresses(response, &resolved.response),
					Err(_) => response,
				};
				response.finish()
			}
		}
	}

	/// answers from the cache or an upstream, without filtering.
	async fn resolve(&self, state: &EngineState, key: &QueryKey) -> Answer {
		if let Some(hit) = self.cache.get(key) {
			if hit.freshness == HitFreshness::Stale {
				self.spawn_refresh(state.pool.clone(), key.clone());
			}
			return Answer {
				response: hit.response,
				ttl: Some(hit.ttl),
				action: QueryAction::Cached,
				allowlisted: false,
				upstream_rtt_ms: None,
			};
		}
		match state.pool.resolve(key).await {
			Ok(resolved) => {
				self.cache.insert(key.clone(), resolved.response.clone());
				Answer {
					response: resolved.response,
					ttl: None,
					action: QueryAction::Forwarded {
						upstream: resolved.upstream.to_string(),
					},
					allowlisted: false,
					upstream_rtt_ms: Some(resolved.rtt_ms),
				}
			}
			Err(e) => {
				tracing::debug!(name = %key.name(), error = %e, "upstream resolution failed");
				let response = Synthesized::new(key, RCODE_SERVFAIL).finish();
				Answer::synthesized(response, QueryAction::Error)
			}
		}
	}

	/// refreshes a stale entry in the background.
	fn spawn_refresh(&self, pool: Arc<UpstreamPool>, key: QueryKey) {
		let cache = self.cache.clone();
		cache.note_refresh_started();
		tokio::spawn(async move {
			match pool.resolve(&key).await {
				Ok(resolved) => cache.insert(key, resolved.response),
				Err(_) => cache.note_refresh_failed(),
			}
		});
	}

	/// records a completed query in the statistics and the query log.
	fn record(
		&self,
		query: &Query<'_>,
		key: &QueryKey,
		client_ip: IpAddr,
		answer: Answer,
		elapsed: Duration,
	) {
		let stats_on = self.stats.is_enabled();
		let log_on = self.log.is_enabled();
		if !stats_on && !log_on {
			return;
		}
		let rcode = Message::parse(&answer.response).map_or(RCODE_SERVFAIL, |m| m.rcode());
		let mut entry = QueryLogEntry {
			id: 0,
			time_ms: now_ms(),
			client_ip: client_ip.to_string(),
			question: format!("{}.", query.name()),
			qtype: rtype_label(key.rtype()),
			action: answer.action,
			allowlisted: answer.allowlisted,
			rcode: rcode_label(rcode),
			answers: Vec::new(),
			elapsed_ms: elapsed.as_secs_f64() * 1000.0,
		};
		if stats_on {
			self.stats.record(&entry, answer.upstream_rtt_ms);
		}
		if log_on {
			entry.answers = summarize_answers(&answer.response);
			self.log.push(entry);
		}
	}
}

fn now_ms() -> i64 {
	SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.ok()
		.and_then(|d| i64::try_from(d.as_millis()).ok())
		.unwrap_or(0)
}

// #endregion

#[cfg(test)]
mod tests;
