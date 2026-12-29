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
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use bulwark_filter::engine::{FilterEngine, MatchInfo, Verdict};
use bulwark_filter::rule::{ClientInfo, RewriteData};
use bulwark_upstream::pool::UpstreamPool;
use bulwark_wire::consts::{RCODE_SERVFAIL, TYPE_CNAME, TYPE_HTTPS, TYPE_SVCB};
use bulwark_wire::name;
use bulwark_wire::query::{Query, QueryKey, Rejection, ReplyTransport};
use bulwark_wire::response::{Response, Synthesized};

use crate::block::{append_addresses, block_response, rewrite_response, BlockSettings, Rewritten};
use crate::cache::{DnsCache, HitFreshness};
use crate::clients::{ClientMatcher, ResolvedClient};
use crate::querylog::{QueryAction, QueryLog, QueryLogEntry};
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
	response: Response,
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
	fn synthesized(response: Response, action: QueryAction) -> Self {
		Self {
			response,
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
	response: &Response,
) -> Option<MatchInfo> {
	let ci = client_info(client);
	response.message().answers().find_map(|record| {
		if record.rtype == TYPE_CNAME {
			let target = name::to_text(response.bytes(), record.data_offset)?;
			return blocking_rule(filter.check(&target, TYPE_CNAME, &ci));
		}
		let rtype = match record.rtype {
			TYPE_SVCB => TYPE_HTTPS,
			other => other,
		};
		record
			.addresses()
			.find_map(|ip| blocking_rule(filter.check_address(ip, rtype, &ci)))
	})
}

fn blocking_rule(verdict: Verdict) -> Option<MatchInfo> {
	match verdict {
		Verdict::Block(info) => Some(info),
		_ => None,
	}
}

// #endregion

// #region requests

/// a query being processed, against the configuration at the time it arrived.
struct Request {
	key: QueryKey,
	/// the queried name as text.
	name: String,
	client: ResolvedClient,
	state: Arc<EngineState>,
	started: Instant,
}

impl Request {
	/// the filter that applies to the client, if any.
	fn filter(&self) -> Option<&FilterEngine> {
		let is_enabled = self.state.filtering_enabled && self.client.filtering_enabled;
		is_enabled.then_some(&*self.state.filter)
	}

	/// blocks an answer that leads to something blocked, unless the queried name is allowed explicitly.
	/// responses are cached unfiltered, since rules and clients differ between hits.
	fn filter_answer(&self, answer: Answer, allowlisted: bool) -> Answer {
		if allowlisted {
			return Answer {
				allowlisted,
				..answer
			};
		}
		let filter = self.filter();
		match filter.and_then(|f| blocked_answer(f, &self.client, &answer.response)) {
			Some(info) => Answer {
				upstream_rtt_ms: answer.upstream_rtt_ms,
				..Answer::blocked(&self.key, info, &self.state.blocking)
			},
			None => answer,
		}
	}
}

/// a rewrite to an alias whose target still has to be resolved.
struct AliasRewrite {
	/// response so far.
	response: Synthesized,
	action: QueryAction,
}

impl AliasRewrite {
	fn complete(self, target: &Answer) -> Answer {
		let response = append_addresses(self.response, &target.response, target.ttl).finish();
		Answer::synthesized(response, self.action)
	}
}

/// what to ask an upstream.
enum Question {
	/// the client's query.
	Query {
		/// whether an `@@` exception matched.
		allowlisted: bool,
	},
	/// the addresses of the name that the query is rewritten to.
	RewriteTarget {
		rewrite: AliasRewrite,
		target: QueryKey,
	},
}

/// how to go on with a query.
enum Decision {
	Answer(Answer),
	Ask(Question),
}

/// a query that needs an upstream, to be passed to [`Engine::finish`].
pub(crate) struct Waiting {
	message: Vec<u8>,
	transport: ReplyTransport,
	request: Request,
	question: Question,
}

/// the outcome of [`Engine::begin`].
pub(crate) enum Progress {
	/// the reply to send, if any.
	Done(Option<Vec<u8>>),
	/// an upstream has to be asked.
	Waiting(Box<Waiting>),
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
	///
	/// # Panics
	///
	/// panics outside of a Tokio runtime if a stale answer has to be refreshed.
	pub async fn handle(
		&self,
		message: &[u8],
		client_ip: IpAddr,
		transport: ReplyTransport,
	) -> Option<Vec<u8>> {
		match self.begin(message, client_ip, transport) {
			Progress::Done(reply) => reply,
			Progress::Waiting(waiting) => self.finish(waiting).await,
		}
	}

	/// processes a client's message as far as possible without asking an upstream, which is all the way
	/// for most queries.
	pub(crate) fn begin(
		&self,
		message: &[u8],
		client_ip: IpAddr,
		transport: ReplyTransport,
	) -> Progress {
		let started = Instant::now();
		let query = match Query::parse(message) {
			Ok(query) => query,
			Err(Rejection::Ignore) => return Progress::Done(None),
			Err(Rejection::Reply(reply)) => return Progress::Done(Some(reply)),
		};
		let state = self.state.load_full();
		let key = query.key();
		let request = Request {
			name: key.name(),
			key,
			client: state.clients.identify(client_ip),
			state,
			started,
		};
		match self.answer(&request) {
			Decision::Answer(answer) => {
				let reply = query.reply(&answer.response, answer.ttl, transport);
				self.record(&request, answer);
				Progress::Done(reply)
			}
			Decision::Ask(question) => Progress::Waiting(Box::new(Waiting {
				message: message.to_vec(),
				transport,
				request,
				question,
			})),
		}
	}

	/// asks an upstream what [`begin`](Self::begin) could not answer. returns the reply to send, if any.
	pub(crate) async fn finish(&self, waiting: Box<Waiting>) -> Option<Vec<u8>> {
		let Waiting {
			message,
			transport,
			request,
			question,
		} = *waiting;
		let answer = match question {
			Question::Query { allowlisted } => {
				let answer = self.forward(&request.state, &request.key).await;
				request.filter_answer(answer, allowlisted)
			}
			Question::RewriteTarget { rewrite, target } => {
				let resolved = self.forward(&request.state, &target).await;
				rewrite.complete(&resolved)
			}
		};
		let query = Query::parse(&message).ok()?;
		let reply = query.reply(&answer.response, answer.ttl, transport);
		self.record(&request, answer);
		reply
	}

	/// answers a query from the rules and the cache, or decides what to ask an upstream.
	fn answer(&self, request: &Request) -> Decision {
		let Request {
			key,
			name,
			client,
			state,
			..
		} = request;
		let mut allowlisted = false;
		if let Some(filter) = request.filter() {
			match filter.check(name, key.rtype(), &client_info(client)) {
				Verdict::Block(info) => {
					return Decision::Answer(Answer::blocked(key, info, &state.blocking));
				}
				Verdict::Rewrite { info, data } => {
					let action = QueryAction::Rewritten {
						rule: info.rule,
						list_id: info.list_id,
					};
					return self.rewrite(request, &data, action);
				}
				Verdict::Allow { rule } => allowlisted = rule.is_some(),
			}
		}
		match self.cached(&state.pool, key) {
			Some(answer) => Decision::Answer(request.filter_answer(answer, allowlisted)),
			None => Decision::Ask(Question::Query { allowlisted }),
		}
	}

	fn rewrite(&self, request: &Request, data: &RewriteData, action: QueryAction) -> Decision {
		let Request { state, key, .. } = request;
		match rewrite_response(key, data, state.blocking.ttl) {
			Rewritten::Done(response) => Decision::Answer(Answer::synthesized(response, action)),
			Rewritten::ResolveCname { response, target } => {
				let rewrite = AliasRewrite { response, action };
				match self.cached(&state.pool, &target) {
					Some(resolved) => Decision::Answer(rewrite.complete(&resolved)),
					None => Decision::Ask(Question::RewriteTarget { rewrite, target }),
				}
			}
		}
	}

	/// answers from the cache, without filtering.
	fn cached(&self, pool: &Arc<UpstreamPool>, key: &QueryKey) -> Option<Answer> {
		let hit = self.cache.get(key)?;
		if hit.freshness == HitFreshness::Stale {
			self.spawn_refresh(pool.clone(), key.clone());
		}
		Some(Answer {
			response: hit.response,
			ttl: Some(hit.ttl),
			action: QueryAction::Cached,
			allowlisted: false,
			upstream_rtt_ms: None,
		})
	}

	/// answers from an upstream, without filtering.
	async fn forward(&self, state: &EngineState, key: &QueryKey) -> Answer {
		match state.pool.resolve(key).await {
			Ok(resolved) => {
				self.cache.insert(key, resolved.response.clone());
				Answer {
					response: resolved.response,
					ttl: None,
					action: QueryAction::Forwarded {
						upstream: resolved.upstream,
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
				Ok(resolved) => cache.insert(&key, resolved.response),
				Err(_) => cache.note_refresh_failed(),
			}
		});
	}

	/// records a completed query in the statistics and the query log.
	fn record(&self, request: &Request, answer: Answer) {
		let entry = QueryLogEntry {
			time_ms: now_ms(),
			client_ip: Some(request.client.ip),
			action: answer.action,
			allowlisted: answer.allowlisted,
			response: answer.response,
			elapsed: request.started.elapsed(),
		};
		self.stats
			.record(&request.name, &entry, answer.upstream_rtt_ms);
		self.log.push(entry);
	}
}

/// the current time in Unix epoch milliseconds.
pub fn now_ms() -> i64 {
	SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.ok()
		.and_then(|d| i64::try_from(d.as_millis()).ok())
		.unwrap_or(0)
}

// #endregion

#[cfg(test)]
mod tests;
