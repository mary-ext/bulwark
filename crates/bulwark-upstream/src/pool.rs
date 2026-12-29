//! upstream health, staggered failover, and request coalescing.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use bulwark_wire::consts::{
	RCODE_FORMERR, RCODE_NOTIMP, RCODE_REFUSED, RCODE_SERVFAIL, TYPE_A, TYPE_NS,
};
use bulwark_wire::message::Message;
use bulwark_wire::query::QueryKey;
use bulwark_wire::response::{normalize, Response};
use bulwark_wire::text::rcode_label;
use futures::future::{BoxFuture, Shared};
use futures::stream::FuturesUnordered;
use futures::{FutureExt, StreamExt};
use parking_lot::Mutex;
use tokio::sync::watch;

use crate::bootstrap::{Bootstrap, SharedBootstrap};
use crate::connection::{PerQuery, Persistent};
use crate::doh::DohTransport;
use crate::doh_h3::H3Dialer;
use crate::doq::QuicDialer;
use crate::error::{Result, UpstreamError};
use crate::selection::{Selector, Standing};
use crate::spec::{TransportKind, UpstreamSpec};
use crate::stream::{TcpDialer, TlsDialer};
use crate::transport::{Transport, IDLE_TIMEOUT};
use crate::udp::UdpTransport;

// #region settings

/// one configured upstream as seen by the pool.
#[derive(Debug, Clone)]
pub struct PoolEntry {
	/// upstream spec, as accepted by [`UpstreamSpec::parse`].
	pub spec: String,
	/// display name; defaults to the spec.
	pub name: Option<String>,
}

/// pool-wide tuning.
#[derive(Debug, Clone)]
pub struct PoolSettings {
	/// per-attempt query timeout.
	pub query_timeout: Duration,
	/// Plain-DNS bootstrap servers for resolving upstream hostnames.
	pub bootstrap: Vec<SocketAddr>,
}

impl Default for PoolSettings {
	fn default() -> Self {
		Self {
			query_timeout: Duration::from_secs(5),
			bootstrap: Vec::new(),
		}
	}
}

// #endregion

// #region tuning

/// how long an upstream may stay silent before the next one is asked as well. healthy upstreams
/// practically never take this long, while waiting out the whole query timeout helps nobody.
pub(crate) const PATIENCE: Duration = Duration::from_secs(1);

/// stop starting attempts after this many query timeouts have elapsed.
const FAILOVER_BUDGET: u32 = 2;

/// weight of a new sample in the latency estimate, once there are enough of them.
const LATENCY_ALPHA: f64 = 0.05;

/// initial recovery probe delay.
const DOWN_PROBE_BASE: Duration = Duration::from_secs(5);

/// maximum recovery probe delay.
const DOWN_PROBE_MAX: Duration = Duration::from_secs(60);

/// calculates the capped exponential recovery delay.
fn retry_backoff(failures: u32) -> Duration {
	let steps = failures.saturating_sub(1).min(16);
	Duration::from_secs(DOWN_PROBE_BASE.as_secs() << steps).min(DOWN_PROBE_MAX)
}

/// probe delays vary by ± this fraction.
const JITTER: f64 = 0.25;

fn jitter(delay: Duration) -> Duration {
	let factor = 1.0 - JITTER + rand::random::<f64>() * 2.0 * JITTER;
	delay.mul_f64(factor)
}

// #endregion

// #region upstream

/// smoothed time to answer a query on an open connection.
#[derive(Debug, Clone, Copy)]
struct Latency {
	mean_ms: f64,
	samples: u32,
}

impl Latency {
	/// starts an estimate from an answer that includes connection setup, to be replaced by the first
	/// one that does not.
	fn provisional(ms: f64) -> Self {
		Self {
			mean_ms: ms,
			samples: 0,
		}
	}

	/// averages the first samples equally, then favors recent ones.
	fn with_sample(self, ms: f64) -> Self {
		let samples = self.samples.saturating_add(1);
		let weight = LATENCY_ALPHA.max(1.0 / f64::from(samples));
		Self {
			mean_ms: self.mean_ms + weight * (ms - self.mean_ms),
			samples,
		}
	}
}

#[derive(Debug, Clone, Default)]
struct Health {
	down: bool,
	/// number of times it went down, identifying the current outage.
	outages: u64,
	latency: Option<Latency>,
	/// when the latest response arrived on the current connection.
	last_response: Option<Instant>,
	/// live query counters; probes are excluded.
	total_queries: u64,
	total_failures: u64,
	last_error: Option<String>,
}

impl Health {
	fn mark_up(&mut self) {
		self.down = false;
		self.last_error = None;
	}

	fn count_failure(&mut self, error: &UpstreamError) {
		self.total_queries += 1;
		self.total_failures += 1;
		self.last_error = Some(error.to_string());
	}
}

fn key_for(name: &str, rtype: u16) -> Result<QueryKey> {
	QueryKey::for_name(name, rtype).ok_or_else(|| UpstreamError::Proto("invalid name".into()))
}

/// a single upstream and its live health.
struct Upstream {
	spec: UpstreamSpec,
	name: Arc<str>,
	transport: Box<dyn Transport>,
	query_timeout: Duration,
	health: Mutex<Health>,
	/// changes whenever the pool is asked something.
	activity: watch::Receiver<()>,
}

impl Upstream {
	fn standing(&self) -> Standing {
		let h = self.health.lock();
		Standing {
			up: !h.down,
			was_asked: h.total_queries > 0,
			latency_ms: h.latency.map(|l| l.mean_ms),
		}
	}

	fn record_answer(&self, elapsed: Duration) {
		let ms = elapsed.min(PATIENCE).as_secs_f64() * 1000.0;
		let now = Instant::now();
		let mut h = self.health.lock();
		h.total_queries += 1;
		h.mark_up();
		// connection setup says little about an upstream that is usually connected to already.
		let asked_at = now - elapsed;
		let was_connected = h
			.last_response
			.is_some_and(|at| asked_at.saturating_duration_since(at) < IDLE_TIMEOUT);
		h.last_response = Some(now);
		h.latency = match h.latency {
			Some(latency) if was_connected => Some(latency.with_sample(ms)),
			Some(latency) => Some(latency),
			None => Some(Latency::provisional(ms)),
		};
	}

	/// records a response that does not settle the query, which may be specific to the query.
	fn record_bad_response(&self, error: &UpstreamError) {
		let mut h = self.health.lock();
		h.count_failure(error);
		h.last_response = Some(Instant::now());
	}

	/// records that sending a query failed.
	fn record_broken_connection(&self, error: &UpstreamError) {
		self.health.lock().count_failure(error);
		self.reset();
	}

	/// records that nothing came back for a query asked at `asked_at`. unless other queries got through
	/// since, the connection may have been forgotten by the upstream, so the next one gets a new one.
	fn record_silence(&self, asked_at: Instant) {
		self.health.lock().count_failure(&UpstreamError::Timeout);
		if !self.has_responded_since(asked_at) {
			self.reset();
		}
	}

	fn has_responded_since(&self, time: Instant) -> bool {
		self.health.lock().last_response.is_some_and(|at| at > time)
	}

	/// makes the next query open a new connection.
	fn reset(&self) {
		self.transport.reset();
		self.health.lock().last_response = None;
	}

	/// takes the upstream out of rotation until it answers, probing it in the meantime.
	fn take_down(self: &Arc<Self>) {
		let outage = {
			let mut h = self.health.lock();
			if h.down {
				return;
			}
			h.down = true;
			h.outages += 1;
			h.outages
		};
		self.spawn_recovery(outage);
	}

	fn spawn_recovery(self: &Arc<Self>, outage: u64) {
		tokio::spawn(recover(Arc::downgrade(self), outage, self.activity.clone()));
	}

	/// sends a query that every working resolver answers.
	async fn probe(&self) -> Result<()> {
		let key = key_for("", TYPE_NS)?;
		check_rcode(&read_answer(&self.ask(&key).await?, &key)?)
	}

	async fn ask(&self, key: &QueryKey) -> Result<Vec<u8>> {
		let exchange = async {
			let response = self.transport.query(&key.to_query()).await?;
			if Message::parse(&response).is_some_and(|m| m.rcode() == RCODE_FORMERR) {
				// servers predating EDNS take it for a malformed query (RFC 6891 §7).
				return self.transport.query(&key.to_query_without_edns()).await;
			}
			Ok(response)
		};
		tokio::time::timeout(self.query_timeout, exchange)
			.await
			.unwrap_or(Err(UpstreamError::Timeout))
	}

	fn stat(&self) -> UpstreamStat {
		let h = self.health.lock();
		UpstreamStat {
			kind: self.spec.kind,
			spec: self.spec.display.clone(),
			name: self.name.to_string(),
			up: !h.down,
			avg_rtt_ms: h.latency.map(|l| l.mean_ms),
			total_queries: h.total_queries,
			total_failures: h.total_failures,
			last_error: h.last_error.clone(),
		}
	}
}

/// probes a down upstream with increasing delays, until `outage` is over or its pool is gone. pauses
/// while the pool is not asked anything, as nobody needs the upstream then.
async fn recover(upstream: Weak<Upstream>, outage: u64, mut activity: watch::Receiver<()>) {
	for failures in 1.. {
		activity.mark_unchanged();
		tokio::time::sleep(jitter(retry_backoff(failures))).await;
		if activity.changed().await.is_err() {
			return;
		}
		let Some(upstream) = upstream.upgrade() else {
			return;
		};
		// a live answer may have ended this outage, and a later one has its own task.
		let is_over = |h: &Health| !h.down || h.outages != outage;
		if is_over(&upstream.health.lock()) {
			return;
		}
		let result = upstream.probe().await;
		if result.is_err() {
			upstream.reset();
		}
		let mut h = upstream.health.lock();
		if is_over(&h) {
			return;
		}
		match result {
			Ok(()) => {
				h.mark_up();
				return;
			}
			Err(e) => h.last_error = Some(e.to_string()),
		}
	}
}

/// snapshot of an upstream's health.
#[derive(Debug, Clone)]
pub struct UpstreamStat {
	/// protocol used to reach the upstream.
	pub kind: TransportKind,
	/// upstream spec as configured.
	pub spec: String,
	/// display name.
	pub name: String,
	/// whether the upstream is considered healthy.
	pub up: bool,
	/// smoothed time to answer live queries in milliseconds; `None` until it answered one.
	pub avg_rtt_ms: Option<f64>,
	/// live queries sent, excluding probes.
	pub total_queries: u64,
	/// live queries that failed.
	pub total_failures: u64,
	/// latest failure, cleared on recovery.
	pub last_error: Option<String>,
}

// #endregion

// #region pool

/// an upstream's answer to a query.
#[derive(Debug, Clone)]
pub struct Resolved {
	/// the response.
	pub response: Response,
	/// display name of the answering upstream.
	pub upstream: Arc<str>,
	/// round-trip time in milliseconds.
	pub rtt_ms: f64,
}

/// result of a query that several callers may wait for.
type SharedResult<T> = std::result::Result<T, Arc<UpstreamError>>;

type ResolveFuture = Shared<BoxFuture<'static, SharedResult<Resolved>>>;

/// an in-flight query that others may join, until dropped.
struct InflightGuard<'a> {
	map: &'a Mutex<HashMap<QueryKey, ResolveFuture>>,
	key: &'a QueryKey,
}

impl Drop for InflightGuard<'_> {
	fn drop(&mut self) {
		self.map.lock().remove(self.key);
	}
}

/// set of upstreams with failover and request coalescing.
pub struct UpstreamPool {
	upstreams: Vec<Arc<Upstream>>,
	inflight: Mutex<HashMap<QueryKey, ResolveFuture>>,
	selector: Mutex<Selector>,
	/// tells the upstreams about new queries.
	activity: watch::Sender<()>,
	bootstrap: SharedBootstrap,
	/// how long after a query arrives further upstreams may be asked.
	failover_period: Duration,
}

impl UpstreamPool {
	/// builds a pool, connecting to nothing yet.
	///
	/// # Errors
	///
	/// returns an error if a spec is invalid.
	pub fn build(entries: &[PoolEntry], settings: PoolSettings) -> Result<Self> {
		let bootstrap: SharedBootstrap = Arc::new(Bootstrap::new(settings.bootstrap));
		let activity = watch::Sender::new(());
		let mut upstreams = Vec::new();
		for entry in entries {
			let spec = UpstreamSpec::parse(&entry.spec)?;
			let name = entry.name.as_deref().unwrap_or(&spec.display);
			upstreams.push(Arc::new(Upstream {
				name: name.into(),
				transport: make_transport(&spec, bootstrap.clone())?,
				spec,
				query_timeout: settings.query_timeout,
				health: Mutex::new(Health::default()),
				activity: activity.subscribe(),
			}));
		}
		Ok(Self {
			upstreams,
			inflight: Mutex::new(HashMap::new()),
			selector: Mutex::new(Selector::default()),
			activity,
			bootstrap,
			failover_period: settings.query_timeout * FAILOVER_BUDGET,
		})
	}

	/// returns a snapshot of every upstream's health, in configuration order.
	pub fn stats(&self) -> Vec<UpstreamStat> {
		self.upstreams.iter().map(|u| u.stat()).collect()
	}

	/// the resolver used for upstream hostnames.
	pub fn bootstrap(&self) -> &SharedBootstrap {
		&self.bootstrap
	}

	/// the upstreams to ask for one query, in order.
	fn next_order(&self) -> Vec<Arc<Upstream>> {
		let standings: Vec<Standing> = self.upstreams.iter().map(|u| u.standing()).collect();
		let order = self.selector.lock().next_order(&standings);
		order
			.into_iter()
			.map(|i| self.upstreams[i].clone())
			.collect()
	}

	/// resolves a query through the preferred upstream, failing over to others in rank order and
	/// joining any identical query already in flight.
	///
	/// # Errors
	///
	/// returns an error if the pool is empty or every attempt fails.
	pub async fn resolve(&self, key: &QueryKey) -> Result<Resolved> {
		let (flight, _guard) = {
			let mut inflight = self.inflight.lock();
			if let Some(existing) = inflight.get(key) {
				(existing.clone(), None)
			} else {
				self.activity.send_replace(());
				let deadline = Instant::now() + self.failover_period;
				let flight = resolve_staggered(self.next_order(), key.clone(), deadline)
					.boxed()
					.shared();
				inflight.insert(key.clone(), flight.clone());
				let guard = InflightGuard {
					map: &self.inflight,
					key,
				};
				(flight, Some(guard))
			}
		};
		flight.await.map_err(|e| (*e).clone())
	}

	/// copies health from the upstreams in `old` that share an endpoint with this pool's.
	pub fn adopt_health_from(&self, old: &UpstreamPool) {
		for up in &self.upstreams {
			let identity = up.spec.identity();
			let Some(prior) = old.upstreams.iter().find(|u| u.spec.identity() == identity) else {
				continue;
			};
			let health = Health {
				last_response: None, // connections are not carried over.
				..prior.health.lock().clone()
			};
			let outage = health.down.then_some(health.outages);
			*up.health.lock() = health;
			if let Some(outage) = outage {
				up.spawn_recovery(outage);
			}
		}
	}
}

// #endregion

// #region resolution

fn read_answer(response: &[u8], key: &QueryKey) -> Result<Response> {
	normalize(response, key).ok_or_else(|| UpstreamError::Proto("malformed response".into()))
}

/// fails unless the response settles the query, even if by denying that the name exists.
fn check_rcode(response: &Response) -> Result<()> {
	match response.message().rcode() {
		rcode @ (RCODE_REFUSED | RCODE_NOTIMP | RCODE_SERVFAIL | RCODE_FORMERR) => {
			Err(UpstreamError::Rcode(rcode_label(rcode).into()))
		}
		_ => Ok(()),
	}
}

/// how an [`Attempt`] is going.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Progress {
	/// waiting for a response.
	Pending,
	/// nothing came back in time.
	TimedOut,
	/// over, with a response or an error.
	Finished,
}

/// an upstream asked for the current query.
struct Attempt {
	upstream: Arc<Upstream>,
	started: Instant,
	progress: Progress,
}

/// asks upstreams in order, moving on when one fails and also asking the next one when the latest
/// stays silent for [`PATIENCE`]. earlier attempts may still answer in the meantime.
///
/// some names make every resolver hang or fail, so silence only takes an upstream out of rotation if
/// one that was asked later has an answer.
///
/// no upstream is asked after `deadline`, since the client has likely given up by then.
async fn resolve_staggered(
	order: Vec<Arc<Upstream>>,
	key: QueryKey,
	deadline: Instant,
) -> SharedResult<Resolved> {
	let mut candidates = order.into_iter();
	let mut attempts: Vec<Attempt> = Vec::new();
	let mut pending = FuturesUnordered::new();
	let mut last_error = UpstreamError::NoUpstreams;
	let mut error_response = None;
	loop {
		let since_latest = attempts
			.iter()
			.filter(|a| a.progress == Progress::Pending)
			.map(|a| a.started.elapsed())
			.min();
		let patience_left = since_latest.map_or(Duration::ZERO, |e| PATIENCE.saturating_sub(e));
		let has_next = !candidates.as_slice().is_empty() && Instant::now() < deadline;
		if has_next && patience_left.is_zero() {
			if let Some(upstream) = candidates.next() {
				let index = attempts.len();
				let (up, key) = (upstream.clone(), &key);
				pending.push(async move { (index, up.ask(key).await) });
				attempts.push(Attempt {
					upstream,
					started: Instant::now(),
					progress: Progress::Pending,
				});
			}
			continue;
		}

		let (index, result) = tokio::select! {
			Some(finished) = pending.next() => finished,
			() = tokio::time::sleep(patience_left), if has_next => continue,
			else => break,
		};
		let attempt = &mut attempts[index];
		attempt.progress = Progress::Finished;
		let elapsed = attempt.started.elapsed();
		let up = attempt.upstream.clone();
		let response = match result {
			Ok(response) => response,
			Err(UpstreamError::Timeout) => {
				attempt.progress = Progress::TimedOut;
				up.record_silence(attempt.started);
				last_error = UpstreamError::Timeout;
				continue;
			}
			Err(e) => {
				up.record_broken_connection(&e);
				up.take_down();
				last_error = e;
				continue;
			}
		};
		let response = match read_answer(&response, &key) {
			Ok(response) => response,
			Err(e) => {
				up.record_bad_response(&e);
				last_error = e;
				continue;
			}
		};
		let resolved = Resolved {
			upstream: up.name.clone(),
			rtt_ms: elapsed.as_secs_f64() * 1000.0,
			response,
		};
		if let Err(e) = check_rcode(&resolved.response) {
			up.record_bad_response(&e);
			error_response.get_or_insert(resolved);
			last_error = e;
			continue;
		}
		up.record_answer(elapsed);
		for earlier in &attempts[..index] {
			match earlier.progress {
				Progress::Pending if earlier.started.elapsed() >= PATIENCE => {
					earlier.upstream.record_silence(earlier.started);
				}
				Progress::TimedOut => {}
				Progress::Pending | Progress::Finished => continue,
			}
			// an upstream that answers other queries in the meantime is only stuck on this one.
			if !earlier.upstream.has_responded_since(earlier.started) {
				earlier.upstream.take_down();
			}
		}
		return Ok(resolved);
	}
	error_response.ok_or_else(|| Arc::new(UpstreamError::AllFailed(Box::new(last_error))))
}

// #endregion

// #region transports

fn make_transport(spec: &UpstreamSpec, bootstrap: SharedBootstrap) -> Result<Box<dyn Transport>> {
	Ok(match spec.kind {
		TransportKind::Udp => Box::new(UdpTransport::new(spec.clone(), bootstrap)),
		TransportKind::Tcp => Box::new(PerQuery::new(spec.clone(), TcpDialer, bootstrap)),
		TransportKind::Tls => {
			let dialer = TlsDialer::new(spec)?;
			Box::new(Persistent::new(spec.clone(), dialer, bootstrap))
		}
		TransportKind::Https if spec.force_http3 => {
			let dialer = H3Dialer::new(spec)?;
			Box::new(Persistent::new(spec.clone(), dialer, bootstrap))
		}
		TransportKind::Https => Box::new(DohTransport::new(spec, bootstrap)?),
		TransportKind::Quic => {
			let dialer = QuicDialer::new(spec)?;
			Box::new(Persistent::new(spec.clone(), dialer, bootstrap))
		}
	})
}

/// times one query through a throwaway connection to `spec_str`.
///
/// # Errors
///
/// returns an error if the spec is invalid or the upstream does not answer within `timeout`.
pub async fn test_spec(
	spec_str: &str,
	bootstrap: SharedBootstrap,
	timeout: Duration,
) -> Result<Duration> {
	let transport = make_transport(&UpstreamSpec::parse(spec_str)?, bootstrap)?;
	let query = key_for("example.com", TYPE_A)?.to_query();
	let start = Instant::now();
	tokio::time::timeout(timeout, transport.query(&query))
		.await
		.unwrap_or(Err(UpstreamError::Timeout))?;
	Ok(start.elapsed())
}

// #endregion

#[cfg(test)]
mod unit_tests {
	use super::*;

	#[test]
	fn retry_backoff_doubles_then_caps() {
		assert_eq!(retry_backoff(1), DOWN_PROBE_BASE);
		assert_eq!(retry_backoff(2), DOWN_PROBE_BASE * 2);
		assert_eq!(retry_backoff(100), DOWN_PROBE_MAX);
		assert_eq!(retry_backoff(u32::MAX), DOWN_PROBE_MAX);
	}

	#[test]
	fn jitter_stays_within_bounds() {
		let base = Duration::from_secs(100);
		for _ in 0..1000 {
			let j = jitter(base);
			assert!(j >= base.mul_f64(1.0 - JITTER) && j <= base.mul_f64(1.0 + JITTER));
		}
	}

	#[test]
	fn first_warm_sample_replaces_a_provisional_latency() {
		let latency = Latency::provisional(200.0).with_sample(10.0);
		assert_eq!(latency.mean_ms, 10.0);
		assert_eq!(latency.with_sample(20.0).mean_ms, 15.0);
		let settled = (0..500).fold(latency, |l, _| l.with_sample(10.0));
		let bumped = settled.with_sample(110.0).mean_ms;
		assert!(
			(bumped - 15.0).abs() < 0.1,
			"one outlier moves it by 5%: {bumped}"
		);
	}
}
