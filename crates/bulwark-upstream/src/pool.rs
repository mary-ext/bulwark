//! Upstream selection, sequential failover, request coalescing, and health probes.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::future::{BoxFuture, Shared};
use futures::FutureExt;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RecordType};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use crate::bootstrap::{Bootstrap, SharedBootstrap};
use crate::doh::DohTransport;
use crate::doq::DoqTransport;
use crate::dot::DotTransport;
use crate::error::{Result, SharedResult, UpstreamError};
use crate::plain::{TcpTransport, UdpTransport};
use crate::spec::{Host, TransportKind, UpstreamSpec};
use crate::transport::{normalize_upstream_edns, QueryKey, Transport};

/// One configured upstream as seen by the pool.
#[derive(Debug, Clone)]
pub struct PoolEntry {
    pub spec: String,
    pub name: Option<String>,
}

/// Pool-wide tuning.
#[derive(Debug, Clone)]
pub struct PoolSettings {
    /// Per-attempt query timeout.
    pub query_timeout: Duration,
    /// EWMA smoothing factor for latency (0..1, higher = more reactive).
    pub ewma_alpha: f64,
    /// Plain-DNS bootstrap servers for resolving DoT/DoH/DoQ hostnames.
    pub bootstrap: Vec<SocketAddr>,
}

impl Default for PoolSettings {
    fn default() -> Self {
        Self {
            query_timeout: Duration::from_secs(5),
            ewma_alpha: 0.2,
            bootstrap: Vec::new(),
        }
    }
}

/// Probe cadence for healthy upstreams.
const PROBE_WINDOW: Duration = Duration::from_secs(300);

/// Initial recovery probe delay.
const DOWN_PROBE_BASE: Duration = Duration::from_secs(5);

/// Maximum recovery probe delay.
const DOWN_PROBE_MAX: Duration = Duration::from_secs(60);

/// Calculates the capped exponential recovery delay.
fn retry_backoff(consecutive_failures: u32) -> Duration {
    let steps = consecutive_failures.saturating_sub(1).min(16);
    Duration::from_secs(DOWN_PROBE_BASE.as_secs() << steps).min(DOWN_PROBE_MAX)
}

/// Probe delays vary by ± this fraction.
const JITTER: f64 = 0.25;

fn jitter(delay: Duration) -> Duration {
    let factor = 1.0 - JITTER + rand::random::<f64>() * 2.0 * JITTER;
    delay.mul_f64(factor)
}

/// Maximum delay before an upstream's first probe.
const STARTUP_PROBE_SPREAD: Duration = Duration::from_secs(2);

fn startup_delay(max: Duration) -> Duration {
    max.mul_f64(rand::random::<f64>())
}

/// Stop starting attempts after this many query timeouts have elapsed.
const FAILOVER_BUDGET: u32 = 2;

/// Prevents connection churn between similarly fast upstreams.
const LEADER_STICKY_FRACTION: f64 = 0.15;
const LEADER_STICKY_FLOOR_MS: f64 = 5.0;

/// Minimum latency advantage required to replace the current leader.
fn switch_margin(incumbent_ms: f64) -> f64 {
    (incumbent_ms * LEADER_STICKY_FRACTION).max(LEADER_STICKY_FLOOR_MS)
}

fn ewma(samples: u64, prev_ms: f64, sample_ms: f64, alpha: f64) -> f64 {
    if samples == 0 {
        sample_ms
    } else {
        alpha * sample_ms + (1.0 - alpha) * prev_ms
    }
}

#[derive(Debug, Clone, Default)]
struct Health {
    /// Smoothed probe latency used for routing.
    probe_ewma_ms: f64,
    probe_samples: u64,
    /// Nonzero means down; determines recovery probe backoff.
    consecutive_failures: u32,
    /// Live query counters; probes are excluded.
    total_queries: u64,
    total_failures: u64,
    /// Most recent live-query latency.
    last_rtt_ms: Option<f64>,
    last_error: Option<String>,
    /// Next scheduled probe; `None` means immediately due.
    next_probe_at: Option<Instant>,
}

impl Health {
    fn is_up(&self) -> bool {
        self.consecutive_failures == 0
    }

    /// Returns the comparable probe latency used for routing.
    fn routing_latency_ms(&self) -> Option<f64> {
        (self.probe_samples > 0).then_some(self.probe_ewma_ms)
    }

    fn mark_alive(&mut self) {
        self.consecutive_failures = 0;
        self.last_error = None;
    }

    fn schedule_probe(&mut self, delay: Duration) {
        self.next_probe_at = Some(Instant::now() + jitter(delay));
    }

    fn count_live_failure(&mut self, err: &UpstreamError) {
        self.total_queries += 1;
        self.total_failures += 1;
        self.last_error = Some(err.to_string());
    }
}

#[derive(Debug, Clone, Copy)]
struct Rank {
    up: bool,
    latency_ms: Option<f64>,
}

impl Rank {
    /// Healthy before down; within each group, sampled before unsampled, then by latency.
    fn sort_key(&self) -> (bool, bool, u64) {
        let lat = self.latency_ms.unwrap_or(0.0).round() as u64;
        (!self.up, self.latency_ms.is_none(), lat)
    }

    fn eligible_latency(&self) -> Option<f64> {
        self.latency_ms.filter(|_| self.up)
    }
}

/// Incumbent's position if it trails the fastest healthy peer by at most the switch margin.
fn held_position(ranked: &[(Rank, Arc<Upstream>)], incumbent: &Arc<Upstream>) -> Option<usize> {
    let pos = ranked.iter().position(|(_, u)| Arc::ptr_eq(u, incumbent))?;
    let inc = ranked[pos].0.eligible_latency()?;
    let best = ranked[0].0.eligible_latency()?;
    (pos != 0 && inc - best <= switch_margin(inc)).then_some(pos)
}

/// A single upstream and its live health.
pub struct Upstream {
    pub spec: UpstreamSpec,
    pub name: String,
    transport: Box<dyn Transport>,
    health: Mutex<Health>,
    /// Wakes the probe loop to apply an earlier deadline.
    probe_wake: Notify,
}

impl Upstream {
    /// Records a successful live query without changing probe-based routing data.
    fn record_live_success(&self, rtt: Duration) {
        let mut h = self.health.lock();
        h.total_queries += 1;
        h.last_rtt_ms = Some(rtt.as_secs_f64() * 1000.0);
        h.mark_alive();
    }

    /// Records a successful probe and schedules the next one.
    fn record_probe_success(&self, rtt: Duration, alpha: f64) {
        let mut h = self.health.lock();
        let ms = rtt.as_secs_f64() * 1000.0;
        h.probe_ewma_ms = ewma(h.probe_samples, h.probe_ewma_ms, ms, alpha);
        h.probe_samples += 1;
        h.mark_alive();
        h.schedule_probe(PROBE_WINDOW);
    }

    /// Records reachability without updating latency.
    fn record_probe_alive(&self, err: &UpstreamError) {
        let mut h = self.health.lock();
        h.mark_alive();
        h.schedule_probe(PROBE_WINDOW);
        h.last_error = Some(err.to_string());
    }

    /// Marks the upstream down and advances its recovery probe on the first failure.
    /// Repeated live failures must not postpone recovery probes or increase backoff.
    fn record_live_failure(&self, err: &UpstreamError) {
        let went_down = {
            let mut h = self.health.lock();
            h.count_live_failure(err);
            let went_down = h.is_up();
            if went_down {
                h.consecutive_failures = 1;
                let recheck = Instant::now() + jitter(retry_backoff(1));
                h.next_probe_at = h.next_probe_at.map(|at| at.min(recheck));
            }
            went_down
        };
        if went_down {
            self.probe_wake.notify_one();
        }
    }

    fn record_probe_failure(&self, err: &UpstreamError) {
        let mut h = self.health.lock();
        h.consecutive_failures += 1;
        h.last_error = Some(err.to_string());
        let backoff = retry_backoff(h.consecutive_failures);
        h.schedule_probe(backoff);
    }

    /// Records a query-level failure without penalizing upstream health.
    fn record_soft_failure(&self, err: &UpstreamError) {
        self.health.lock().count_live_failure(err);
    }

    /// Schedules a new upstream's first probe with startup jitter.
    fn schedule_initial_probe(&self) {
        let mut h = self.health.lock();
        if h.next_probe_at.is_none() {
            h.next_probe_at = Some(Instant::now() + startup_delay(STARTUP_PROBE_SPREAD));
        }
    }

    /// Returns the remaining delay, or `None` when due.
    fn probe_due_in(&self, now: Instant) -> Option<Duration> {
        let at = self.health.lock().next_probe_at?;
        (at > now).then(|| at - now)
    }

    fn rank(&self) -> Rank {
        let h = self.health.lock();
        Rank {
            up: h.is_up(),
            latency_ms: h.routing_latency_ms(),
        }
    }

    #[cfg(test)]
    pub(crate) fn set_routing_latency_for_test(&self, ms: f64) {
        let mut h = self.health.lock();
        h.probe_ewma_ms = ms;
        h.probe_samples = h.probe_samples.max(1);
        h.consecutive_failures = 0;
    }
    #[cfg(test)]
    pub(crate) fn set_recent_failure_for_test(&self) {
        self.health.lock().consecutive_failures = 1;
    }
    pub fn stat(&self) -> UpstreamStat {
        let h = self.health.lock();
        UpstreamStat {
            spec: self.spec.display.clone(),
            name: self.name.clone(),
            kind: self.spec.kind,
            up: h.is_up(),
            avg_rtt_ms: h.routing_latency_ms(),
            last_rtt_ms: h.last_rtt_ms,
            total_queries: h.total_queries,
            total_failures: h.total_failures,
            last_error: h.last_error.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamStat {
    pub spec: String,
    pub name: String,
    pub kind: TransportKind,
    pub up: bool,
    pub avg_rtt_ms: Option<f64>,
    pub last_rtt_ms: Option<f64>,
    pub total_queries: u64,
    pub total_failures: u64,
    pub last_error: Option<String>,
}
#[derive(Debug, Clone)]
pub struct Resolved {
    pub message: Message,
    pub upstream: String,
    pub rtt_ms: f64,
}

type ResolveFuture = Shared<BoxFuture<'static, SharedResult<Resolved>>>;
struct InflightGuard<'a> {
    map: &'a Mutex<HashMap<QueryKey, ResolveFuture>>,
    key: QueryKey,
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        self.map.lock().remove(&self.key);
    }
}
pub struct UpstreamPool {
    upstreams: Vec<Arc<Upstream>>,
    inflight: Mutex<HashMap<QueryKey, ResolveFuture>>,
    current_leader: Mutex<Option<Arc<Upstream>>>,
    settings: PoolSettings,
    bootstrap: SharedBootstrap,
    probe_tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for UpstreamPool {
    fn drop(&mut self) {
        for task in &self.probe_tasks {
            task.abort();
        }
    }
}

impl UpstreamPool {
    pub async fn build(entries: &[PoolEntry], settings: PoolSettings) -> Result<Self> {
        let bootstrap: SharedBootstrap = Arc::new(Bootstrap::new(settings.bootstrap.clone()));
        let mut upstreams = Vec::new();
        for entry in entries {
            let spec = UpstreamSpec::parse(&entry.spec)?;
            let transport = make_transport(&spec, bootstrap.clone()).await?;
            let name = entry.name.clone().unwrap_or_else(|| spec.display.clone());
            upstreams.push(Arc::new(Upstream {
                spec,
                name,
                transport,
                health: Mutex::new(Health::default()),
                probe_wake: Notify::new(),
            }));
        }
        Ok(Self {
            upstreams,
            inflight: Mutex::new(HashMap::new()),
            current_leader: Mutex::new(None),
            settings,
            bootstrap,
            probe_tasks: Vec::new(),
        })
    }

    pub fn is_empty(&self) -> bool {
        self.upstreams.is_empty()
    }

    pub fn upstreams(&self) -> &[Arc<Upstream>] {
        &self.upstreams
    }
    pub fn stats(&self) -> Vec<UpstreamStat> {
        self.upstreams.iter().map(|u| u.stat()).collect()
    }

    pub fn bootstrap(&self) -> &SharedBootstrap {
        &self.bootstrap
    }

    /// Ranks upstreams, retaining the leader within the switch margin.
    fn ranked(&self) -> Vec<(Rank, Arc<Upstream>)> {
        let mut v: Vec<(Rank, Arc<Upstream>)> = self
            .upstreams
            .iter()
            .map(|u| (u.rank(), u.clone()))
            .collect();
        v.sort_by_key(|(r, _)| r.sort_key());

        let mut leader = self.current_leader.lock();
        if let Some(pos) = leader.as_ref().and_then(|cur| held_position(&v, cur)) {
            let held = v.remove(pos);
            v.insert(0, held);
        }
        *leader = v.first().map(|(_, u)| u.clone());
        v
    }

    #[cfg(test)]
    pub(crate) fn ordered(&self) -> Vec<Arc<Upstream>> {
        self.ranked().into_iter().map(|(_, u)| u).collect()
    }

    /// Healthy upstreams in rank order, or just the highest-ranked if all are down.
    fn failover_order(&self) -> Vec<Arc<Upstream>> {
        let ranked = self.ranked();
        let healthy = ranked.iter().filter(|(r, _)| r.up).count();
        ranked
            .into_iter()
            .take(healthy.max(1))
            .map(|(_, u)| u)
            .collect()
    }

    pub async fn resolve(&self, query: &Message) -> Result<Resolved> {
        if self.upstreams.is_empty() {
            return Err(UpstreamError::NoUpstreams);
        }
        let key = match QueryKey::from_message(query) {
            Some(k) => k,
            None => return Err(UpstreamError::Proto("query has no question".into())),
        };
        let (fut, _guard) = {
            let map = self.inflight.lock();
            if let Some(existing) = map.get(&key) {
                (existing.clone(), None)
            } else {
                drop(map);
                let order = self.failover_order();
                let timeout = self.settings.query_timeout;
                let mut q = query.clone();
                normalize_upstream_edns(&mut q);
                let fut: ResolveFuture = async move { resolve_sequential(order, q, timeout).await }
                    .boxed()
                    .shared();
                let mut map = self.inflight.lock();
                if let Some(existing) = map.get(&key) {
                    (existing.clone(), None)
                } else {
                    map.insert(key.clone(), fut.clone());
                    let guard = InflightGuard {
                        map: &self.inflight,
                        key: key.clone(),
                    };
                    (fut, Some(guard))
                }
            }
        };

        let result = fut.await;

        match result {
            Ok(mut resolved) => {
                resolved.message.metadata.id = query.metadata.id;
                Ok(resolved)
            }
            Err(arc) => Err((*arc).clone()),
        }
    }
    #[cfg(test)]
    pub(crate) async fn probe_all(&self) {
        let query = probe_query();
        for up in &self.upstreams {
            probe_once(
                up,
                &query,
                self.settings.query_timeout,
                self.settings.ewma_alpha,
            )
            .await;
        }
    }
    pub fn start_probing(&mut self) {
        for up in &self.upstreams {
            up.schedule_initial_probe();
            let task = probe_loop(
                up.clone(),
                self.settings.query_timeout,
                self.settings.ewma_alpha,
            );
            self.probe_tasks.push(tokio::spawn(task));
        }
    }
    pub fn adopt_health_from(&self, old: &UpstreamPool) {
        let prior: HashMap<String, &Arc<Upstream>> = old
            .upstreams
            .iter()
            .map(|u| (u.spec.identity(), u))
            .collect();
        for up in &self.upstreams {
            if let Some(old_up) = prior.get(&up.spec.identity()) {
                let carried = old_up.health.lock().clone();
                *up.health.lock() = carried;
            }
        }
    }
}
async fn probe_loop(up: Arc<Upstream>, timeout: Duration, alpha: f64) {
    let query = probe_query();
    loop {
        match up.probe_due_in(Instant::now()) {
            Some(remaining) => {
                tokio::select! {
                    _ = tokio::time::sleep(remaining) => {}
                    _ = up.probe_wake.notified() => {}
                }
            }
            None => probe_once(&up, &query, timeout, alpha).await,
        }
    }
}
async fn timed_query(
    transport: &dyn Transport,
    query: &Message,
    timeout: Duration,
) -> Result<(Message, Duration)> {
    let start = Instant::now();
    let resp = tokio::time::timeout(timeout, transport.query(query))
        .await
        .map_err(|_| UpstreamError::Timeout)??;
    Ok((resp, start.elapsed()))
}
async fn probe_shot(up: &Upstream, query: &Message, timeout: Duration) -> Result<Duration> {
    let (resp, rtt) = timed_query(&*up.transport, query, timeout).await?;
    if answered(&resp) {
        Ok(rtt)
    } else {
        Err(rcode_err(&resp))
    }
}
/// Uses the first shot for liveness and the second for latency.
async fn probe_once(up: &Upstream, query: &Message, timeout: Duration, alpha: f64) {
    if let Err(e) = probe_shot(up, query, timeout).await {
        up.record_probe_failure(&e);
        return;
    }
    match probe_shot(up, query, timeout).await {
        Ok(warm) => up.record_probe_success(warm, alpha),
        Err(e) => up.record_probe_alive(&e),
    }
}
fn answered(resp: &Message) -> bool {
    !matches!(
        resp.metadata.response_code,
        ResponseCode::Refused
            | ResponseCode::NotImp
            | ResponseCode::ServFail
            | ResponseCode::FormErr
    )
}
fn rcode_err(resp: &Message) -> UpstreamError {
    UpstreamError::Rcode(format!("{:?}", resp.metadata.response_code))
}
/// Each attempt gets a full timeout and may overrun the failover budget by that much.
/// Only transport failures mark an upstream down here; error rcodes may be query-specific.
async fn resolve_sequential(
    order: Vec<Arc<Upstream>>,
    query: Message,
    timeout: Duration,
) -> SharedResult<Resolved> {
    let started = Instant::now();
    let mut last = UpstreamError::NoUpstreams;
    let mut fallback: Option<Resolved> = None;
    for up in order {
        if started.elapsed() >= timeout * FAILOVER_BUDGET {
            break;
        }
        match timed_query(&*up.transport, &query, timeout).await {
            Ok((resp, rtt)) => {
                let rtt_ms = rtt.as_secs_f64() * 1000.0;
                if answered(&resp) {
                    up.record_live_success(rtt);
                    return Ok(Resolved {
                        message: resp,
                        upstream: up.name.clone(),
                        rtt_ms,
                    });
                }
                let err = rcode_err(&resp);
                up.record_soft_failure(&err);
                if fallback.is_none() {
                    fallback = Some(Resolved {
                        message: resp,
                        upstream: up.name.clone(),
                        rtt_ms,
                    });
                }
                last = err;
            }
            Err(e) => {
                up.record_live_failure(&e);
                last = e;
            }
        }
    }
    if let Some(resolved) = fallback {
        return Ok(resolved);
    }
    Err(Arc::new(UpstreamError::AllFailed(Box::new(last))))
}
pub(crate) async fn make_transport(
    spec: &UpstreamSpec,
    bootstrap: SharedBootstrap,
) -> Result<Box<dyn Transport>> {
    match spec.kind {
        TransportKind::Udp => Ok(Box::new(UdpTransport::new(
            plain_addr(spec, &bootstrap).await?,
        ))),
        TransportKind::Tcp => Ok(Box::new(TcpTransport::new(
            plain_addr(spec, &bootstrap).await?,
        ))),
        TransportKind::Tls => Ok(Box::new(DotTransport::new(spec.clone(), bootstrap)?)),
        TransportKind::Https => Ok(Box::new(DohTransport::new(spec.clone(), bootstrap))),
        TransportKind::Quic => Ok(Box::new(DoqTransport::new(spec.clone(), bootstrap))),
    }
}
async fn plain_addr(spec: &UpstreamSpec, bootstrap: &Bootstrap) -> Result<SocketAddr> {
    match &spec.host {
        Host::Ip(ip) => Ok(SocketAddr::new(*ip, spec.port)),
        Host::Name(name) => {
            let ips = bootstrap.resolve(name).await?;
            let ip = ips
                .into_iter()
                .next()
                .ok_or_else(|| UpstreamError::Bootstrap(name.clone()))?;
            Ok(SocketAddr::new(ip, spec.port))
        }
    }
}
fn probe_query() -> Message {
    let mut msg = Message::new(rand::random(), MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    let mut q = Query::query(Name::from_str(".").unwrap(), RecordType::NS);
    q.set_query_class(DNSClass::IN);
    msg.queries.push(q);
    msg
}
pub async fn test_spec(
    spec_str: &str,
    bootstrap: SharedBootstrap,
    timeout: Duration,
) -> Result<Duration> {
    let spec = UpstreamSpec::parse(spec_str)?;
    let transport = make_transport(&spec, bootstrap).await?;
    let mut msg = Message::new(rand::random(), MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    let mut q = Query::query(Name::from_str("example.com.").unwrap(), RecordType::A);
    q.set_query_class(DNSClass::IN);
    msg.queries.push(q);

    let (_, rtt) = timed_query(&*transport, &msg, timeout).await?;
    Ok(rtt)
}

#[cfg(test)]
mod backoff_tests {
    use super::*;

    #[test]
    fn retry_backoff_doubles_then_caps() {
        assert_eq!(retry_backoff(1), DOWN_PROBE_BASE);
        assert_eq!(retry_backoff(2), DOWN_PROBE_BASE * 2);
        assert_eq!(retry_backoff(3), DOWN_PROBE_BASE * 4);
        assert_eq!(retry_backoff(100), DOWN_PROBE_MAX);
        assert!(retry_backoff(u32::MAX) <= DOWN_PROBE_MAX);
    }

    fn max_jittered(delay: Duration) -> Duration {
        delay.mul_f64(1.0 + JITTER)
    }

    #[test]
    fn jitter_stays_within_bounds() {
        let base = Duration::from_secs(100);
        for _ in 0..1000 {
            let j = jitter(base);
            assert!(
                j >= base.mul_f64(1.0 - JITTER) && j <= max_jittered(base),
                "{j:?}"
            );
        }
    }

    #[test]
    fn recovery_is_always_more_eager_than_resampling() {
        assert!(
            DOWN_PROBE_MAX < PROBE_WINDOW,
            "a down upstream must be retried sooner than a healthy one is resampled"
        );
    }

    #[tokio::test]
    async fn live_failure_pulls_recovery_probe_forward() {
        let entry = PoolEntry {
            spec: "udp://127.0.0.1:1".into(),
            name: None,
        };
        let pool = UpstreamPool::build(&[entry], PoolSettings::default())
            .await
            .unwrap();
        let up = &pool.upstreams()[0];
        up.record_probe_success(Duration::from_millis(10), 0.2);
        assert!(up.probe_due_in(Instant::now()).unwrap() > DOWN_PROBE_MAX);

        up.record_live_failure(&UpstreamError::Timeout);

        let due = up.probe_due_in(Instant::now()).unwrap();
        assert!(due <= max_jittered(DOWN_PROBE_BASE));
        tokio::time::timeout(Duration::from_millis(100), up.probe_wake.notified())
            .await
            .expect("a sleeping probe loop is woken to reschedule");

        up.record_live_failure(&UpstreamError::Timeout);

        assert!(
            up.probe_due_in(Instant::now()).unwrap() <= due,
            "further live failures never defer the recovery probe"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), up.probe_wake.notified())
                .await
                .is_err(),
            "and don't wake the probe loop"
        );
    }

    #[test]
    fn routing_latency_is_probe_only() {
        let h = Health {
            probe_ewma_ms: 19.0,
            probe_samples: 1,
            last_rtt_ms: Some(120.0),
            ..Health::default()
        };
        assert_eq!(h.routing_latency_ms(), Some(19.0));
        assert_eq!(Health::default().routing_latency_ms(), None);
    }
}
