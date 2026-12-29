//! application state and configuration application.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use bulwark_config::{Config, FilteringConfig};
use bulwark_engine::cache::{CacheSettings, DnsCache};
use bulwark_engine::clients::ClientMatcher;
use bulwark_engine::querylog::{QueryLog, QueryLogSettings};
use bulwark_engine::stats::{Stats, StatsSettings};
use bulwark_engine::{Engine, EngineState};
use bulwark_filter::engine::FilterEngine;
use bulwark_filter::list::Compiler;
use bulwark_upstream::pool::{PoolEntry, PoolSettings, UpstreamPool};
use tokio::sync::RwLock;

use crate::auth::SessionSigner;

/// filesystem layout under the data directory.
#[derive(Debug, Clone)]
pub struct Paths {
	/// root of the layout.
	pub data_dir: PathBuf,
	/// YAML configuration.
	pub config: PathBuf,
	/// stored filter-list text.
	pub lists_dir: PathBuf,
	/// disk-backed query-log database (SQLite via Turso).
	pub querylog_db: PathBuf,
	/// statistics snapshot.
	pub stats: PathBuf,
	/// DNS cache snapshot, restored on startup to warm the cache (see
	/// [`crate::persist::load_cache`]).
	pub cache_snapshot: PathBuf,
}

impl Paths {
	/// lays out paths under `data_dir`.
	pub fn new(data_dir: PathBuf) -> Self {
		Self {
			config: data_dir.join("config.yaml"),
			lists_dir: data_dir.join("lists"),
			querylog_db: data_dir.join("querylog.db"),
			stats: data_dir.join("stats.json"),
			cache_snapshot: data_dir.join("cache.snap"),
			data_dir,
		}
	}

	/// path of a filter list's stored text.
	pub fn list_file(&self, id: u32) -> PathBuf {
		self.lists_dir.join(format!("{id}.txt"))
	}
}

/// application state shared by all HTTP handlers.
#[derive(Clone)]
pub struct AppState {
	/// the DNS engine.
	pub engine: Arc<Engine>,
	/// current configuration.
	pub config: Arc<RwLock<Config>>,
	/// filesystem layout.
	pub paths: Arc<Paths>,
	/// session token signer.
	pub sessions: Arc<SessionSigner>,
	/// disk-backed query log.
	pub store: Arc<crate::store::QueryStore>,
	/// serializes configuration read-modify-write operations.
	pub update_lock: Arc<tokio::sync::Mutex<()>>,
}

impl AppState {
	/// starts a serialized configuration update.
	pub async fn begin_update(&self) -> (Config, tokio::sync::OwnedMutexGuard<()>) {
		let guard = self.update_lock.clone().lock_owned().await;
		let cfg = self.config.read().await.clone();
		(cfg, guard)
	}
}

/// read a filter list's stored text (empty if it doesn't exist yet).
fn read_list_text(paths: &Paths, id: u32) -> String {
	std::fs::read_to_string(paths.list_file(id)).unwrap_or_default()
}

/// compile the filter engine from custom rules + enabled lists on disk.
/// returns the engine plus per-list rule counts (list_id → rule count).
fn compile_filters(
	filtering: &FilteringConfig,
	paths: &Paths,
) -> (FilterEngine, Vec<(u32, usize)>) {
	let mut c = Compiler::new();
	c.add_list(0, "Custom rules", &filtering.custom_rules);
	for l in &filtering.lists {
		if l.enabled {
			let text = read_list_text(paths, l.id);
			c.add_list(l.id, &l.name, &text);
		}
	}
	let (engine, stats) = c.build();
	let counts = stats.iter().map(|s| (s.list_id, s.rules)).collect();
	(engine, counts)
}

/// whether both configurations compile to the same rules. a list's text only changes together with
/// its `last_updated`.
fn same_rules(a: &FilteringConfig, b: &FilteringConfig) -> bool {
	let lists = |f: &FilteringConfig| -> Vec<(u32, Option<i64>)> {
		let enabled = f.lists.iter().filter(|l| l.enabled);
		enabled.map(|l| (l.id, l.last_updated)).collect()
	};
	a.custom_rules == b.custom_rules && lists(a) == lists(b)
}

/// builds the enabled upstream pool, preserving compatible prior health.
///
/// # Errors
///
/// returns an error if an upstream spec is invalid or its hostname does not resolve.
pub async fn build_pool(cfg: &Config, prev: Option<&UpstreamPool>) -> anyhow::Result<UpstreamPool> {
	let entries: Vec<PoolEntry> = cfg
		.upstreams
		.active_specs()
		.map(|spec| PoolEntry {
			spec: spec.to_string(),
			name: None,
		})
		.collect();
	let settings = PoolSettings {
		query_timeout: Duration::from_secs(cfg.upstreams.timeout_secs.max(1)),
		bootstrap: cfg.upstreams.bootstrap.clone(),
		..Default::default()
	};
	let mut pool = UpstreamPool::build(&entries, settings)
		.await
		.context("building upstream pool")?;
	if let Some(prev) = prev {
		pool.adopt_health_from(prev);
	}
	pool.start_probing();
	Ok(pool)
}

fn engine_state(cfg: &Config, filter: Arc<FilterEngine>, pool: Arc<UpstreamPool>) -> EngineState {
	EngineState {
		filter,
		pool,
		clients: Arc::new(ClientMatcher::build(&cfg.clients)),
		filtering_enabled: cfg.filtering.enabled,
		blocking_mode: cfg.filtering.blocking_mode,
		block_v4: cfg.filtering.custom_block_ipv4,
		block_v6: cfg.filtering.custom_block_ipv6,
		blocked_ttl: cfg.filtering.blocked_ttl_secs,
	}
}

fn cache_settings(cfg: &Config) -> CacheSettings {
	CacheSettings {
		enabled: cfg.cache.enabled,
		capacity: cfg.cache.size,
		min_ttl: cfg.cache.min_ttl_secs,
		max_ttl: cfg.cache.max_ttl_secs,
		stale_max_age: cfg.cache.optimistic_max_age_secs,
	}
}

fn query_log_settings(cfg: &Config) -> QueryLogSettings {
	QueryLogSettings {
		enabled: cfg.query_log.enabled,
		anonymize: cfg.privacy.anonymize_client_ips,
	}
}

fn stats_settings(cfg: &Config) -> StatsSettings {
	StatsSettings {
		enabled: cfg.stats.enabled,
		anonymize: cfg.privacy.anonymize_client_ips,
		retention_days: cfg.stats.retention_days,
	}
}

/// build the engine + cache/log/stats at startup from config.
///
/// # Errors
///
/// returns an error if the upstream pool cannot be built.
pub async fn build_engine(cfg: &Config, paths: &Paths) -> anyhow::Result<Arc<Engine>> {
	let (filter, _counts) = compile_filters(&cfg.filtering, paths);
	let pool = build_pool(cfg, None).await?;
	let state = engine_state(cfg, Arc::new(filter), Arc::new(pool));
	let cache = Arc::new(DnsCache::new(cache_settings(cfg)));
	cache.set_store_summaries(cfg.query_log.enabled);
	let log = Arc::new(QueryLog::new(query_log_settings(cfg)));
	let stats = Arc::new(Stats::new(stats_settings(cfg)));
	Ok(Engine::new(state, cache, log, stats))
}

/// validate, persist, and hot-apply a new configuration, rebuilding only what it changes.
///
/// # Errors
///
/// returns an error, leaving the live configuration unchanged, if validation, building the pool, or
/// saving fails.
pub async fn apply_config(state: &AppState, mut new_cfg: Config) -> anyhow::Result<()> {
	new_cfg.upstreams.normalize();
	new_cfg.validate().context("config validation")?;

	let old_cfg = state.config.read().await.clone();

	// build and persist before changing live state.
	let filter = if same_rules(&old_cfg.filtering, &new_cfg.filtering) {
		state.engine.filter_snapshot()
	} else {
		let (filtering, paths) = (new_cfg.filtering.clone(), state.paths.clone());
		let (filter, counts) =
			tokio::task::spawn_blocking(move || compile_filters(&filtering, &paths))
				.await
				.context("compiling filters")?;
		for l in new_cfg.filtering.lists.iter_mut() {
			if let Some((_, n)) = counts.iter().find(|(id, _)| *id == l.id) {
				l.rule_count = *n;
			}
		}
		Arc::new(filter)
	};
	let pool = if old_cfg.upstreams == new_cfg.upstreams {
		state.engine.pool()
	} else {
		Arc::new(build_pool(&new_cfg, Some(state.engine.pool().as_ref())).await?)
	};
	let engine_state = engine_state(&new_cfg, filter, pool);
	new_cfg.save(&state.paths.config).context("saving config")?;
	state.engine.swap_state(engine_state);

	let cache = state.engine.cache();
	cache.reconfigure(cache_settings(&new_cfg));
	cache.set_store_summaries(new_cfg.query_log.enabled);
	state.engine.log().reconfigure(query_log_settings(&new_cfg));
	state.engine.stats().reconfigure(stats_settings(&new_cfg));

	*state.config.write().await = new_cfg;
	Ok(())
}

/// ensure the data directory and lists subdirectory exist.
///
/// # Errors
///
/// returns an error if a directory cannot be created.
pub fn ensure_dirs(paths: &Paths) -> anyhow::Result<()> {
	std::fs::create_dir_all(&paths.data_dir)
		.with_context(|| format!("creating data dir {}", paths.data_dir.display()))?;
	std::fs::create_dir_all(&paths.lists_dir)
		.with_context(|| format!("creating lists dir {}", paths.lists_dir.display()))?;
	// protect stored credentials and query history.
	restrict_to_owner(&paths.data_dir);
	restrict_to_owner(&paths.lists_dir);
	Ok(())
}

/// set `0700` (owner-only) on a directory. no-op on non-Unix; best-effort.
#[cfg(unix)]
fn restrict_to_owner(path: &std::path::Path) {
	use std::os::unix::fs::PermissionsExt;
	let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
}
#[cfg(not(unix))]
fn restrict_to_owner(_path: &std::path::Path) {}

/// overwrites the binds in `cfg` with any set in the environment, for testing on non-privileged
/// ports without editing config.
pub fn apply_env_overrides(cfg: &mut Config) {
	if let Ok(v) = std::env::var("BULWARK_DNS_BIND") {
		if let Ok(addr) = v.parse() {
			cfg.server.dns_bind = vec![addr];
		}
	}
	if let Ok(v) = std::env::var("BULWARK_HTTP_BIND") {
		if let Ok(addr) = v.parse() {
			cfg.server.http_bind = addr;
		}
	}
}

/// helper used by the lists API to write list text to disk.
///
/// # Errors
///
/// returns an error if the file cannot be written.
pub fn write_list_text(paths: &Paths, id: u32, text: &str) -> std::io::Result<()> {
	std::fs::write(paths.list_file(id), text)
}
