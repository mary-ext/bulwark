//! application state and configuration application.

use std::fs::File;
use std::io::{self, BufReader};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::Context;
use bulwark_config::{Config, FilteringConfig};
use bulwark_engine::block::BlockSettings;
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
use crate::persist::write_atomic;

/// filesystem layout under the data directory.
#[derive(Debug, Clone)]
pub struct Paths {
	/// root of the layout.
	pub data_dir: PathBuf,
	/// YAML configuration.
	pub config: PathBuf,
	/// stored filter-list text.
	pub lists_dir: PathBuf,
	/// query log.
	pub querylog_dir: PathBuf,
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
			querylog_dir: data_dir.join("querylog"),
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
	/// what the live filter was compiled from.
	pub filter_sources: Arc<tokio::sync::Mutex<FilterSources>>,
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
			let added = File::open(paths.list_file(l.id))
				.and_then(|file| c.read_list(l.id, &l.name, BufReader::new(file)));
			match added {
				Ok(_) => {}
				Err(e) if e.kind() == io::ErrorKind::NotFound => {} // not downloaded yet.
				Err(e) => tracing::warn!(list = l.id, error = %e, "failed to read filter list"),
			}
		}
	}
	let (engine, stats) = c.build();
	let counts = stats.iter().map(|s| (s.list_id, s.rules)).collect();
	(engine, counts)
}

/// updates the rule count of every list that was compiled.
fn with_rule_counts(mut filtering: FilteringConfig, counts: &[(u32, usize)]) -> FilteringConfig {
	for list in &mut filtering.lists {
		if let Some((_, rules)) = counts.iter().find(|(id, _)| *id == list.id) {
			list.rule_count = *rules;
		}
	}
	filtering
}

/// identifies everything a filter was compiled from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterSources {
	custom_rules: String,
	/// id of each enabled list, with the modification time and size of its text.
	lists: Vec<(u32, Option<(SystemTime, u64)>)>,
}

impl FilterSources {
	/// reads the current state of the sources. a filter compiled afterwards is at least as recent.
	fn read(filtering: &FilteringConfig, paths: &Paths) -> Self {
		let version = |id: u32| {
			let metadata = std::fs::metadata(paths.list_file(id)).ok()?;
			Some((metadata.modified().ok()?, metadata.len()))
		};
		let enabled = filtering.lists.iter().filter(|l| l.enabled);
		Self {
			custom_rules: filtering.custom_rules.clone(),
			lists: enabled.map(|l| (l.id, version(l.id))).collect(),
		}
	}
}

/// builds the enabled upstream pool, preserving compatible prior health.
///
/// # Errors
///
/// returns an error if an upstream spec is invalid.
pub fn build_pool(cfg: &Config, prev: Option<&UpstreamPool>) -> anyhow::Result<UpstreamPool> {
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
	};
	let pool = UpstreamPool::build(&entries, settings).context("building upstream pool")?;
	if let Some(prev) = prev {
		pool.adopt_health_from(prev);
	}
	Ok(pool)
}

fn engine_state(cfg: &Config, filter: Arc<FilterEngine>, pool: Arc<UpstreamPool>) -> EngineState {
	EngineState {
		filter,
		pool,
		clients: Arc::new(ClientMatcher::build(&cfg.clients)),
		filtering_enabled: cfg.filtering.enabled,
		blocking: BlockSettings {
			mode: cfg.filtering.blocking_mode,
			v4: cfg.filtering.custom_block_ipv4,
			v6: cfg.filtering.custom_block_ipv6,
			ttl: cfg.filtering.blocked_ttl_secs,
		},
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

/// build the engine + cache/log/stats at startup from config. also returns what its filter was
/// compiled from, and the config with up-to-date rule counts.
///
/// # Errors
///
/// returns an error if an upstream spec is invalid or the query log cannot be opened.
pub fn build_engine(
	mut cfg: Config,
	paths: &Paths,
) -> anyhow::Result<(Arc<Engine>, FilterSources, Config)> {
	let sources = FilterSources::read(&cfg.filtering, paths);
	let (filter, counts) = compile_filters(&cfg.filtering, paths);
	cfg.filtering = with_rule_counts(cfg.filtering, &counts);
	let pool = build_pool(&cfg, None)?;
	let state = engine_state(&cfg, Arc::new(filter), Arc::new(pool));
	let cache = Arc::new(DnsCache::new(cache_settings(&cfg)));
	let log = if cfg.query_log.persist {
		QueryLog::open(paths.querylog_dir.clone(), query_log_settings(&cfg))
			.context("opening the query log")?
	} else {
		QueryLog::in_memory(query_log_settings(&cfg))
	};
	let stats = Arc::new(Stats::new(stats_settings(&cfg)));
	Ok((
		Engine::new(state, cache, Arc::new(log), stats),
		sources,
		cfg,
	))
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

	let old_upstreams = state.config.read().await.upstreams.clone();

	// build and persist before changing live state.
	let sources = FilterSources::read(&new_cfg.filtering, &state.paths);
	let filter = if *state.filter_sources.lock().await == sources {
		state.engine.filter_snapshot()
	} else {
		let (filtering, paths) = (new_cfg.filtering.clone(), state.paths.clone());
		let (filter, counts) =
			tokio::task::spawn_blocking(move || compile_filters(&filtering, &paths))
				.await
				.context("compiling filters")?;
		new_cfg.filtering = with_rule_counts(new_cfg.filtering, &counts);
		Arc::new(filter)
	};
	let pool = if old_upstreams == new_cfg.upstreams {
		state.engine.pool()
	} else {
		Arc::new(build_pool(&new_cfg, Some(state.engine.pool().as_ref()))?)
	};
	let engine_state = engine_state(&new_cfg, filter, pool);
	// from here on nothing may wait, since a request can be cancelled wherever it does.
	let mut live_sources = state.filter_sources.lock().await;
	let mut live_cfg = state.config.write().await;
	new_cfg.save(&state.paths.config).context("saving config")?;
	state.engine.swap_state(engine_state);
	*live_sources = sources;

	state.engine.cache().reconfigure(cache_settings(&new_cfg));
	state.engine.log().reconfigure(query_log_settings(&new_cfg));
	state.engine.stats().reconfigure(stats_settings(&new_cfg));

	*live_cfg = new_cfg;
	Ok(())
}

/// ensure the data directory and its subdirectories exist.
///
/// # Errors
///
/// returns an error if a directory cannot be created.
pub fn ensure_dirs(paths: &Paths) -> anyhow::Result<()> {
	std::fs::create_dir_all(&paths.data_dir)
		.with_context(|| format!("creating data dir {}", paths.data_dir.display()))?;
	std::fs::create_dir_all(&paths.lists_dir)
		.with_context(|| format!("creating lists dir {}", paths.lists_dir.display()))?;
	std::fs::create_dir_all(&paths.querylog_dir)
		.with_context(|| format!("creating query log dir {}", paths.querylog_dir.display()))?;
	// protect stored credentials and query history.
	restrict_to_owner(&paths.data_dir);
	restrict_to_owner(&paths.lists_dir);
	restrict_to_owner(&paths.querylog_dir);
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
pub fn write_list_text(paths: &Paths, id: u32, text: impl AsRef<[u8]>) -> std::io::Result<()> {
	// never expose a partial list to a concurrent compile.
	write_atomic(&paths.list_file(id), text)
}
