//! background writers, retention, and snapshots.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bulwark_engine::querylog::QueryLog;
use bulwark_engine::{now_ms, Engine};
use tokio::task::spawn_blocking;

/// atomically replaces a file's contents.
///
/// # Errors
///
/// returns an error, leaving the old contents in place, if writing fails.
pub fn write_atomic(path: &Path, contents: impl AsRef<[u8]>) -> io::Result<()> {
	let tmp = path.with_added_extension("tmp");
	std::fs::write(&tmp, contents)?;
	std::fs::rename(&tmp, path)
}

// #region query log

/// longest that an entry waits to be written, which is also what a crash may lose. the disk is used
/// sparingly because it may be flash storage.
const QUERYLOG_WRITE_INTERVAL: Duration = Duration::from_secs(60);

/// how often expired entries are looked for.
const QUERYLOG_PRUNE_INTERVAL: Duration = Duration::from_secs(3600);

/// runs `work` on the engine's query log, off the async runtime.
///
/// # Errors
///
/// returns the error that `work` returns.
pub async fn with_query_log<T: Send + 'static>(
	engine: &Arc<Engine>,
	work: impl FnOnce(&QueryLog) -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
	let engine = engine.clone();
	spawn_blocking(move || work(engine.log()))
		.await
		.unwrap_or_else(|e| Err(io::Error::other(e)))
}

/// periodically writes new query-log entries.
pub fn spawn_querylog_writer(engine: Arc<Engine>) {
	tokio::spawn(async move {
		loop {
			engine.log().wait_for_batch(QUERYLOG_WRITE_INTERVAL).await;
			while let Err(e) = with_query_log(&engine, QueryLog::flush).await {
				tracing::warn!(error = %e, "writing the query log failed");
				tokio::time::sleep(QUERYLOG_WRITE_INTERVAL).await;
			}
		}
	});
}

/// periodically deletes query-log entries older than the retention window.
pub fn spawn_querylog_pruner(
	engine: Arc<Engine>,
	config: Arc<tokio::sync::RwLock<bulwark_config::Config>>,
) {
	tokio::spawn(async move {
		let mut tick = tokio::time::interval(QUERYLOG_PRUNE_INTERVAL);
		loop {
			tick.tick().await;
			let retention = config.read().await.query_log.retention_days;
			if retention == 0 {
				continue;
			}
			let cutoff = now_ms() - i64::from(retention) * 86_400_000;
			let removed = with_query_log(&engine, move |log| log.remove_older_than(cutoff)).await;
			if let Err(e) = removed {
				tracing::warn!(error = %e, "deleting expired query-log entries failed");
			}
		}
	});
}

// #endregion

// #region snapshots

/// how often statistics are written while running.
const STATS_SNAPSHOT_INTERVAL: Duration = Duration::from_secs(300);

/// how often the DNS cache is written while running. it is only read after a restart, and a clean
/// shutdown writes it too.
const CACHE_SNAPSHOT_INTERVAL: Duration = Duration::from_secs(3600);

/// calls `save` where it may wait for the disk.
async fn save_off_runtime(save: fn(&Path, &Engine), path: &Path, engine: &Arc<Engine>) {
	let (path, engine) = (path.to_path_buf(), engine.clone());
	if let Err(e) = spawn_blocking(move || save(&path, &engine)).await {
		tracing::warn!(error = %e, "saving a snapshot failed");
	}
}

/// restores persisted statistics and cache counters.
pub fn load_stats(path: &Path, engine: &Engine) {
	if let Ok(text) = std::fs::read_to_string(path) {
		let cache_counters = engine.stats().import(&text);
		engine.cache().seed_counters(cache_counters);
	}
}

/// writes a snapshot of the statistics.
pub fn save_stats(path: &Path, engine: &Engine) {
	let json = engine.stats().export(engine.cache().counters());
	if let Err(e) = write_atomic(path, json) {
		tracing::warn!(error = %e, "saving statistics failed");
	}
}

/// periodically snapshot statistics to disk.
pub fn spawn_stats_snapshotter(
	engine: Arc<Engine>,
	path: PathBuf,
	config: Arc<tokio::sync::RwLock<bulwark_config::Config>>,
) {
	tokio::spawn(async move {
		let mut tick = tokio::time::interval(STATS_SNAPSHOT_INTERVAL);
		tick.tick().await; // skip the immediate tick.
		loop {
			tick.tick().await;
			if config.read().await.stats.persist {
				save_off_runtime(save_stats, &path, &engine).await;
			}
		}
	});
}

/// restores a cache snapshot after cache configuration is applied.
pub fn load_cache(path: &Path, engine: &Engine) {
	let Ok(blob) = std::fs::read(path) else {
		return; // no snapshot yet (or unreadable) — start cold.
	};
	let n = engine.cache().import_snapshot(&blob);
	if n > 0 {
		tracing::info!(entries = n, "restored DNS cache from snapshot");
	}
}

/// writes a snapshot of the DNS cache unless caching is disabled.
pub fn save_cache(path: &Path, engine: &Engine) {
	if !engine.cache().is_enabled() {
		return;
	}
	if let Err(e) = write_atomic(path, engine.cache().export_snapshot()) {
		tracing::warn!(error = %e, "saving the DNS cache failed");
	}
}

/// periodically snapshot the DNS cache to disk.
pub fn spawn_cache_snapshotter(engine: Arc<Engine>, path: PathBuf) {
	tokio::spawn(async move {
		let mut tick = tokio::time::interval(CACHE_SNAPSHOT_INTERVAL);
		tick.tick().await; // skip the immediate tick.
		loop {
			tick.tick().await;
			save_off_runtime(save_cache, &path, &engine).await;
		}
	});
}

// #endregion
