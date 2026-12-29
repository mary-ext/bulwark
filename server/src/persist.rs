//! background writers, retention, and snapshots.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bulwark_engine::querylog::QueryLogEntry;
use bulwark_engine::Engine;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use crate::store::{run_blocking, QueryStore};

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

fn now_ms() -> i64 {
	SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.map(|d| d.as_millis() as i64)
		.unwrap_or(0)
}

// #region query log

/// query-log backpressure bound.
pub const QUERYLOG_CHANNEL_CAP: usize = 512;

/// entries written at once.
const QUERYLOG_BATCH: usize = 512;

/// longest that an entry waits to be written. writing them one by one would cost more than answering
/// the queries, and wear out flash storage.
const QUERYLOG_WRITE_INTERVAL: Duration = Duration::from_secs(10);

/// the background task that writes log entries into the store.
#[derive(Debug, Clone)]
pub struct QueryLogWriter {
	flushes: mpsc::Sender<oneshot::Sender<()>>,
}

impl QueryLogWriter {
	/// spawns a writer for the entries sent to `entries`.
	pub fn spawn(store: Arc<QueryStore>, entries: mpsc::Receiver<QueryLogEntry>) -> Self {
		let (flushes, requests) = mpsc::channel(1);
		tokio::spawn(write_entries(store, entries, requests));
		Self { flushes }
	}

	/// waits until everything logged so far is in the store.
	pub async fn flush(&self) {
		let (done, flushed) = oneshot::channel();
		if self.flushes.send(done).await.is_ok() {
			let _ = flushed.await;
		}
	}
}

async fn write_entries(
	store: Arc<QueryStore>,
	mut entries: mpsc::Receiver<QueryLogEntry>,
	mut flushes: mpsc::Receiver<oneshot::Sender<()>>,
) {
	let mut batch = Vec::new();
	let mut deadline = Instant::now();
	loop {
		let is_first = batch.is_empty();
		let room = QUERYLOG_BATCH - batch.len();
		let mut is_closed = false;
		let mut flush = None;
		tokio::select! {
			received = entries.recv_many(&mut batch, room) => {
				is_closed = received == 0;
				if is_first {
					deadline = Instant::now() + QUERYLOG_WRITE_INTERVAL;
				}
				if !is_closed && batch.len() < QUERYLOG_BATCH {
					continue;
				}
			}
			Some(done) = flushes.recv() => {
				while let Ok(entry) = entries.try_recv() {
					batch.push(entry);
				}
				flush = Some(done);
			}
			() = tokio::time::sleep_until(deadline), if !is_first => {}
		}
		if !batch.is_empty() {
			let (store, batch) = (store.clone(), std::mem::take(&mut batch));
			let written = run_blocking(async move { store.insert_batch(&batch).await }).await;
			if let Err(e) = written {
				tracing::warn!(error = %e, "query log batch insert failed");
			}
		}
		if let Some(done) = flush {
			let _ = done.send(());
		}
		if is_closed {
			return;
		}
	}
}

/// periodically delete query-log entries older than the retention window.
pub fn spawn_querylog_pruner(
	store: Arc<QueryStore>,
	config: Arc<tokio::sync::RwLock<bulwark_config::Config>>,
) -> tokio::task::JoinHandle<()> {
	tokio::spawn(async move {
		let mut tick = tokio::time::interval(Duration::from_secs(3600));
		tick.tick().await; // skip immediate
		loop {
			tick.tick().await;
			let retention = config.read().await.query_log.retention_days;
			if retention == 0 {
				continue;
			}
			let cutoff = now_ms() - i64::from(retention) * 86_400_000;
			let store = store.clone();
			match run_blocking(async move { store.delete_older_than(cutoff).await }).await {
				Ok(n) if n > 0 => tracing::debug!(removed = n, "pruned old query-log entries"),
				Ok(_) => {}
				Err(e) => tracing::warn!(error = %e, "query log prune failed"),
			}
		}
	})
}

// #endregion

// #region snapshots

/// how often statistics are written while running.
const STATS_SNAPSHOT_INTERVAL: Duration = Duration::from_secs(300);

/// how often the DNS cache is written while running. it is only read after a restart, and a clean
/// shutdown writes it too.
const CACHE_SNAPSHOT_INTERVAL: Duration = Duration::from_secs(3600);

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
) -> tokio::task::JoinHandle<()> {
	tokio::spawn(async move {
		let mut tick = tokio::time::interval(STATS_SNAPSHOT_INTERVAL);
		tick.tick().await; // skip the immediate tick.
		loop {
			tick.tick().await;
			if config.read().await.stats.persist {
				save_stats(&path, &engine);
			}
		}
	})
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
pub fn spawn_cache_snapshotter(engine: Arc<Engine>, path: PathBuf) -> tokio::task::JoinHandle<()> {
	tokio::spawn(async move {
		let mut tick = tokio::time::interval(CACHE_SNAPSHOT_INTERVAL);
		tick.tick().await; // skip the immediate tick.
		loop {
			tick.tick().await;
			save_cache(&path, &engine);
		}
	})
}

// #endregion

#[cfg(test)]
mod tests {
	use bulwark_engine::clients::ClientMatcher;
	use bulwark_engine::querylog::LogFilter;

	use super::*;
	use crate::store::PageRange;

	async fn stored(store: &QueryStore) -> usize {
		let range = PageRange {
			offset: 0,
			limit: 1,
		};
		store
			.query(&LogFilter::default(), range, &ClientMatcher::default())
			.await
			.unwrap()
			.total
	}

	#[tokio::test]
	async fn writes_entries_in_batches_or_on_request() {
		let store = Arc::new(QueryStore::open(":memory:").await.unwrap());
		let (tx, rx) = mpsc::channel(QUERYLOG_CHANNEL_CAP);
		let writer = QueryLogWriter::spawn(store.clone(), rx);
		writer.flush().await;

		tx.send(QueryLogEntry::empty()).await.unwrap();
		tokio::time::sleep(Duration::from_millis(50)).await;
		assert_eq!(stored(&store).await, 0, "waits for more");
		writer.flush().await;
		assert_eq!(stored(&store).await, 1);

		for _ in 0..QUERYLOG_BATCH {
			tx.send(QueryLogEntry::empty()).await.unwrap();
		}
		while stored(&store).await == 1 {
			tokio::time::sleep(Duration::from_millis(5)).await;
		}
		assert_eq!(stored(&store).await, 1 + QUERYLOG_BATCH);
	}
}
