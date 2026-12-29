//! Bulwark DNS and HTTP server.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use bulwark::app::{self, AppState, Paths};
use bulwark::{api, assets, auth, persist};
use bulwark_config::Config;
use bulwark_engine::querylog::QueryLog;
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// threads that run everything but UDP queries that need no upstream, which have their own. a home network
/// keeps one of them busy at most, and the second keeps going while a request to the web UI takes longer.
const WORKER_THREADS: usize = 2;

/// makes glibc return the memory of large allocations, such as a replaced filter, as soon as they are
/// freed. by default it learns to keep them, and gives threads separate heaps that each hold on to more.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn tune_allocator() {
	const LARGE_ALLOCATION: libc::c_int = 128 * 1024;
	for (parameter, value) in [
		(libc::M_ARENA_MAX, 1),
		(libc::M_MMAP_THRESHOLD, LARGE_ALLOCATION),
		(libc::M_TRIM_THRESHOLD, LARGE_ALLOCATION),
	] {
		// SAFETY: these parameters may be set to any value at any time.
		unsafe { libc::mallopt(parameter, value) };
	}
}

fn main() -> anyhow::Result<()> {
	#[cfg(all(target_os = "linux", target_env = "gnu"))]
	tune_allocator();
	tokio::runtime::Builder::new_multi_thread()
		.worker_threads(WORKER_THREADS)
		.enable_all()
		.build()
		.context("starting the runtime")?
		.block_on(run())
}

async fn run() -> anyhow::Result<()> {
	init_tracing();

	let data_dir = std::env::var("BULWARK_DATA_DIR")
		.map(PathBuf::from)
		.unwrap_or_else(|_| PathBuf::from("data"));
	let paths = Arc::new(Paths::new(data_dir));
	app::ensure_dirs(&paths)?;

	let mut config = Config::load_or_default(&paths.config).context("loading config")?;
	app::apply_env_overrides(&mut config);
	// persist the initial signing secret so sessions survive restarts.
	let mut needs_save = !paths.config.exists();
	if config.auth.session_secret.is_none() {
		config.auth.session_secret = Some(auth::generate_secret());
		needs_save = true;
	}
	if needs_save {
		config.save(&paths.config).context("writing config")?;
	}
	let sessions = Arc::new(auth::SessionSigner::new(
		config
			.auth
			.session_secret
			.as_deref()
			.expect("session secret set above"),
		Duration::from_secs(auth::SESSION_TTL_SECS),
	));

	tracing::info!(data_dir = %paths.data_dir.display(), "starting bulwark");

	let (engine, filter_sources, config) = app::build_engine(config, &paths)?;

	if config.stats.persist {
		persist::load_stats(&paths.stats, &engine);
	}

	persist::load_cache(&paths.cache_snapshot, &engine);

	let old_log = paths.data_dir.join("querylog.db");
	if old_log.exists() {
		tracing::info!(path = %old_log.display(), "no longer used; the query log starts anew");
	}

	let config = Arc::new(tokio::sync::RwLock::new(config));
	let state = AppState {
		engine: engine.clone(),
		config: config.clone(),
		paths: paths.clone(),
		sessions,
		filter_sources: Arc::new(tokio::sync::Mutex::new(filter_sources)),
		update_lock: Arc::new(tokio::sync::Mutex::new(())),
	};

	persist::spawn_stats_snapshotter(engine.clone(), paths.stats.clone(), config.clone());
	persist::spawn_cache_snapshotter(engine.clone(), paths.cache_snapshot.clone());
	persist::spawn_querylog_writer(engine.clone());
	persist::spawn_querylog_pruner(engine.clone(), config.clone());

	let dns_binds = config.read().await.server.dns_bind.clone();
	match bulwark_engine::server::spawn(engine.clone(), &dns_binds).await {
		Ok(()) => {}
		Err(e) => {
			// keep the web UI available when a DNS bind fails.
			tracing::error!(error = %e, "failed to bind DNS listeners (web UI still starts)");
		}
	}

	let http_bind = config.read().await.server.http_bind;
	let app = api::router(state.clone()).merge(assets::router());

	let listener = tokio::net::TcpListener::bind(http_bind)
		.await
		.with_context(|| format!("binding HTTP {http_bind}"))?;
	tracing::info!(%http_bind, "web UI + API listening");

	let shutdown_engine = engine.clone();
	let shutdown_paths = paths.clone();
	let shutdown_cfg = config.clone();
	axum::serve(listener, app.into_make_service())
		.with_graceful_shutdown(async move {
			shutdown_signal().await;
			tracing::info!("shutting down; persisting query log, stats + cache");
			let flushed = persist::with_query_log(&shutdown_engine, QueryLog::flush).await;
			if let Err(e) = flushed {
				tracing::warn!(error = %e, "writing the query log failed");
			}
			if shutdown_cfg.read().await.stats.persist {
				persist::save_stats(&shutdown_paths.stats, &shutdown_engine);
			}
			persist::save_cache(&shutdown_paths.cache_snapshot, &shutdown_engine);
		})
		.await
		.context("http server error")?;

	Ok(())
}

fn init_tracing() {
	let filter: Option<Targets> = std::env::var("BULWARK_LOG")
		.ok()
		.and_then(|directives| directives.parse().ok());
	let filter = filter.unwrap_or_else(|| Targets::new().with_default(LevelFilter::INFO));
	tracing_subscriber::registry()
		.with(filter)
		.with(tracing_subscriber::fmt::layer())
		.init();
}

async fn shutdown_signal() {
	let ctrl_c = async {
		tokio::signal::ctrl_c().await.ok();
	};
	#[cfg(unix)]
	let terminate = async {
		if let Ok(mut sig) =
			tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
		{
			sig.recv().await;
		}
	};
	#[cfg(not(unix))]
	let terminate = std::future::pending::<()>();

	tokio::select! {
		_ = ctrl_c => {},
		_ = terminate => {},
	}
}
