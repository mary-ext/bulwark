//! applies configuration changes to a running engine.

use std::sync::Arc;
use std::time::Duration;

use bulwark::app::{apply_config, build_engine, ensure_dirs, write_list_text, AppState, Paths};
use bulwark::auth::{generate_secret, SessionSigner};
use bulwark::persist::QueryLogWriter;
use bulwark::store::QueryStore;
use bulwark_config::{Config, FilterListConfig};
use bulwark_filter::rule::ClientInfo;
use bulwark_wire::consts::TYPE_A;

async fn state_in(dir: &std::path::Path) -> AppState {
	let paths = Paths::new(dir.to_path_buf());
	ensure_dirs(&paths).unwrap();
	write_list_text(&paths, 1, "||old.test^").unwrap();
	let mut config = Config::default();
	config.filtering.lists.push(FilterListConfig {
		id: 1,
		name: "list".into(),
		url: None,
		enabled: true,
		rule_count: 0,
		last_updated: None,
	});
	let (engine, sources, config) = build_engine(config, &paths).unwrap();
	let store = Arc::new(QueryStore::open(":memory:").await.unwrap());
	let (_, entries) = tokio::sync::mpsc::channel(1);
	AppState {
		engine,
		paths: Arc::new(paths),
		sessions: Arc::new(SessionSigner::new(
			&generate_secret(),
			Duration::from_secs(1),
		)),
		log_writer: QueryLogWriter::spawn(store.clone(), entries),
		store,
		filter_sources: Arc::new(tokio::sync::Mutex::new(sources)),
		update_lock: Arc::default(),
		config: Arc::new(tokio::sync::RwLock::new(config)),
	}
}

fn blocks(state: &AppState, domain: &str) -> bool {
	let filter = state.engine.filter_snapshot();
	filter
		.check(domain, TYPE_A, &ClientInfo::default())
		.is_blocked()
}

#[tokio::test]
async fn rebuilds_only_what_changed() {
	let dir = tempfile::tempdir().unwrap();
	let state = state_in(dir.path()).await;
	let (filter, pool) = (state.engine.filter_snapshot(), state.engine.pool());
	assert_eq!(state.config.read().await.filtering.lists[0].rule_count, 1);

	let mut config = state.config.read().await.clone();
	config.privacy.anonymize_client_ips = true;
	config.filtering.blocked_ttl_secs = 77;
	apply_config(&state, config.clone()).await.unwrap();
	assert!(Arc::ptr_eq(&filter, &state.engine.filter_snapshot()));
	assert!(Arc::ptr_eq(&pool, &state.engine.pool()));

	config.filtering.custom_rules = "||custom.test^".into();
	apply_config(&state, config.clone()).await.unwrap();
	assert!(blocks(&state, "custom.test") && blocks(&state, "old.test"));
	assert_eq!(state.config.read().await.filtering.lists[0].rule_count, 1);
	assert!(Arc::ptr_eq(&pool, &state.engine.pool()));

	config.upstreams.servers = "9.9.9.9".into();
	apply_config(&state, config).await.unwrap();
	assert!(!Arc::ptr_eq(&pool, &state.engine.pool()));
}

#[tokio::test]
async fn picks_up_list_text_left_by_an_interrupted_refresh() {
	let dir = tempfile::tempdir().unwrap();
	let state = state_in(dir.path()).await;
	write_list_text(&state.paths, 1, "||refreshed.test^").unwrap();

	let config = state.config.read().await.clone();
	apply_config(&state, config).await.unwrap();

	assert!(blocks(&state, "refreshed.test") && !blocks(&state, "old.test"));
}
