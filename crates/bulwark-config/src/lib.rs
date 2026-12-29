//! serde-backed configuration and YAML persistence.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::Path;

use serde::{Deserialize, Deserializer, Serialize};

mod defaults;
use defaults::{
	btrue, default_block_ipv4, default_block_ipv6, default_bootstrap, default_cache_size,
	default_dns_bind, default_http_bind, default_log_retention_days, default_max_ttl,
	default_stats_days, default_upstreams, five, one, ten,
};

// #region errors

/// failure to load, validate, or save the configuration.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
	/// the config file could not be read or written.
	#[error("i/o error: {0}")]
	Io(#[from] std::io::Error),
	/// the config file is not valid YAML or does not fit the schema.
	#[error("yaml error: {0}")]
	Yaml(#[from] serde_yaml::Error),
	/// a value violates a configuration invariant.
	#[error("invalid config: {0}")]
	Invalid(String),
}

// #endregion

// #region schema

/// current on-disk schema version.
pub const SCHEMA_VERSION: u32 = 1;

/// root configuration.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Config {
	/// on-disk schema version.
	#[serde(default = "one")]
	pub version: u32,
	/// listen addresses.
	#[serde(default)]
	pub server: ServerConfig,
	/// upstream resolvers.
	#[serde(default)]
	pub upstreams: UpstreamsConfig,
	/// response cache.
	#[serde(default)]
	pub cache: CacheConfig,
	/// blocking and rewriting.
	#[serde(default)]
	pub filtering: FilteringConfig,
	/// named clients.
	#[serde(default)]
	pub clients: Vec<ClientConfig>,
	/// query-log collection and retention.
	#[serde(default)]
	pub query_log: QueryLogConfig,
	/// statistics collection and retention.
	#[serde(default)]
	pub stats: StatsConfig,
	/// privacy settings.
	#[serde(default)]
	pub privacy: PrivacyConfig,
	/// admin credentials.
	#[serde(default)]
	pub auth: AuthConfig,
}

impl Default for Config {
	fn default() -> Self {
		Self {
			version: SCHEMA_VERSION,
			server: ServerConfig::default(),
			upstreams: UpstreamsConfig::default(),
			cache: CacheConfig::default(),
			filtering: FilteringConfig::default(),
			clients: Vec::new(),
			query_log: QueryLogConfig::default(),
			stats: StatsConfig::default(),
			privacy: PrivacyConfig::default(),
			auth: AuthConfig::default(),
		}
	}
}

/// listener settings.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ServerConfig {
	/// addresses to serve plain DNS on (UDP + TCP).
	#[serde(default = "default_dns_bind")]
	#[schema(value_type = Vec<String>)]
	pub dns_bind: Vec<SocketAddr>,
	/// address to serve the web UI + API on.
	#[serde(default = "default_http_bind")]
	#[schema(value_type = String)]
	pub http_bind: SocketAddr,
	/// per-client query rate limit (queries/sec); 0 disables.
	#[serde(default)]
	pub ratelimit: u32,
}

impl Default for ServerConfig {
	fn default() -> Self {
		Self {
			dns_bind: default_dns_bind(),
			http_bind: default_http_bind(),
			ratelimit: 0,
		}
	}
}

/// upstream resolver settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct UpstreamsConfig {
	/// upstream specs, one per line. blank and `#`-prefixed lines are ignored.
	#[serde(default = "default_upstreams", deserialize_with = "de_upstreams")]
	pub servers: String,
	/// Plain-DNS bootstrap servers for resolving DoT/DoH/DoQ hostnames.
	#[serde(default = "default_bootstrap")]
	#[schema(value_type = Vec<String>)]
	pub bootstrap: Vec<SocketAddr>,
	/// per-attempt query timeout (seconds).
	#[serde(default = "five")]
	pub timeout_secs: u64,
}

impl Default for UpstreamsConfig {
	fn default() -> Self {
		Self {
			servers: default_upstreams(),
			bootstrap: default_bootstrap(),
			timeout_secs: 5,
		}
	}
}

impl UpstreamsConfig {
	/// returns trimmed, active upstream specs.
	pub fn active_specs(&self) -> impl Iterator<Item = &str> {
		self.servers
			.lines()
			.map(str::trim)
			.filter(|l| !l.is_empty() && !l.starts_with('#'))
	}

	/// trims lines and collapses consecutive blank lines.
	pub fn normalize(&mut self) {
		let mut out = String::with_capacity(self.servers.len());
		let mut blanks = 0u32;
		for line in self.servers.lines() {
			let line = line.trim();
			if line.is_empty() {
				blanks += 1;
				if blanks > 1 {
					continue;
				}
			} else {
				blanks = 0;
			}
			out.push_str(line);
			out.push('\n');
		}
		let trimmed = out.trim_matches('\n');
		self.servers = if trimmed.is_empty() {
			String::new()
		} else {
			format!("{trimmed}\n")
		};
	}
}

/// resets legacy non-string upstream values to the default.
fn de_upstreams<'de, D>(de: D) -> Result<String, D::Error>
where
	D: Deserializer<'de>,
{
	Ok(match serde_yaml::Value::deserialize(de)? {
		serde_yaml::Value::String(s) => s,
		_ => default_upstreams(),
	})
}

/// response cache settings.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CacheConfig {
	/// whether responses are cached.
	#[serde(default = "btrue")]
	pub enabled: bool,
	/// maximum number of cached entries.
	#[serde(default = "default_cache_size")]
	pub size: usize,
	/// clamp lower bound for TTLs (seconds).
	#[serde(default)]
	pub min_ttl_secs: u32,
	/// clamp upper bound for TTLs (seconds); 0 means "no upper clamp".
	#[serde(default = "default_max_ttl")]
	pub max_ttl_secs: u32,
	/// maximum age past expiry for serve-stale; 0 disables it.
	#[serde(default)]
	pub optimistic_max_age_secs: u32,
}

impl Default for CacheConfig {
	fn default() -> Self {
		Self {
			enabled: true,
			size: default_cache_size(),
			min_ttl_secs: 0,
			max_ttl_secs: default_max_ttl(),
			optimistic_max_age_secs: 0,
		}
	}
}

/// how blocked queries are answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BlockingMode {
	/// respond with NXDOMAIN.
	#[default]
	NxDomain,
	/// respond with 0.0.0.0 / :: (null IP).
	NullIp,
	/// respond with a custom IP (see `custom_block_ipv4`/`ipv6`).
	CustomIp,
	/// respond with REFUSED.
	Refused,
	/// respond with NODATA (empty NOERROR).
	NoData,
}

/// a subscribed or locally managed filter list.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct FilterListConfig {
	/// stable id, also naming the list's file on disk.
	pub id: u32,
	/// display name.
	pub name: String,
	/// remote URL to fetch; if absent the list is managed purely in the UI.
	#[serde(default)]
	pub url: Option<String>,
	/// whether the list's rules are applied.
	#[serde(default = "btrue")]
	pub enabled: bool,
	/// cached metadata (updated by the server; persisted for the UI).
	#[serde(default)]
	pub rule_count: usize,
	/// when the text was last fetched, in Unix epoch milliseconds.
	#[serde(default)]
	pub last_updated: Option<i64>,
}

/// filtering settings, lists, and custom rules.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct FilteringConfig {
	/// whether filtering applies at all.
	#[serde(default = "btrue")]
	pub enabled: bool,
	/// how blocked queries are answered.
	#[serde(default)]
	pub blocking_mode: BlockingMode,
	/// a answer for blocked queries in `custom_ip` mode.
	#[serde(default = "default_block_ipv4")]
	#[schema(value_type = String)]
	pub custom_block_ipv4: std::net::Ipv4Addr,
	/// AAAA answer for blocked queries in `custom_ip` mode.
	#[serde(default = "default_block_ipv6")]
	#[schema(value_type = String)]
	pub custom_block_ipv6: std::net::Ipv6Addr,
	/// TTL (seconds) for synthesized blocked responses.
	#[serde(default = "ten")]
	pub blocked_ttl_secs: u32,
	/// filter lists.
	#[serde(default)]
	pub lists: Vec<FilterListConfig>,
	/// user-authored custom rules (one rule per line).
	#[serde(default)]
	pub custom_rules: String,
}

impl Default for FilteringConfig {
	fn default() -> Self {
		Self {
			enabled: true,
			blocking_mode: BlockingMode::default(),
			custom_block_ipv4: default_block_ipv4(),
			custom_block_ipv6: default_block_ipv6(),
			blocked_ttl_secs: 10,
			lists: Vec::new(),
			custom_rules: String::new(),
		}
	}
}

/// a named client and its policy.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ClientConfig {
	/// stable, server-assigned identifier. used as the resource key in the API.
	#[serde(default)]
	pub id: String,
	/// display name.
	pub name: String,
	/// identifiers: IP addresses or CIDR ranges.
	#[serde(default)]
	pub ids: Vec<String>,
	/// tags matched by `$ctag` rules.
	#[serde(default)]
	pub tags: Vec<String>,
	/// whether filtering applies to this client.
	#[serde(default = "btrue")]
	pub filtering_enabled: bool,
}

/// query-log settings.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct QueryLogConfig {
	/// whether queries are logged.
	#[serde(default = "btrue")]
	pub enabled: bool,
	/// persist the query log to disk so it survives restarts. when off, the log
	/// is kept in an in-memory database for the lifetime of the process.
	#[serde(default = "btrue")]
	pub persist: bool,
	/// how many days of query log to retain (independent of `stats`). entries
	/// older than this are pruned periodically. 0 disables time-based pruning
	/// (the log is kept indefinitely).
	#[serde(default = "default_log_retention_days")]
	pub retention_days: u32,
}

impl Default for QueryLogConfig {
	fn default() -> Self {
		Self {
			enabled: true,
			persist: true,
			retention_days: default_log_retention_days(),
		}
	}
}

/// privacy settings shared by logging and statistics.
#[derive(Debug, Clone, Default, Serialize, Deserialize, utoipa::ToSchema)]
pub struct PrivacyConfig {
	/// omits client IPs from query logs and statistics.
	#[serde(default)]
	pub anonymize_client_ips: bool,
}

/// statistics settings.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct StatsConfig {
	/// whether statistics are collected.
	#[serde(default = "btrue")]
	pub enabled: bool,
	/// persist statistics to disk so they survive restarts.
	#[serde(default = "btrue")]
	pub persist: bool,
	/// how many days of time-bucketed statistics history to keep (independent of
	/// the query-log retention).
	#[serde(default = "default_stats_days")]
	pub retention_days: u32,
}

impl Default for StatsConfig {
	fn default() -> Self {
		Self {
			enabled: true,
			persist: true,
			retention_days: default_stats_days(),
		}
	}
}

/// admin account and session secrets.
#[derive(Debug, Clone, Default, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AuthConfig {
	/// admin username.
	#[serde(default)]
	pub username: String,
	/// Argon2 password hash; absent until setup completes.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub password_hash: Option<String>,
	/// Base64url HMAC secret for session JWTs.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub session_secret: Option<String>,
}

impl AuthConfig {
	/// whether initial setup (creating the admin account) is still required.
	pub fn needs_setup(&self) -> bool {
		self.username.is_empty() || self.password_hash.is_none()
	}
}

// #endregion

// #region persistence and validation

impl Config {
	/// load config from a YAML file, or return defaults if it doesn't exist.
	///
	/// # Errors
	///
	/// returns an error if the file exists but cannot be read, parsed, or validated.
	pub fn load_or_default(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
		let path = path.as_ref();
		if !path.exists() {
			return Ok(Self::default());
		}
		let text = std::fs::read_to_string(path)?;
		let mut cfg: Config = serde_yaml::from_str(&text)?;
		cfg.validate()?;
		// legacy clients without resource ids cannot be addressed.
		let before = cfg.clients.len();
		cfg.clients.retain(|c| !c.id.is_empty());
		let dropped = before - cfg.clients.len();
		if dropped > 0 {
			tracing::warn!("dropped {dropped} client(s) without an id from config");
		}
		Ok(cfg)
	}

	/// persist config to a YAML file atomically (write temp + rename).
	///
	/// # Errors
	///
	/// returns an error if serialization or any filesystem operation fails.
	pub fn save(&self, path: impl AsRef<Path>) -> Result<(), ConfigError> {
		let path = path.as_ref();
		if let Some(parent) = path.parent() {
			if !parent.as_os_str().is_empty() {
				std::fs::create_dir_all(parent)?;
			}
		}
		let yaml = serde_yaml::to_string(self)?;
		let tmp = path.with_extension("yaml.tmp");
		std::fs::write(&tmp, yaml.as_bytes())?;
		// protect credentials before the atomic rename exposes the file.
		#[cfg(unix)]
		{
			use std::os::unix::fs::PermissionsExt;
			let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
		}
		std::fs::rename(&tmp, path)?;
		Ok(())
	}

	/// validates configuration invariants.
	///
	/// # Errors
	///
	/// returns [`ConfigError::Invalid`] naming the first violated invariant.
	pub fn validate(&self) -> Result<(), ConfigError> {
		if self.server.dns_bind.is_empty() {
			return Err(ConfigError::Invalid(
				"server.dns_bind must not be empty".into(),
			));
		}
		if self.cache.max_ttl_secs != 0 && self.cache.min_ttl_secs > self.cache.max_ttl_secs {
			return Err(ConfigError::Invalid(format!(
				"cache.min_ttl_secs ({}) exceeds max_ttl_secs ({})",
				self.cache.min_ttl_secs, self.cache.max_ttl_secs
			)));
		}
		if self.upstreams.active_specs().next().is_none() {
			return Err(ConfigError::Invalid(
				"at least one upstream must be configured".into(),
			));
		}
		Ok(())
	}

	/// allocate a filter-list id not already used.
	pub fn next_list_id(&self) -> u32 {
		self.filtering
			.lists
			.iter()
			.map(|l| l.id)
			.max()
			.map_or(1, |m| m + 1)
	}
}

// #endregion

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn defaults_roundtrip() {
		let cfg = Config::default();
		let yaml = serde_yaml::to_string(&cfg).unwrap();
		let back: Config = serde_yaml::from_str(&yaml).unwrap();
		assert_eq!(back.version, SCHEMA_VERSION);
		assert!(!back.upstreams.servers.is_empty());
		back.validate().unwrap();
	}

	#[test]
	fn partial_config_uses_defaults() {
		let yaml = "version: 1\nfiltering:\n  enabled: false\n";
		let cfg: Config = serde_yaml::from_str(yaml).unwrap();
		assert!(!cfg.filtering.enabled);
		assert!(cfg.cache.enabled);
		assert_eq!(cfg.server.http_bind, default_http_bind());
	}

	#[test]
	fn save_and_load_roundtrip() {
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("config.yaml");
		let mut cfg = Config::default();
		cfg.filtering.custom_rules = "||ads.example.com^".into();
		cfg.save(&path).unwrap();
		let loaded = Config::load_or_default(&path).unwrap();
		assert_eq!(loaded.filtering.custom_rules, "||ads.example.com^");
	}

	#[test]
	fn validate_rejects_bad_ttl() {
		let mut cfg = Config::default();
		cfg.cache.min_ttl_secs = 100;
		cfg.cache.max_ttl_secs = 50;
		assert!(cfg.validate().is_err());
	}

	#[test]
	fn missing_file_is_default() {
		let cfg = Config::load_or_default("/nonexistent/path/to/config.yaml").unwrap();
		assert_eq!(cfg.version, SCHEMA_VERSION);
	}

	#[test]
	fn active_specs_skips_comments_and_blanks() {
		let cfg = UpstreamsConfig {
            servers: "# Cloudflare\nhttps://cloudflare-dns.com/dns-query\n\n#tls://one.one.one.one\n  1.1.1.1  \n".into(),
            ..Default::default()
        };
		let specs: Vec<&str> = cfg.active_specs().collect();
		assert_eq!(specs, ["https://cloudflare-dns.com/dns-query", "1.1.1.1"]);
	}

	#[test]
	fn freeform_upstreams_preserve_comments_across_save() {
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("config.yaml");
		let mut cfg = Config::default();
		cfg.upstreams.servers =
			"# Cloudflare\nhttps://cloudflare-dns.com/dns-query\n#tls://one.one.one.one\n".into();
		cfg.save(&path).unwrap();
		let loaded = Config::load_or_default(&path).unwrap();
		assert_eq!(loaded.upstreams.servers, cfg.upstreams.servers);
	}

	#[test]
	fn normalize_trims_lines_and_collapses_blanks() {
		let mut cfg = UpstreamsConfig {
            servers: "\n\n  # Cloudflare  \n\n\n  https://cloudflare-dns.com/dns-query  \n\n\n\n#tls://one.one.one.one\n\n".into(),
            ..Default::default()
        };
		cfg.normalize();
		assert_eq!(
			cfg.servers,
			"# Cloudflare\n\nhttps://cloudflare-dns.com/dns-query\n\n#tls://one.one.one.one\n"
		);
	}

	#[test]
	fn normalize_empty_stays_empty() {
		let mut cfg = UpstreamsConfig {
			servers: "\n  \n\n".into(),
			..Default::default()
		};
		cfg.normalize();
		assert_eq!(cfg.servers, "");
	}

	#[test]
	fn all_comments_fails_validation() {
		let mut cfg = Config::default();
		cfg.upstreams.servers = "# everything is off\n#1.1.1.1\n".into();
		assert!(cfg.validate().is_err());
	}

	#[test]
	fn removed_sections_are_ignored() {
		let yaml = "version: 1\nupstream_log:\n  enabled: true\n  retention_days: 7\n";
		let cfg: Config = serde_yaml::from_str(yaml).unwrap();
		assert!(!serde_yaml::to_string(&cfg)
			.unwrap()
			.contains("upstream_log"));
	}

	#[test]
	fn legacy_structured_servers_reset_without_breaking_load() {
		let yaml = "version: 1\ncache:\n  size: 1234\nupstreams:\n  servers:\n    - spec: 1.1.1.1\n      name: Cloudflare\n      enabled: true\n";
		let cfg: Config = serde_yaml::from_str(yaml).unwrap();
		assert_eq!(cfg.cache.size, 1234);
		assert_eq!(cfg.upstreams.servers, default_upstreams());
	}
}
