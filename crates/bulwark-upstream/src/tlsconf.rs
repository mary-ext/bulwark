//! Rustls client configuration.

use std::sync::{Arc, OnceLock};

use rustls::client::WantsClientCert;
use rustls::crypto::aws_lc_rs;
use rustls::{ClientConfig, ConfigBuilder, RootCertStore};

/// starts a client config that trusts [`root_store`].
fn config_builder() -> ConfigBuilder<ClientConfig, WantsClientCert> {
	ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
		.with_safe_default_protocol_versions()
		.expect("the default provider supports the default protocol versions")
		.with_root_certificates(root_store())
}

fn root_store() -> RootCertStore {
	let mut roots = RootCertStore::empty();
	roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
	#[cfg(feature = "test-trust-roots")]
	for cert in test_roots::extra_roots() {
		let _ = roots.add(cert);
	}
	roots
}

/// extra trust anchors for tests and benchmarks.
#[cfg(feature = "test-trust-roots")]
pub mod test_roots {
	use std::sync::{Mutex, OnceLock};

	use rustls_pki_types::CertificateDer;

	fn store() -> &'static Mutex<Vec<CertificateDer<'static>>> {
		static EXTRA: OnceLock<Mutex<Vec<CertificateDer<'static>>>> = OnceLock::new();
		EXTRA.get_or_init(|| Mutex::new(Vec::new()))
	}

	/// registers a DER CA before encrypted transports are initialized.
	///
	/// # Panics
	///
	/// panics if another thread panicked while registering a CA.
	pub fn add_trust_root(der: CertificateDer<'static>) {
		store().lock().unwrap().push(der);
	}

	/// returns every CA registered with [`add_trust_root`].
	///
	/// # Panics
	///
	/// panics if another thread panicked while registering a CA.
	pub fn extra_roots() -> Vec<CertificateDer<'static>> {
		store().lock().unwrap().clone()
	}
}

/// a rustls client config for DoT (no special ALPN required).
pub fn dot_config() -> Arc<ClientConfig> {
	static CFG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
	CFG.get_or_init(|| Arc::new(config_builder().with_no_client_auth()))
		.clone()
}

/// a rustls client config for DoQ: TLS 1.3 only with the `doq` ALPN token.
pub fn doq_config() -> Arc<ClientConfig> {
	static CFG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
	CFG.get_or_init(|| {
		let mut cfg = config_builder().with_no_client_auth();
		cfg.alpn_protocols = vec![b"doq".to_vec()];
		Arc::new(cfg)
	})
	.clone()
}
