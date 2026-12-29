//! Rustls client configuration.

use std::sync::{Arc, OnceLock};

use rustls::client::WantsClientCert;
use rustls::crypto::aws_lc_rs;
use rustls::{ClientConfig, ConfigBuilder, RootCertStore};
use rustls_pki_types::CertificateDer;
use rustls_platform_verifier::Verifier;

use crate::error::{Result, UpstreamError};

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
	roots.add_parsable_certificates(extra_roots());
	roots
}

fn extra_roots() -> Vec<CertificateDer<'static>> {
	#[cfg(feature = "test-trust-roots")]
	return test_roots::extra_roots();
	#[cfg(not(feature = "test-trust-roots"))]
	Vec::new()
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
	pub(super) fn extra_roots() -> Vec<CertificateDer<'static>> {
		store().lock().unwrap().clone()
	}
}

/// a rustls client config for DoT (no special ALPN required).
pub(crate) fn dot_config() -> Arc<ClientConfig> {
	static CFG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
	CFG.get_or_init(|| Arc::new(config_builder().with_no_client_auth()))
		.clone()
}

/// a rustls client config for DoQ: TLS 1.3 only with the `doq` ALPN token.
pub(crate) fn doq_config() -> Arc<ClientConfig> {
	static CFG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
	CFG.get_or_init(|| {
		let mut cfg = config_builder().with_no_client_auth();
		cfg.alpn_protocols = vec![b"doq".to_vec()];
		Arc::new(cfg)
	})
	.clone()
}

/// a rustls client config for HTTPS, trusting the system's certificates and offering the given ALPN
/// protocols.
///
/// # Errors
///
/// returns [`UpstreamError::Tls`] if there are no usable certificates.
pub fn https_config(alpn: &[&[u8]]) -> Result<Arc<ClientConfig>> {
	let mut cfg = system_config()?.clone();
	cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
	Ok(Arc::new(cfg))
}

/// a rustls client config trusting the system's certificates. loading those is slow, so it happens
/// only once.
fn system_config() -> Result<&'static ClientConfig> {
	static CFG: OnceLock<ClientConfig> = OnceLock::new();
	if let Some(cfg) = CFG.get() {
		return Ok(cfg);
	}
	let tls = |e: rustls::Error| UpstreamError::Tls(e.to_string());
	let provider = Arc::new(aws_lc_rs::default_provider());
	let verifier = Verifier::new_with_extra_roots(extra_roots(), provider.clone()).map_err(tls)?;
	let cfg = ClientConfig::builder_with_provider(provider)
		.with_safe_default_protocol_versions()
		.map_err(tls)?
		.dangerous()
		.with_custom_certificate_verifier(Arc::new(verifier))
		.with_no_client_auth();
	Ok(CFG.get_or_init(|| cfg))
}
