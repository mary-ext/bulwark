//! certificates for mock TLS servers.

use std::sync::Arc;

use bulwark_upstream::tlsconf::test_roots::add_trust_root;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

/// a self-signed certificate for `127.0.0.1` and `doh.test`.
pub struct Cert {
	der: CertificateDer<'static>,
	key: PrivateKeyDer<'static>,
}

impl Cert {
	/// creates a certificate that nothing trusts yet.
	pub fn generate() -> Self {
		let names = vec!["127.0.0.1".into(), "doh.test".into()];
		let cert = rcgen::generate_simple_self_signed(names).unwrap();
		Self {
			der: cert.cert.der().clone(),
			key: PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into()),
		}
	}

	/// makes upstream transports and downloads trust the certificate. trusted roots are only read once, so
	/// this must happen before the first connection.
	pub fn trust(self) -> Self {
		add_trust_root(self.der.clone());
		self
	}

	/// a config for servers that identify with the certificate and speak the given protocols.
	pub fn server_tls(&self, alpn: &[&[u8]]) -> Arc<rustls::ServerConfig> {
		let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
		let mut config = rustls::ServerConfig::builder_with_provider(provider)
			.with_safe_default_protocol_versions()
			.unwrap()
			.with_no_client_auth()
			.with_single_cert(vec![self.der.clone()], self.key.clone_key())
			.unwrap();
		config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
		Arc::new(config)
	}
}
