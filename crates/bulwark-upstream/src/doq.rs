//! DNS-over-QUIC (RFC 9250).

use std::net::SocketAddr;
use std::sync::Arc;

use bulwark_wire::response::answers;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Endpoint, IdleTimeout, TransportConfig, VarInt};

use crate::connection::{local_for, Connection, Dial};
use crate::error::{Result, UpstreamError};
use crate::spec::UpstreamSpec;
use crate::stream::frame;
use crate::tlsconf::doq_config;
use crate::transport::IDLE_TIMEOUT;

/// longest response, including its length prefix.
const MAX_RESPONSE: usize = 2 + u16::MAX as usize;

/// unread data that a server may send, per response and in total.
const STREAM_WINDOW: VarInt = VarInt::from_u32(64 * 1024);
const CONNECTION_WINDOW: VarInt = VarInt::from_u32(1024 * 1024);

fn quic(e: impl std::fmt::Display) -> UpstreamError {
	UpstreamError::Quic(e.to_string())
}

/// a QUIC connection, carrying each query on its own stream.
pub(crate) struct QuicConnection(quinn::Connection);

impl Connection for QuicConnection {
	async fn exchange(&self, query: &[u8]) -> Result<Vec<u8>> {
		// the transaction id must be zero, as streams already pair queries with responses.
		let mut query = query.to_vec();
		query[..2].fill(0);

		let (mut send, mut recv) = self.0.open_bi().await.map_err(quic)?;
		send.write_all(&frame(&query)?).await.map_err(quic)?;
		send.finish().map_err(quic)?;

		let mut response = recv.read_to_end(MAX_RESPONSE).await.map_err(quic)?;
		if response.len() < 2 {
			return Err(UpstreamError::Proto("short DoQ response".into()));
		}
		response.drain(..2);
		if !answers(&query, &response) {
			return Err(UpstreamError::Proto(
				"DoQ response does not match query".into(),
			));
		}
		Ok(response)
	}

	fn is_closed(&self) -> bool {
		self.0.close_reason().is_some()
	}
}

/// opens QUIC connections, each from its own socket.
pub(crate) struct QuicDialer {
	server_name: String,
	config: ClientConfig,
}

impl QuicDialer {
	/// creates a dialer that verifies the spec's hostname.
	///
	/// # Errors
	///
	/// returns [`UpstreamError::Tls`] if the TLS configuration does not support QUIC.
	pub(crate) fn new(spec: &UpstreamSpec) -> Result<Self> {
		let crypto = QuicClientConfig::try_from(doq_config())
			.map_err(|e| UpstreamError::Tls(e.to_string()))?;
		let mut transport = TransportConfig::default();
		transport.max_idle_timeout(Some(IdleTimeout::try_from(IDLE_TIMEOUT).map_err(quic)?));
		// the defaults suit bulk transfers. queries are far smaller than the smallest packet size, and
		// servers have nothing to send unasked.
		transport
			.mtu_discovery_config(None)
			.max_concurrent_bidi_streams(VarInt::from_u32(0))
			.max_concurrent_uni_streams(VarInt::from_u32(0))
			.datagram_receive_buffer_size(None)
			.stream_receive_window(STREAM_WINDOW)
			.receive_window(CONNECTION_WINDOW);
		let mut config = ClientConfig::new(Arc::new(crypto));
		config.transport_config(Arc::new(transport));
		Ok(Self {
			server_name: spec.server_name(),
			config,
		})
	}
}

impl Dial for QuicDialer {
	type Conn = QuicConnection;

	async fn dial(&self, addr: SocketAddr) -> Result<QuicConnection> {
		let endpoint = Endpoint::client(local_for(addr))?;
		let connecting = endpoint
			.connect_with(self.config.clone(), addr, &self.server_name)
			.map_err(quic)?;
		Ok(QuicConnection(connecting.await.map_err(quic)?))
	}
}
