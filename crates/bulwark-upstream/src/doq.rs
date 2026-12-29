//! DNS-over-QUIC (RFC 9250).

use std::net::SocketAddr;
use std::sync::Arc;

use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Endpoint, IdleTimeout, TransportConfig, VarInt};

use crate::connection::{check_answer, local_for, with_zero_id, Connection, Dial};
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

/// builds a QUIC config for queries, on which servers may open `server_streams` unidirectional streams.
///
/// # Errors
///
/// returns [`UpstreamError::Tls`] if the TLS configuration does not support QUIC.
pub(crate) fn quic_config(
	tls: Arc<rustls::ClientConfig>,
	server_streams: VarInt,
) -> Result<ClientConfig> {
	let crypto = QuicClientConfig::try_from(tls).map_err(|e| UpstreamError::Tls(e.to_string()))?;
	let mut transport = TransportConfig::default();
	transport.max_idle_timeout(Some(IdleTimeout::try_from(IDLE_TIMEOUT).map_err(quic)?));
	// the defaults suit bulk transfers. queries are far smaller than the smallest packet size, and
	// servers have little to send unasked.
	transport
		.mtu_discovery_config(None)
		.max_concurrent_bidi_streams(VarInt::from_u32(0))
		.max_concurrent_uni_streams(server_streams)
		.datagram_receive_buffer_size(None)
		.stream_receive_window(STREAM_WINDOW)
		.receive_window(CONNECTION_WINDOW);
	let mut config = ClientConfig::new(Arc::new(crypto));
	config.transport_config(Arc::new(transport));
	Ok(config)
}

/// opens a QUIC connection from its own socket.
pub(crate) async fn connect_quic(
	config: ClientConfig,
	server_name: &str,
	addr: SocketAddr,
) -> Result<quinn::Connection> {
	let endpoint = Endpoint::client(local_for(addr))?;
	let connecting = endpoint
		.connect_with(config, addr, server_name)
		.map_err(quic)?;
	connecting.await.map_err(quic)
}

/// a QUIC connection, carrying each query on its own stream.
pub(crate) struct QuicConnection(quinn::Connection);

impl Connection for QuicConnection {
	async fn exchange(&self, query: &[u8]) -> Result<Vec<u8>> {
		// anything but zero is an error (RFC 9250 §4.2.1).
		let query = with_zero_id(query);
		let (mut send, mut recv) = self.0.open_bi().await.map_err(quic)?;
		send.write_all(&frame(&query)?).await.map_err(quic)?;
		send.finish().map_err(quic)?;

		let mut response = recv.read_to_end(MAX_RESPONSE).await.map_err(quic)?;
		if response.len() < 2 {
			return Err(UpstreamError::Proto("short DoQ response".into()));
		}
		response.drain(..2);
		check_answer(&query, &response)?;
		Ok(response)
	}

	fn is_closed(&self) -> bool {
		self.0.close_reason().is_some()
	}
}

/// opens DNS-over-QUIC connections.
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
		Ok(Self {
			server_name: spec.server_name(),
			config: quic_config(doq_config(), VarInt::from_u32(0))?,
		})
	}
}

impl Dial for QuicDialer {
	type Conn = QuicConnection;

	async fn dial(&self, addr: SocketAddr) -> Result<QuicConnection> {
		let conn = connect_quic(self.config.clone(), &self.server_name, addr).await?;
		Ok(QuicConnection(conn))
	}
}
