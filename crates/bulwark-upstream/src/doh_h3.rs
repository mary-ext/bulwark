//! DNS-over-HTTPS over HTTP/3.

use std::future::poll_fn;
use std::net::SocketAddr;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use bytes::{Buf, BufMut, Bytes};
use h3::client::SendRequest;
use h3_quinn::OpenStreams;
use http::Uri;
use quinn::VarInt;

use crate::connection::{check_answer, with_zero_id, Connection, Dial};
use crate::doh::{check_status, http, query_url, request, MAX_DOH_BODY};
use crate::doq::{connect_quic, quic_config};
use crate::error::{Result, UpstreamError};
use crate::spec::UpstreamSpec;
use crate::tlsconf::https_config;

/// unidirectional streams that a server may open: one for control, two for header compression, and
/// some of reserved types that are to be ignored (RFC 9114 §6.2).
const SERVER_STREAMS: VarInt = VarInt::from_u32(8);

/// an HTTP/3 connection, carrying each query on its own stream. closes when dropped.
pub(crate) struct H3Connection {
	url: Uri,
	quic: quinn::Connection,
	sender: SendRequest<OpenStreams, Bytes>,
}

impl Connection for H3Connection {
	/// uses GET because some servers (Quad9 among them) never answer a POST whose end of stream
	/// arrives in a later packet than its body, and the client can't control how those are split.
	async fn exchange(&self, query: &[u8]) -> Result<Vec<u8>> {
		// a constant transaction id lets HTTP caches recognize repeated queries (RFC 8484 §4.1).
		let query = with_zero_id(query);
		let request = request()
			.uri(get_url(&self.url, &query))
			.body(())
			.map_err(http)?;
		let mut stream = self
			.sender
			.clone()
			.send_request(request)
			.await
			.map_err(http)?;
		// fails if the server has already answered and stopped listening. if anything else is wrong,
		// there will be no response either.
		let _ = stream.finish().await;

		check_status(&stream.recv_response().await.map_err(http)?)?;
		let mut body = Vec::new();
		while let Some(chunk) = stream.recv_data().await.map_err(http)? {
			if body.len() + chunk.remaining() > MAX_DOH_BODY {
				return Err(UpstreamError::Http("DoH response too large".into()));
			}
			body.put(chunk);
		}
		check_answer(&query, &body)?;
		Ok(body)
	}

	fn is_closed(&self) -> bool {
		self.quic.close_reason().is_some()
	}
}

/// builds the GET form of a DoH request (RFC 8484 §4.1).
fn get_url(url: &Uri, query: &[u8]) -> String {
	let separator = if url.query().is_some() { '&' } else { '?' };
	format!("{url}{separator}dns={}", URL_SAFE_NO_PAD.encode(query))
}

/// opens HTTP/3 connections.
pub(crate) struct H3Dialer {
	url: Uri,
	server_name: String,
}

impl H3Dialer {
	/// creates a dialer that verifies the spec's hostname.
	///
	/// # Errors
	///
	/// returns [`UpstreamError::InvalidSpec`] if the spec does not make a valid URL.
	pub(crate) fn new(spec: &UpstreamSpec) -> Result<Self> {
		Ok(Self {
			url: query_url(spec)?,
			server_name: spec.server_name(),
		})
	}
}

impl Dial for H3Dialer {
	type Conn = H3Connection;

	async fn dial(&self, addr: SocketAddr) -> Result<H3Connection> {
		let config = quic_config(https_config(&[b"h3"])?, SERVER_STREAMS)?;
		let quic = connect_quic(config, &self.server_name, addr).await?;
		let (mut driver, sender) = h3::client::builder()
			// a grease frame can trail the request, and servers that have already answered by then
			// abort the stream.
			.send_grease(false)
			.build(h3_quinn::Connection::new(quic.clone()))
			.await
			.map_err(http)?;
		// ends with the connection, which `sender` closes when dropped.
		tokio::spawn(async move { poll_fn(|cx| driver.poll_close(cx)).await });
		Ok(H3Connection {
			url: self.url.clone(),
			quic,
			sender,
		})
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn get_url_encodes_without_padding() {
		assert_eq!(
			get_url(
				&Uri::from_static("https://a.example/dns-query"),
				&[0xfb, 0xff]
			),
			"https://a.example/dns-query?dns=-_8"
		);
		assert_eq!(
			get_url(&Uri::from_static("https://a.example/q?token=1"), &[0]),
			"https://a.example/q?token=1&dns=AA"
		);
	}
}
