//! client queries and their replies.

use crate::consts::{
	AD, CD, CLASS_IN, DO, HEADER_LEN, OPCODE, QR, RA, RCODE_FORMERR, RCODE_NOTIMP, RD, TC, TYPE_OPT,
};
use crate::message::Message;
use crate::name;
use crate::response::{is_same_question, Response};

/// UDP payload size offered to clients and upstreams, which avoids IP fragmentation.
pub const UDP_PAYLOAD: u16 = 1232;

/// largest UDP reply sent without EDNS.
const MIN_UDP_REPLY: usize = 512;

/// largest UDP reply sent at all. home networks deliver fragments reliably, so clients that accept more
/// than [`UDP_PAYLOAD`] are spared the retry over TCP.
const MAX_UDP_REPLY: usize = 4096;

// #region keys

/// everything about a query that can change its answer. names are compared case-insensitively.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct QueryKey {
	/// the encoded question in lowercase, then [`KeyFlags::bits`].
	bytes: Box<[u8]>,
}

impl QueryKey {
	/// creates a key for an encoded question, as returned by [`Message::question`].
	pub fn new(question: &[u8], flags: KeyFlags) -> Self {
		let mut bytes = Vec::with_capacity(question.len() + 1);
		bytes.extend_from_slice(question);
		// label lengths are below the letters, but the type and class may not be.
		let name_len = question.len().saturating_sub(4);
		bytes[..name_len].make_ascii_lowercase();
		bytes.push(flags.bits());
		Self {
			bytes: bytes.into(),
		}
	}

	/// creates a key for a name in text form. returns `None` if the name is not valid.
	pub fn for_name(name: &str, rtype: u16) -> Option<Self> {
		let mut question = name::encode(name)?;
		question.extend(rtype.to_be_bytes());
		question.extend(CLASS_IN.to_be_bytes());
		Some(Self::new(&question, KeyFlags::default()))
	}

	/// whether an encoded question is the one that this key was made from, ignoring the name's case.
	pub fn is_for(&self, question: &[u8]) -> bool {
		is_same_question(self.question(), question)
	}

	/// the encoded question, in lowercase.
	pub fn question(&self) -> &[u8] {
		&self.bytes[..self.bytes.len() - 1]
	}

	/// the queried name in lowercase text, without the trailing dot.
	pub fn name(&self) -> String {
		name::to_text(&self.bytes, 0).unwrap_or_default()
	}

	/// the queried record type.
	pub fn rtype(&self) -> u16 {
		let question = self.question();
		question
			.len()
			.checked_sub(4)
			.map_or(0, |at| u16::from_be_bytes([question[at], question[at + 1]]))
	}

	/// flags that change the answer.
	pub fn flags(&self) -> KeyFlags {
		KeyFlags::from_bits(self.bytes.last().copied().unwrap_or_default())
	}

	/// encodes a recursive query for this key with a transaction id of zero.
	pub fn to_query(&self) -> Vec<u8> {
		let mut buf = self.to_query_without_edns();
		buf[11] = 1;
		buf.extend(opt_record(self.flags().dnssec_ok));
		buf
	}

	/// encodes a query like [`to_query`](Self::to_query) for servers that reject EDNS.
	pub fn to_query_without_edns(&self) -> Vec<u8> {
		let mut buf = Vec::with_capacity(HEADER_LEN + self.bytes.len() + OPT_LEN);
		// AD asks for the authenticated-data bit without requesting DNSSEC records (RFC 6840).
		let cd = if self.flags().checking_disabled {
			CD
		} else {
			0
		};
		buf.extend([0, 0, RD, AD | cd, 0, 1, 0, 0, 0, 0, 0, 0]);
		buf.extend_from_slice(self.question());
		buf
	}
}

/// query flags that change the answer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeyFlags {
	/// EDNS DNSSEC-OK bit: DNSSEC records are wanted.
	pub dnssec_ok: bool,
	/// header checking-disabled bit: unvalidated data is acceptable.
	pub checking_disabled: bool,
}

impl KeyFlags {
	const DNSSEC_OK: u8 = 0b01;
	const CHECKING_DISABLED: u8 = 0b10;

	/// packs the flags into a byte, for storing them.
	pub fn bits(self) -> u8 {
		let mut bits = 0;
		if self.dnssec_ok {
			bits |= Self::DNSSEC_OK;
		}
		if self.checking_disabled {
			bits |= Self::CHECKING_DISABLED;
		}
		bits
	}

	/// reads flags packed by [`bits`](Self::bits).
	pub fn from_bits(bits: u8) -> Self {
		Self {
			dnssec_ok: bits & Self::DNSSEC_OK != 0,
			checking_disabled: bits & Self::CHECKING_DISABLED != 0,
		}
	}
}

/// length of [`opt_record`].
const OPT_LEN: usize = 11;

/// encodes an EDNS pseudo-record without options.
fn opt_record(dnssec_ok: bool) -> [u8; OPT_LEN] {
	let [type_hi, type_lo] = TYPE_OPT.to_be_bytes();
	let [size_hi, size_lo] = UDP_PAYLOAD.to_be_bytes();
	let flags = if dnssec_ok { DO } else { 0 };
	[0, type_hi, type_lo, size_hi, size_lo, 0, 0, flags, 0, 0, 0]
}

// #endregion

// #region queries

/// a well-formed client query.
#[derive(Debug, Clone, Copy)]
pub struct Query<'a> {
	message: Message<'a>,
	/// UDP payload size the client accepts, if it speaks EDNS.
	edns_payload: Option<u16>,
	flags: KeyFlags,
}

/// what to do with a message that is not a usable query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejection {
	/// not a query at all; answering could start a loop.
	Ignore,
	/// send this error reply.
	Reply(Vec<u8>),
}

/// transport that a reply is sent over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyTransport {
	/// UDP, limited to the payload size the client accepts.
	Udp,
	/// TCP, limited only by the message format.
	Tcp,
}

/// builds a reply with only a header.
fn header_reply(query: &[u8], rcode: u8) -> Rejection {
	let mut reply = [0; HEADER_LEN];
	reply[..2].copy_from_slice(&query[..2]);
	reply[2] = QR | (query[2] & (OPCODE | RD));
	reply[3] = RA | rcode;
	Rejection::Reply(reply.to_vec())
}

impl<'a> Query<'a> {
	/// parses a message from a client.
	///
	/// # Errors
	///
	/// returns how to respond if the message is not an ordinary query with one question.
	pub fn parse(buf: &'a [u8]) -> Result<Self, Rejection> {
		if buf.len() < HEADER_LEN || buf[2] & QR != 0 {
			return Err(Rejection::Ignore);
		}
		if buf[2] & OPCODE != 0 {
			return Err(header_reply(buf, RCODE_NOTIMP));
		}
		let Some(message) = Message::parse(buf).filter(|m| !m.question().is_empty()) else {
			return Err(header_reply(buf, RCODE_FORMERR));
		};
		let opt = message.opt();
		let [_, _, opt_flags, _] = opt.map_or(0, |o| o.ttl).to_be_bytes();
		Ok(Self {
			message,
			edns_payload: opt.map(|o| o.class),
			flags: KeyFlags {
				dnssec_ok: opt_flags & DO != 0,
				checking_disabled: buf[3] & CD != 0,
			},
		})
	}

	/// identity of the query's answer.
	pub fn key(&self) -> QueryKey {
		QueryKey::new(self.message.question(), self.flags)
	}

	/// turns a response to this query's key into a reply for the client. `ttl` replaces the TTL of every
	/// record. returns `None` if the response is to another key.
	pub fn reply(
		&self,
		response: &Response,
		ttl: Option<u32>,
		transport: ReplyTransport,
	) -> Option<Vec<u8>> {
		let stored = response.message();
		let query = self.message.bytes();
		let question = self.message.question();
		let question_end = HEADER_LEN + question.len();
		if stored.question().len() != question.len() {
			return None;
		}

		let mut reply = Vec::with_capacity(response.bytes().len() + OPT_LEN);
		reply.extend_from_slice(response.bytes());
		reply[..2].copy_from_slice(&query[..2]);
		reply[2] = (reply[2] & !RD) | (query[2] & RD);
		// AD is only for clients that show they understand it (RFC 6840).
		let mut keep = !CD;
		if !self.flags.dnssec_ok && query[3] & AD == 0 {
			keep &= !AD;
		}
		reply[3] = (reply[3] & keep) | (query[3] & CD);
		// clients may randomize the case of their question and expect it back.
		reply[HEADER_LEN..question_end].copy_from_slice(question);
		if let Some(ttl) = ttl {
			for record in stored.records() {
				reply[record.ttl_offset..record.ttl_offset + 4].copy_from_slice(&ttl.to_be_bytes());
			}
		}

		let opt_len = self.edns_payload.map_or(0, |_| OPT_LEN);
		let max = match transport {
			ReplyTransport::Tcp => usize::from(u16::MAX),
			ReplyTransport::Udp => {
				let accepted = usize::from(self.edns_payload.unwrap_or_default());
				accepted.clamp(MIN_UDP_REPLY, MAX_UDP_REPLY)
			}
		};
		if reply.len() + opt_len > max {
			reply.truncate(question_end);
			reply[2] |= TC;
			reply[6..HEADER_LEN].fill(0);
		}
		if self.edns_payload.is_some() {
			let additionals = u16::from_be_bytes([reply[10], reply[11]]);
			reply[10..12].copy_from_slice(&(additionals + 1).to_be_bytes());
			reply.extend(opt_record(self.flags.dnssec_ok));
		}
		Some(reply)
	}
}

// #endregion
