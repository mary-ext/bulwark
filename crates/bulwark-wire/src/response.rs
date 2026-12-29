//! answers to a [`QueryKey`], in the form that is cached: the key's question, followed by records
//! without EDNS.

use std::sync::Arc;

use crate::consts::{
	HEADER_LEN, QR, RA, RCODE_NOERROR, RCODE_NXDOMAIN, RCODE_SERVFAIL, TYPE_OPT, TYPE_SOA,
};
use crate::message::{Message, Record, Section};
use crate::query::QueryKey;

/// negative-cache TTL when the response has no SOA.
const DEFAULT_NEGATIVE_TTL: u32 = 30;

/// whether `response` is a well-formed answer to an encoded query, ignoring the transaction id.
/// servers may leave the question out of error responses.
pub fn answers(query: &[u8], response: &[u8]) -> bool {
	let (Some(query), Some(response)) = (Message::parse(query), Message::parse(response)) else {
		return false;
	};
	matches_question(&response, query.question())
}

/// whether a message is a response to a question.
fn matches_question(message: &Message<'_>, question: &[u8]) -> bool {
	let same_question = is_same_question(message.question(), question);
	let bare_error = message.question().is_empty() && message.rcode() != RCODE_NOERROR;
	message.is_response() && (same_question || bare_error)
}

/// compares encoded questions, ignoring the case of names.
pub(crate) fn is_same_question(a: &[u8], b: &[u8]) -> bool {
	// the type and class at the end must not be mistaken for letters.
	let split = |question: &[u8]| question.len().saturating_sub(4);
	let ((a_name, a_type), (b_name, b_type)) = (a.split_at(split(a)), b.split_at(split(b)));
	a_type == b_type && a_name.eq_ignore_ascii_case(b_name)
}

/// a well-formed answer to a [`QueryKey`], cheap to clone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
	bytes: Arc<[u8]>,
	question_end: usize,
}

impl Response {
	/// restores a response from its [`bytes`](Self::bytes). returns `None` if it is malformed or has no
	/// question.
	pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
		let message = Message::parse(bytes).filter(|m| !m.question().is_empty())?;
		Some(Self {
			question_end: HEADER_LEN + message.question().len(),
			bytes: bytes.into(),
		})
	}

	/// the encoded response.
	pub fn bytes(&self) -> &[u8] {
		&self.bytes
	}

	/// encodes the response without its other sections, and without the answers that exceed `max_len`
	/// bytes. returns the header and what follows it.
	pub fn answers_only(&self, max_len: usize) -> ([u8; HEADER_LEN], &[u8]) {
		let mut count: u16 = 0;
		let mut end = self.question_end;
		for record in self.message().answers() {
			if record.end() > max_len {
				break;
			}
			count += 1;
			end = record.end();
		}
		let mut header = [0; HEADER_LEN];
		header[..6].copy_from_slice(&self.bytes[..6]);
		header[6..8].copy_from_slice(&count.to_be_bytes());
		(header, &self.bytes[HEADER_LEN..end])
	}

	/// the response's contents.
	pub fn message(&self) -> Message<'_> {
		Message::from_valid(&self.bytes, self.question_end)
	}
}

/// converts an upstream's response to `key` into its cached form. returns `None` if it is not a
/// well-formed answer.
pub fn normalize(response: &[u8], key: &QueryKey) -> Option<Response> {
	let message = Message::parse(response).filter(|m| matches_question(m, key.question()))?;
	if message.question().is_empty() {
		return Some(Synthesized::new(key, message.rcode()).finish());
	}
	// EDNS is negotiated per hop. records after it, if any, are only optional hints.
	let mut additionals: u16 = 0;
	let question_end = HEADER_LEN + message.question().len();
	let mut end = question_end;
	for record in message.records() {
		if record.rtype == TYPE_OPT {
			if record.section != Section::Additional {
				return None;
			}
			let [extended_rcode, ..] = record.ttl.to_be_bytes();
			if extended_rcode != 0 {
				return Some(Synthesized::new(key, RCODE_SERVFAIL).finish());
			}
			break;
		}
		if record.section == Section::Additional {
			additionals += 1;
		}
		end = record.end();
	}
	let mut normalized = response[..end].to_vec();
	normalized[10..HEADER_LEN].copy_from_slice(&additionals.to_be_bytes());
	normalized[3] |= RA;
	Some(Response {
		bytes: normalized.into(),
		question_end,
	})
}

/// how long a response may be cached according to its records, in seconds. returns `None` if it must
/// not be cached.
pub fn cache_ttl(message: &Message<'_>) -> Option<u32> {
	if !matches!(message.rcode(), RCODE_NOERROR | RCODE_NXDOMAIN) || message.is_truncated() {
		return None;
	}
	let answer_ttl = message.answers().map(|r| r.ttl).min();
	// also present if there are answers, but only aliases leading to a name without the wanted record.
	let negative_ttl = message
		.records()
		.find(|r| r.section == Section::Authority && r.rtype == TYPE_SOA)
		.map(|soa| negative_ttl(&soa));
	let ttl = answer_ttl.into_iter().chain(negative_ttl).min();
	Some(ttl.unwrap_or(DEFAULT_NEGATIVE_TTL))
}

/// RFC 2308: the lesser of the SOA's minimum, which is its last field, and its own TTL.
fn negative_ttl(soa: &Record<'_>) -> u32 {
	let minimum = soa.data.last_chunk().copied().map(u32::from_be_bytes);
	soa.ttl.min(minimum.unwrap_or(DEFAULT_NEGATIVE_TTL)).max(1)
}

/// a response built from scratch.
#[derive(Debug, Clone)]
pub struct Synthesized {
	buf: Vec<u8>,
	question_end: usize,
}

/// compression pointer to the question's name.
const QUESTION_NAME: [u8; 2] = [0xC0, 12];

impl Synthesized {
	/// starts a response to `key` without records.
	pub fn new(key: &QueryKey, rcode: u8) -> Self {
		let mut buf = vec![0, 0, QR, RA | rcode, 0, 1, 0, 0, 0, 0, 0, 0];
		buf.extend_from_slice(key.question());
		Self {
			question_end: buf.len(),
			buf,
		}
	}

	/// adds an answer owned by the queried name. all answers must precede authority records.
	pub fn answer(self, rtype: u16, ttl: u32, data: &[u8]) -> Self {
		self.record(6, &QUESTION_NAME, rtype, ttl, data)
	}

	/// adds an answer owned by an encoded name. all answers must precede authority records.
	pub fn answer_from(self, owner: &[u8], rtype: u16, ttl: u32, data: &[u8]) -> Self {
		self.record(6, owner, rtype, ttl, data)
	}

	/// adds an authority record owned by the queried name.
	pub fn authority(self, rtype: u16, ttl: u32, data: &[u8]) -> Self {
		self.record(8, &QUESTION_NAME, rtype, ttl, data)
	}

	/// appends a record, counting it at `count_offset`. a record that cannot fit is left out.
	fn record(
		mut self,
		count_offset: usize,
		owner: &[u8],
		rtype: u16,
		ttl: u32,
		data: &[u8],
	) -> Self {
		let len = self.buf.len() + owner.len() + 10 + data.len();
		let (Ok(_), Ok(data_len)) = (u16::try_from(len), u16::try_from(data.len())) else {
			return self;
		};
		self.buf.extend_from_slice(owner);
		self.buf.extend(rtype.to_be_bytes());
		self.buf.extend(crate::consts::CLASS_IN.to_be_bytes());
		self.buf.extend(ttl.to_be_bytes());
		self.buf.extend(data_len.to_be_bytes());
		self.buf.extend_from_slice(data);
		let count = u16::from_be_bytes([self.buf[count_offset], self.buf[count_offset + 1]]) + 1;
		self.buf[count_offset..count_offset + 2].copy_from_slice(&count.to_be_bytes());
		self
	}

	/// completes the response.
	pub fn finish(self) -> Response {
		Response {
			bytes: self.buf.into(),
			question_end: self.question_end,
		}
	}
}
