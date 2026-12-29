//! encoding of stored entries.
//!
//! an entry is framed by its length on both sides, so that a segment can be read from either end:
//!
//! ```text
//! length  u16
//! time    i64  Unix epoch milliseconds
//! elapsed u32  microseconds
//! action  u8
//! flags   u8   bit 0: allowlisted, bits 1-2: size of the client address (0, 4, or 16 bytes)
//! list    u32  filter list of the matching rule, or 0
//! client  0, 4, or 16 bytes
//! text    u16 length, then the matching rule or the upstream
//! message the rest: a DNS message with the question and answers
//! length  u16
//! ```
//!
//! all integers but those in the message are little-endian.

use std::net::IpAddr;
use std::time::Duration;

use bulwark_wire::response::Response;

use crate::querylog::{QueryAction, QueryLogEntry};

/// longest rule or upstream name stored.
const MAX_TEXT_LEN: usize = 1024;

/// longest message stored. answers beyond it are left out.
const MAX_MESSAGE_LEN: usize = 4096;

/// upper bound for the length of a framed entry.
pub const MAX_LEN: usize = MAX_TEXT_LEN + MAX_MESSAGE_LEN + 64;

/// size of the length on either side.
const FRAME: usize = 2;

const FORWARDED: u8 = 0;
const CACHED: u8 = 1;
const BLOCKED: u8 = 2;
const REWRITTEN: u8 = 3;
const ERROR: u8 = 4;

const FLAG_ALLOWLISTED: u8 = 0b001;
const FLAG_IPV4: u8 = 0b010;
const FLAG_IPV6: u8 = 0b100;

/// shortens text to at most `max_len` bytes.
fn truncated(text: &str, max_len: usize) -> &str {
	&text[..text.floor_char_boundary(max_len)]
}

/// encodes an entry with its frame.
pub fn encode(entry: &QueryLogEntry) -> Vec<u8> {
	let (action, list_id, text) = match &entry.action {
		QueryAction::Forwarded { upstream } => (FORWARDED, 0, &**upstream),
		QueryAction::Cached => (CACHED, 0, ""),
		QueryAction::Blocked { rule, list_id } => (BLOCKED, *list_id, rule.as_str()),
		QueryAction::Rewritten { rule, list_id } => (REWRITTEN, *list_id, rule.as_str()),
		QueryAction::Error => (ERROR, 0, ""),
	};
	let text = truncated(text, MAX_TEXT_LEN);
	let mut flags = 0;
	if entry.allowlisted {
		flags |= FLAG_ALLOWLISTED;
	}
	// rounded up, so that quick answers do not seem to take no time.
	let elapsed = entry.elapsed.as_nanos().div_ceil(1000);
	let elapsed = u32::try_from(elapsed).unwrap_or(u32::MAX);
	let (header, sections) = entry.response.answers_only(MAX_MESSAGE_LEN);

	let mut out = Vec::with_capacity(64 + text.len() + sections.len());
	out.extend([0; FRAME]);
	out.extend(entry.time_ms.to_le_bytes());
	out.extend(elapsed.to_le_bytes());
	out.push(action);
	let flags_at = out.len();
	out.push(flags);
	out.extend(list_id.to_le_bytes());
	match entry.client_ip {
		Some(IpAddr::V4(ip)) => {
			out[flags_at] |= FLAG_IPV4;
			out.extend(ip.octets());
		}
		Some(IpAddr::V6(ip)) => {
			out[flags_at] |= FLAG_IPV6;
			out.extend(ip.octets());
		}
		None => {}
	}
	let text_len = u16::try_from(text.len()).expect("text is truncated");
	out.extend(text_len.to_le_bytes());
	out.extend_from_slice(text.as_bytes());
	out.extend(header);
	out.extend_from_slice(sections);

	let len = u16::try_from(out.len() - FRAME).expect("every part is bounded");
	out[..FRAME].copy_from_slice(&len.to_le_bytes());
	out.extend(len.to_le_bytes());
	out
}

/// splits the last entry off a buffer that ends with one, returning what precedes it and its contents.
/// returns `None` if the buffer is too short or damaged.
pub fn split_last(buf: &[u8]) -> Option<(&[u8], &[u8])> {
	let (_, len) = buf.split_last_chunk::<FRAME>()?;
	let framed = usize::from(u16::from_le_bytes(*len)) + 2 * FRAME;
	let (before, framed) = buf.split_at_checked(buf.len().checked_sub(framed)?)?;
	Some((before, unframe(framed, *len)?))
}

/// splits the first entry off a buffer, returning what follows it and its contents. returns `None` if
/// the buffer is too short or damaged.
pub fn split_first(buf: &[u8]) -> Option<(&[u8], &[u8])> {
	let (len, _) = buf.split_first_chunk::<FRAME>()?;
	let framed = usize::from(u16::from_le_bytes(*len)) + 2 * FRAME;
	let (framed, after) = buf.split_at_checked(framed)?;
	Some((after, unframe(framed, *len)?))
}

/// removes a frame, unless either side is not `len`.
fn unframe(framed: &[u8], len: [u8; FRAME]) -> Option<&[u8]> {
	framed.strip_prefix(&len)?.strip_suffix(&len)
}

/// an encoded entry whose fields are read in place.
#[derive(Debug, Clone, Copy)]
pub struct RecordView<'a> {
	/// Unix epoch milliseconds.
	pub time_ms: i64,
	/// source address, unless anonymized.
	pub client_ip: Option<IpAddr>,
	/// DNS message with the question and answers.
	pub message: &'a [u8],
	action: u8,
	list_id: u32,
	text: &'a [u8],
	allowlisted: bool,
	elapsed_us: u32,
}

impl<'a> RecordView<'a> {
	/// reads an entry's contents, as split off by [`split_last`]. returns `None` if they are damaged.
	pub fn parse(contents: &'a [u8]) -> Option<Self> {
		let (time_ms, rest) = contents.split_first_chunk()?;
		let (elapsed_us, rest) = rest.split_first_chunk()?;
		let (&[action, flags], rest) = rest.split_first_chunk()?;
		let (list_id, rest) = rest.split_first_chunk()?;
		let (client_ip, rest) = match flags & (FLAG_IPV4 | FLAG_IPV6) {
			0 => (None, rest),
			FLAG_IPV4 => {
				let (ip, rest) = rest.split_first_chunk::<4>()?;
				(Some(IpAddr::from(*ip)), rest)
			}
			FLAG_IPV6 => {
				let (ip, rest) = rest.split_first_chunk::<16>()?;
				(Some(IpAddr::from(*ip)), rest)
			}
			_ => return None,
		};
		let (text_len, rest) = rest.split_first_chunk()?;
		let (text, message) = rest.split_at_checked(u16::from_le_bytes(*text_len).into())?;
		Some(Self {
			time_ms: i64::from_le_bytes(*time_ms),
			client_ip,
			message,
			action,
			list_id: u32::from_le_bytes(*list_id),
			text,
			allowlisted: flags & FLAG_ALLOWLISTED != 0,
			elapsed_us: u32::from_le_bytes(*elapsed_us),
		})
	}

	/// whether the query was blocked.
	pub fn is_blocked(&self) -> bool {
		self.action == BLOCKED
	}

	/// copies the entry out of the buffer. returns `None` if it is damaged.
	pub fn to_entry(self) -> Option<QueryLogEntry> {
		let text = std::str::from_utf8(self.text).ok()?;
		let list_id = self.list_id;
		let action = match self.action {
			FORWARDED => QueryAction::Forwarded {
				upstream: text.into(),
			},
			CACHED => QueryAction::Cached,
			BLOCKED => QueryAction::Blocked {
				rule: text.into(),
				list_id,
			},
			REWRITTEN => QueryAction::Rewritten {
				rule: text.into(),
				list_id,
			},
			ERROR => QueryAction::Error,
			_ => return None,
		};
		Some(QueryLogEntry {
			time_ms: self.time_ms,
			client_ip: self.client_ip,
			action,
			allowlisted: self.allowlisted,
			response: Response::from_bytes(self.message)?,
			elapsed: Duration::from_micros(self.elapsed_us.into()),
		})
	}
}

#[cfg(test)]
mod tests {
	use bulwark_wire::consts::{RCODE_NOERROR, TYPE_TXT};
	use bulwark_wire::query::QueryKey;
	use bulwark_wire::response::Synthesized;

	use super::*;

	fn response(answers: usize) -> Response {
		let key = QueryKey::for_name("example.com", TYPE_TXT).unwrap();
		let start = Synthesized::new(&key, RCODE_NOERROR);
		(0..answers)
			.fold(start, |r, _| r.answer(TYPE_TXT, 60, &[b'x'; 200]))
			.finish()
	}

	fn entry(action: QueryAction, client_ip: Option<&str>) -> QueryLogEntry {
		QueryLogEntry {
			time_ms: 1_700_000_000_000,
			client_ip: client_ip.map(|ip| ip.parse().unwrap()),
			action,
			allowlisted: false,
			response: response(1),
			elapsed: Duration::from_micros(1234),
		}
	}

	fn round_trip(entry: &QueryLogEntry) -> QueryLogEntry {
		let encoded = encode(entry);
		assert!(encoded.len() <= MAX_LEN);
		let (rest, contents) = split_last(&encoded).unwrap();
		assert!(rest.is_empty());
		assert_eq!(split_first(&encoded).unwrap().1, contents);
		RecordView::parse(contents).unwrap().to_entry().unwrap()
	}

	#[test]
	fn entries_round_trip() {
		let rule = String::from("||example.com^");
		let entries = [
			entry(QueryAction::Cached, None),
			entry(QueryAction::Error, Some("::1")),
			entry(
				QueryAction::Forwarded {
					upstream: "1.1.1.1".into(),
				},
				Some("10.0.0.1"),
			),
			entry(
				QueryAction::Blocked {
					rule: rule.clone(),
					list_id: 70_000,
				},
				None,
			),
			QueryLogEntry {
				allowlisted: true,
				..entry(QueryAction::Rewritten { rule, list_id: 0 }, None)
			},
		];
		for entry in entries {
			assert_eq!(round_trip(&entry), entry);
		}
	}

	#[test]
	fn oversized_entries_are_shortened() {
		let action = QueryAction::Blocked {
			rule: "é".repeat(4000),
			list_id: 1,
		};
		let entry = QueryLogEntry {
			response: response(300),
			..entry(action, Some("::1"))
		};
		let stored = round_trip(&entry);
		let QueryAction::Blocked { rule, .. } = stored.action else {
			panic!("expected a block");
		};
		assert_eq!(rule, "é".repeat(512));
		assert_eq!(stored.response.message().answers().count(), 19);
	}

	#[test]
	fn damage_is_detected() {
		let encoded = encode(&entry(QueryAction::Cached, None));
		for len in 0..encoded.len() {
			assert!(split_first(&encoded[..len]).is_none());
			assert!(split_last(&encoded[encoded.len() - len..]).is_none());
		}
		// what a power cut may leave at the end of a file.
		let (_, contents) = split_last(&[0; 64]).unwrap();
		assert!(RecordView::parse(contents).is_none());
	}

	#[test]
	fn never_panics_on_corrupt_input() {
		let action = QueryAction::Forwarded {
			upstream: "1.1.1.1".into(),
		};
		let valid = encode(&entry(action, Some("10.0.0.1")));
		let mut seed = 1_u32;
		for _ in 0..100_000 {
			let mut next = || {
				seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
				usize::try_from(seed >> 8).unwrap()
			};
			let mut corrupt = valid.clone();
			for _ in 0..=next() % 3 {
				let at = next() % corrupt.len();
				corrupt[at] = next().to_le_bytes()[0];
			}
			let split = split_last(&corrupt).or(split_first(&corrupt));
			// also looks at contents whose frame is damaged.
			let contents = split.map_or(&corrupt[2..valid.len() - 2], |(_, contents)| contents);
			let _ = RecordView::parse(contents).and_then(RecordView::to_entry);
		}
	}
}
