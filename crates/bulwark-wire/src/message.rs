//! borrowed views of messages.

use std::net::IpAddr;

use crate::consts::{HEADER_LEN, QR, TC, TYPE_A, TYPE_AAAA, TYPE_HTTPS, TYPE_OPT, TYPE_SVCB};
use crate::name;

/// service binding parameters that hold addresses.
pub(crate) const SVC_IPV4_HINT: u16 = 4;
pub(crate) const SVC_IPV6_HINT: u16 = 6;

/// reads a big-endian integer.
pub(crate) fn read_u16(buf: &[u8], pos: usize) -> Option<u16> {
	Some(u16::from_be_bytes(*buf.get(pos..)?.first_chunk()?))
}

/// reads a big-endian integer.
pub(crate) fn read_u32(buf: &[u8], pos: usize) -> Option<u32> {
	Some(u32::from_be_bytes(*buf.get(pos..)?.first_chunk()?))
}

/// where a record appears in a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
	/// answers to the question.
	Answer,
	/// authority records, such as the SOA of a negative answer.
	Authority,
	/// supporting records.
	Additional,
}

/// a resource record within a message.
#[derive(Debug, Clone, Copy)]
pub struct Record<'a> {
	/// section holding the record.
	pub section: Section,
	/// offset of the owner name, where the record starts.
	pub start: usize,
	/// record type.
	pub rtype: u16,
	/// record class; for OPT, the sender's UDP payload size.
	pub class: u16,
	/// time to live in seconds; for OPT, the extended response code and flags.
	pub ttl: u32,
	/// offset of the TTL field.
	pub ttl_offset: usize,
	/// record data, which may contain compressed names.
	pub data: &'a [u8],
	/// offset of `data`.
	pub data_offset: usize,
}

/// iterates over the keys and values of a service binding, up to the first malformed one.
pub(crate) fn svc_params(data: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
	// a priority and an uncompressed target name precede the parameters.
	let mut rest = name::skip(data, 2)
		.and_then(|at| data.get(at..))
		.unwrap_or_default();
	std::iter::from_fn(move || {
		let (key, len) = (read_u16(rest, 0)?, read_u16(rest, 2)?);
		let (value, after) = rest[4..].split_at_checked(len.into())?;
		rest = after;
		Some((key, value))
	})
}

/// the addresses in a service binding's value for `key`, if it holds any.
pub(crate) fn hint_addresses(key: u16, value: &[u8]) -> Vec<IpAddr> {
	match key {
		SVC_IPV4_HINT => {
			let addresses = value.as_chunks::<4>().0.iter();
			addresses.copied().map(IpAddr::from).collect()
		}
		SVC_IPV6_HINT => {
			let addresses = value.as_chunks::<16>().0.iter();
			addresses.copied().map(IpAddr::from).collect()
		}
		_ => Vec::new(),
	}
}

impl Record<'_> {
	/// the addresses in an address record or in the hints of a service binding.
	pub fn addresses(&self) -> impl Iterator<Item = IpAddr> {
		let address = match self.rtype {
			TYPE_A => <[u8; 4]>::try_from(self.data).map(IpAddr::from).ok(),
			TYPE_AAAA => <[u8; 16]>::try_from(self.data).map(IpAddr::from).ok(),
			_ => None,
		};
		let hints = match self.rtype {
			TYPE_HTTPS | TYPE_SVCB => svc_params(self.data)
				.flat_map(|(key, value)| hint_addresses(key, value))
				.collect(),
			_ => Vec::new(),
		};
		address.into_iter().chain(hints)
	}

	/// offset after the record.
	pub(crate) fn end(&self) -> usize {
		self.data_offset + self.data.len()
	}
}

/// a message with a well-formed structure and at most one question.
#[derive(Debug, Clone, Copy)]
pub struct Message<'a> {
	buf: &'a [u8],
	question_end: usize,
}

impl<'a> Message<'a> {
	/// checks a message's structure. returns `None` if it is malformed or has several questions.
	pub fn parse(buf: &'a [u8]) -> Option<Self> {
		let question_end = match read_u16(buf, 4)? {
			0 => HEADER_LEN,
			// there is nothing before the question that its name could point to.
			1 => name::skip_uncompressed(buf, HEADER_LEN)? + 4,
			_ => return None,
		};
		if buf.len() < question_end {
			return None;
		}
		let message = Self { buf, question_end };
		let records = message.records().count();
		(records == message.record_counts().iter().sum()).then_some(message)
	}

	/// views a message that is known to be well-formed.
	pub(crate) fn from_valid(buf: &'a [u8], question_end: usize) -> Self {
		Self { buf, question_end }
	}

	/// the encoded message.
	pub fn bytes(&self) -> &'a [u8] {
		self.buf
	}

	/// whether the message is a response rather than a query.
	pub fn is_response(&self) -> bool {
		self.buf[2] & QR != 0
	}

	/// whether records are missing because the message was too long for its transport.
	pub fn is_truncated(&self) -> bool {
		self.buf[2] & TC != 0
	}

	/// response code, without the EDNS extension.
	pub fn rcode(&self) -> u8 {
		self.buf[3] & 0x0F
	}

	/// the encoded question: name, type, and class. empty if there is none.
	pub fn question(&self) -> &'a [u8] {
		&self.buf[HEADER_LEN..self.question_end]
	}

	/// number of answer, authority, and additional records.
	pub(crate) fn record_counts(&self) -> [usize; 3] {
		[6, 8, 10].map(|pos| usize::from(u16::from_be_bytes([self.buf[pos], self.buf[pos + 1]])))
	}

	/// the records of every section, in order.
	pub fn records(&self) -> impl Iterator<Item = Record<'a>> {
		let buf = self.buf;
		let [answers, authorities, additionals] = self.record_counts();
		let sections = std::iter::repeat_n(Section::Answer, answers)
			.chain(std::iter::repeat_n(Section::Authority, authorities))
			.chain(std::iter::repeat_n(Section::Additional, additionals));
		let mut start = self.question_end;
		sections.map_while(move |section| {
			let fixed = name::skip(buf, start)?;
			let data_offset = fixed + 10;
			let len = usize::from(read_u16(buf, fixed + 8)?);
			let record = Record {
				section,
				start,
				rtype: read_u16(buf, fixed)?,
				class: read_u16(buf, fixed + 2)?,
				ttl: read_u32(buf, fixed + 4)?,
				ttl_offset: fixed + 4,
				data: buf.get(data_offset..data_offset + len)?,
				data_offset,
			};
			start = record.end();
			Some(record)
		})
	}

	/// the answer records.
	pub fn answers(&self) -> impl Iterator<Item = Record<'a>> {
		self.records().take(self.record_counts()[0])
	}

	/// the EDNS pseudo-record.
	pub(crate) fn opt(&self) -> Option<Record<'a>> {
		self.records()
			.find(|r| r.section == Section::Additional && r.rtype == TYPE_OPT)
	}
}
