//! wire-format DNS messages.
//!
//! messages stay encoded from the upstream's socket to the client's: [`message`] reads them in place,
//! [`query`] turns a client's query into a [`QueryKey`](query::QueryKey) and an answer to that key
//! into the client's reply, and [`response`] prepares answers for storage.

#![forbid(unsafe_code)]

pub mod message;
pub mod name;
pub mod punycode;
pub mod query;
pub mod response;
pub mod text;

/// record types, classes, response codes, and header bits used by Bulwark.
pub mod consts {
	/// IPv4 address record.
	pub const TYPE_A: u16 = 1;
	/// name server record.
	pub const TYPE_NS: u16 = 2;
	/// alias record.
	pub const TYPE_CNAME: u16 = 5;
	/// start-of-authority record.
	pub const TYPE_SOA: u16 = 6;
	/// reverse-lookup record.
	pub const TYPE_PTR: u16 = 12;
	/// mail exchange record.
	pub const TYPE_MX: u16 = 15;
	/// text record.
	pub const TYPE_TXT: u16 = 16;
	/// IPv6 address record.
	pub const TYPE_AAAA: u16 = 28;
	/// EDNS pseudo-record.
	pub const TYPE_OPT: u16 = 41;
	/// service binding record.
	pub const TYPE_SVCB: u16 = 64;
	/// HTTPS service binding record.
	pub const TYPE_HTTPS: u16 = 65;

	/// the Internet class.
	pub const CLASS_IN: u16 = 1;

	/// success.
	pub const RCODE_NOERROR: u8 = 0;
	/// malformed query.
	pub const RCODE_FORMERR: u8 = 1;
	/// server failure.
	pub const RCODE_SERVFAIL: u8 = 2;
	/// the name does not exist.
	pub const RCODE_NXDOMAIN: u8 = 3;
	/// unsupported kind of query.
	pub const RCODE_NOTIMP: u8 = 4;
	/// refused by policy.
	pub const RCODE_REFUSED: u8 = 5;

	/// length of the fixed message header.
	pub const HEADER_LEN: usize = 12;

	/// third header byte: the message is a response.
	pub(crate) const QR: u8 = 0x80;
	/// third header byte: the kind of query, zero for ordinary ones.
	pub(crate) const OPCODE: u8 = 0x78;
	/// third header byte: the message was truncated.
	pub(crate) const TC: u8 = 0x02;
	/// third header byte: recursion desired.
	pub(crate) const RD: u8 = 0x01;
	/// fourth header byte: recursion available.
	pub(crate) const RA: u8 = 0x80;
	/// fourth header byte: authenticated data.
	pub(crate) const AD: u8 = 0x20;
	/// fourth header byte: checking disabled.
	pub(crate) const CD: u8 = 0x10;
	/// OPT flags: DNSSEC records wanted.
	pub(crate) const DO: u8 = 0x80;
}

#[cfg(test)]
mod tests;
