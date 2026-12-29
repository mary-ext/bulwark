//! text forms of record types, response codes, and records, for people to read.

use std::borrow::Cow;
use std::fmt::{self, Write};
use std::net::IpAddr;

use crate::consts::{
	TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_HTTPS, TYPE_MX, TYPE_NS, TYPE_OPT, TYPE_PTR, TYPE_SOA,
	TYPE_SVCB, TYPE_TXT,
};
use crate::message::{
	hint_addresses, read_u16, read_u32, svc_params, Message, Record, SVC_IPV4_HINT, SVC_IPV6_HINT,
};
use crate::name;

// #region labels

const TYPE_DNAME: u16 = 39;
const TYPE_SRV: u16 = 33;
const TYPE_SPF: u16 = 99;
const TYPE_CAA: u16 = 257;

/// record types that have a name, most common first.
const TYPES: &[(u16, &str)] = &[
	(TYPE_A, "A"),
	(TYPE_AAAA, "AAAA"),
	(TYPE_HTTPS, "HTTPS"),
	(TYPE_PTR, "PTR"),
	(TYPE_SRV, "SRV"),
	(TYPE_TXT, "TXT"),
	(TYPE_CNAME, "CNAME"),
	(TYPE_NS, "NS"),
	(TYPE_SOA, "SOA"),
	(TYPE_MX, "MX"),
	(TYPE_SVCB, "SVCB"),
	(13, "HINFO"),
	(17, "RP"),
	(18, "AFSDB"),
	(24, "SIG"),
	(25, "KEY"),
	(29, "LOC"),
	(35, "NAPTR"),
	(36, "KX"),
	(37, "CERT"),
	(TYPE_DNAME, "DNAME"),
	(TYPE_OPT, "OPT"),
	(42, "APL"),
	(43, "DS"),
	(44, "SSHFP"),
	(45, "IPSECKEY"),
	(46, "RRSIG"),
	(47, "NSEC"),
	(48, "DNSKEY"),
	(49, "DHCID"),
	(50, "NSEC3"),
	(51, "NSEC3PARAM"),
	(52, "TLSA"),
	(53, "SMIMEA"),
	(55, "HIP"),
	(59, "CDS"),
	(60, "CDNSKEY"),
	(61, "OPENPGPKEY"),
	(62, "CSYNC"),
	(63, "ZONEMD"),
	(TYPE_SPF, "SPF"),
	(108, "EUI48"),
	(109, "EUI64"),
	(249, "TKEY"),
	(250, "TSIG"),
	(251, "IXFR"),
	(252, "AXFR"),
	(255, "ANY"),
	(256, "URI"),
	(TYPE_CAA, "CAA"),
];

/// label of a record type, such as `AAAA`, or `TYPE65400` if it has no name (RFC 3597).
pub fn rtype_label(rtype: u16) -> Cow<'static, str> {
	match TYPES.iter().find(|(number, _)| *number == rtype) {
		Some((_, label)) => Cow::Borrowed(label),
		None => Cow::Owned(format!("TYPE{rtype}")),
	}
}

/// reads a label written by [`rtype_label`], in any case. returns `None` if it names no type.
pub fn parse_rtype(label: &str) -> Option<u16> {
	let named = TYPES.iter().find(|(_, l)| l.eq_ignore_ascii_case(label));
	if let Some((number, _)) = named {
		return Some(*number);
	}
	let (prefix, number) = label.split_at_checked(4)?;
	let is_number = prefix.eq_ignore_ascii_case("TYPE") && !number.starts_with('+');
	number.parse().ok().filter(|_| is_number)
}

/// label of a response code, such as `NXDOMAIN`.
pub fn rcode_label(rcode: u8) -> &'static str {
	const LABELS: [&str; 12] = [
		"NOERROR",
		"FORMERR",
		"SERVFAIL",
		"NXDOMAIN",
		"NOTIMP",
		"REFUSED",
		"YXDOMAIN",
		"YXRRSET",
		"NXRRSET",
		"NOTAUTH",
		"NOTZONE",
		"DSOTYPENI",
	];
	LABELS
		.get(usize::from(rcode))
		.copied()
		.unwrap_or("RESERVED")
}

// #endregion

// #region records

/// describes each answer in a message, such as `A 192.0.2.1`.
pub fn describe_answers(message: &Message<'_>) -> Vec<String> {
	message
		.answers()
		.map(|record| {
			let label = rtype_label(record.rtype);
			let data = known_data(message.bytes(), &record).unwrap_or_else(|| opaque(record.data));
			format!("{label} {data}")
		})
		.collect()
}

/// a name as text, with the trailing dot.
fn full_name(buf: &[u8], pos: usize) -> Option<String> {
	name::to_text(buf, pos).map(|name| name + ".")
}

/// record data in the generic form for types without their own (RFC 3597).
fn opaque(data: &[u8]) -> String {
	let mut text = format!("\\# {}", data.len());
	if !data.is_empty() {
		text.push(' ');
	}
	for byte in data {
		push(&mut text, format_args!("{byte:02x}"));
	}
	text
}

fn push(text: &mut String, args: fmt::Arguments<'_>) {
	// writing to a string never fails.
	let _ = text.write_fmt(args);
}

/// record data in the form particular to its type. returns `None` if there is none or it is malformed.
fn known_data(buf: &[u8], record: &Record<'_>) -> Option<String> {
	let (data, at) = (record.data, record.data_offset);
	match record.rtype {
		TYPE_A | TYPE_AAAA => record.addresses().next().map(|ip| ip.to_string()),
		TYPE_CNAME | TYPE_DNAME | TYPE_NS | TYPE_PTR => full_name(buf, at),
		TYPE_MX => Some(format!(
			"{} {}",
			read_u16(data, 0)?,
			full_name(buf, at + 2)?
		)),
		TYPE_SRV => {
			let [priority, weight, port] = [0, 2, 4].map(|pos| read_u16(data, pos));
			let target = full_name(buf, at + 6)?;
			Some(format!("{} {} {} {target}", priority?, weight?, port?))
		}
		TYPE_SOA => {
			let contact = name::skip(buf, at)?;
			let numbers = name::skip(buf, contact)?;
			let mut text = format!("{} {}", full_name(buf, at)?, full_name(buf, contact)?);
			for index in 0..5 {
				push(
					&mut text,
					format_args!(" {}", read_u32(buf, numbers + index * 4)?),
				);
			}
			Some(text)
		}
		TYPE_TXT | TYPE_SPF => character_strings(data),
		TYPE_CAA => {
			let (flags, rest) = data.split_first()?;
			let (tag, value) = split_string(rest)?;
			Some(format!("{flags} {} {}", tag.escape_ascii(), quoted(value)))
		}
		TYPE_SVCB | TYPE_HTTPS => service_binding(data),
		_ => None,
	}
}

/// splits a length-prefixed string off the front of record data.
fn split_string(data: &[u8]) -> Option<(&[u8], &[u8])> {
	let (len, rest) = data.split_first()?;
	rest.split_at_checked(usize::from(*len))
}

fn quoted(string: &[u8]) -> String {
	format!("\"{}\"", string.escape_ascii())
}

fn character_strings(mut data: &[u8]) -> Option<String> {
	let mut strings = Vec::new();
	while !data.is_empty() {
		let (string, rest) = split_string(data)?;
		strings.push(quoted(string));
		data = rest;
	}
	Some(strings.join(" "))
}

fn service_binding(data: &[u8]) -> Option<String> {
	const NAMES: [&str; 7] = [
		"mandatory",
		"alpn",
		"no-default-alpn",
		"port",
		"ipv4hint",
		"ech",
		"ipv6hint",
	];
	const ALPN: u16 = 1;
	const PORT: u16 = 3;

	let mut text = format!("{} {}", read_u16(data, 0)?, full_name(data, 2)?);
	for (key, value) in svc_params(data) {
		match NAMES.get(usize::from(key)) {
			Some(name) => push(&mut text, format_args!(" {name}")),
			None => push(&mut text, format_args!(" key{key}")),
		}
		let values: Vec<String> = match key {
			ALPN => {
				let mut rest = value;
				std::iter::from_fn(|| {
					let (id, after) = split_string(rest)?;
					rest = after;
					Some(id.escape_ascii().to_string())
				})
				.collect()
			}
			PORT => read_u16(value, 0).iter().map(u16::to_string).collect(),
			SVC_IPV4_HINT | SVC_IPV6_HINT => {
				let addresses = hint_addresses(key, value);
				addresses.iter().map(IpAddr::to_string).collect()
			}
			_ if value.is_empty() => Vec::new(),
			_ => vec![format!("({} bytes)", value.len())],
		};
		if !values.is_empty() {
			push(&mut text, format_args!("={}", values.join(",")));
		}
	}
	Some(text)
}

// #endregion

#[cfg(test)]
mod tests {
	use hickory_proto::rr::RecordType;

	use super::*;
	use crate::consts::RCODE_NOERROR;
	use crate::query::QueryKey;
	use crate::response::Synthesized;

	/// describes a single answer with the given data.
	fn describe(rtype: u16, data: &[u8]) -> String {
		let key = QueryKey::for_name("example.com", rtype).unwrap();
		let response = Synthesized::new(&key, RCODE_NOERROR)
			.answer(rtype, 60, data)
			.finish();
		describe_answers(&response.message()).remove(0)
	}

	#[test]
	fn type_labels_match_the_reference() {
		for (number, label) in TYPES {
			let reference = RecordType::from(*number);
			if !matches!(reference, RecordType::Unknown(_)) {
				assert_eq!(reference.to_string(), *label);
			}
			assert_eq!(rtype_label(*number), *label);
			assert_eq!(parse_rtype(&label.to_lowercase()), Some(*number));
		}
	}

	#[test]
	fn nameless_types_round_trip() {
		assert_eq!(rtype_label(65400), "TYPE65400");
		assert_eq!(parse_rtype("type65400"), Some(65400));
		for invalid in ["", "TYPE", "TYPE+1", "TYPE65536", "BOGUS", "é"] {
			assert_eq!(parse_rtype(invalid), None, "{invalid}");
		}
	}

	#[test]
	fn describes_common_records() {
		// the owner name is at offset 12 of the message.
		let pointer = [0xC0, 12];
		assert_eq!(describe(TYPE_A, &[192, 0, 2, 1]), "A 192.0.2.1");
		let mut v6 = [0; 16];
		v6[15] = 1;
		assert_eq!(describe(TYPE_AAAA, &v6), "AAAA ::1");
		assert_eq!(describe(TYPE_CNAME, &pointer), "CNAME example.com.");
		assert_eq!(describe(TYPE_NS, &[0]), "NS .");
		let mx = [&[0, 10], &pointer[..]].concat();
		assert_eq!(describe(TYPE_MX, &mx), "MX 10 example.com.");
		let srv = [&[0, 1, 0, 2, 0x01, 0xBB], &pointer[..]].concat();
		assert_eq!(describe(TYPE_SRV, &srv), "SRV 1 2 443 example.com.");
		let soa = [&pointer[..], &pointer, &[0, 0, 0, 7].repeat(5)].concat();
		assert_eq!(
			describe(TYPE_SOA, &soa),
			"SOA example.com. example.com. 7 7 7 7 7"
		);
		assert_eq!(
			describe(TYPE_TXT, b"\x03a\"b\x00\x01\xFF"),
			r#"TXT "a\"b" "" "\xff""#
		);
		assert_eq!(
			describe(TYPE_CAA, b"\x00\x05issueca.test"),
			r#"CAA 0 issue "ca.test""#
		);
	}

	#[test]
	fn describes_service_bindings() {
		let data = [
			&[0, 1, 0][..],
			b"\x00\x01\x00\x06\x02h3\x02h2",
			&[0, 2, 0, 0],
			&[0, 3, 0, 2, 0x20, 0xFB],
			&[0, 4, 0, 8, 192, 0, 2, 1, 192, 0, 2, 2],
			&[0, 5, 0, 3, 1, 2, 3],
			&[0, 9, 0, 1, 7],
		]
		.concat();
		assert_eq!(
			describe(TYPE_HTTPS, &data),
			"HTTPS 1 . alpn=h3,h2 no-default-alpn port=8443 ipv4hint=192.0.2.1,192.0.2.2 \
			 ech=(3 bytes) key9=(1 bytes)"
		);
	}

	#[test]
	fn falls_back_to_the_generic_form() {
		assert_eq!(describe(43, &[0xAB, 1]), r"DS \# 2 ab01");
		assert_eq!(describe(65400, &[]), r"TYPE65400 \# 0");
		assert_eq!(describe(TYPE_A, &[1, 2, 3]), r"A \# 3 010203", "malformed");
		assert_eq!(
			describe(TYPE_TXT, &[9, b'a']),
			r"TXT \# 2 0961",
			"malformed"
		);
	}
}
