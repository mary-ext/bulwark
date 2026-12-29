//! blocked, rewritten, and error response synthesis.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::LazyLock;

use bulwark_config::BlockingMode;
use bulwark_filter::rule::{RewriteData, RewriteRcode};
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CNAME, MX, PTR, SOA, TXT};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::txt::ParseError;

/// builds a response shell from the query.
fn base(query: &Message) -> Message {
	let mut m = Message::new(
		query.metadata.id,
		MessageType::Response,
		query.metadata.op_code,
	);
	m.metadata.recursion_desired = query.metadata.recursion_desired;
	m.metadata.recursion_available = true;
	for q in &query.queries {
		m.queries.push(q.clone());
	}
	if let Some(edns) = &query.edns {
		m.set_edns(edns.clone());
	}
	m
}

fn qtype(query: &Message) -> RecordType {
	query
		.queries
		.first()
		.map(|q| q.query_type())
		.unwrap_or(RecordType::A)
}

fn qname(query: &Message) -> Name {
	query
		.queries
		.first()
		.map(|q| q.name().clone())
		.unwrap_or_else(Name::root)
}

/// returns the address record answering the question, if it asks for an address.
fn address_record(query: &Message, ttl: u32, v4: Ipv4Addr, v6: Ipv6Addr) -> Option<Record> {
	let rdata = match qtype(query) {
		RecordType::A => RData::A(A(v4)),
		RecordType::AAAA => RData::AAAA(AAAA(v6)),
		_ => return None,
	};
	Some(Record::from_rdata(qname(query), ttl, rdata))
}

/// builds an SOA for negative caching (RFC 2308).
fn negative_soa(name: Name, ttl: u32) -> Record {
	static MNAME: LazyLock<Name> = LazyLock::new(|| {
		Name::from_str("fake-for-negative-caching.bulwark.invalid.")
			.unwrap_or_else(|_| Name::root())
	});
	static RNAME: LazyLock<Name> = LazyLock::new(|| {
		Name::from_str("hostmaster.bulwark.invalid.").unwrap_or_else(|_| Name::root())
	});
	// SOA timers are signed in hickory.
	let secs = i32::try_from(ttl).unwrap_or(i32::MAX);
	let soa = SOA::new(
		MNAME.clone(),
		RNAME.clone(),
		1,                       // serial
		secs,                    // refresh
		secs,                    // retry
		secs.saturating_mul(10), // expire
		ttl,                     // minimum — drives the negative-cache TTL
	);
	Record::from_rdata(name, ttl, RData::SOA(soa))
}

/// synthesize a blocked response per the configured [`BlockingMode`].
pub fn block_response(
	query: &Message,
	mode: BlockingMode,
	custom_v4: Ipv4Addr,
	custom_v6: Ipv6Addr,
	ttl: u32,
) -> Message {
	let mut m = base(query);
	match mode {
		BlockingMode::NxDomain => {
			m.metadata.response_code = ResponseCode::NXDomain;
			m.authorities.push(negative_soa(qname(query), ttl));
		}
		BlockingMode::Refused => m.metadata.response_code = ResponseCode::Refused,
		// NOERROR, empty + SOA
		BlockingMode::NoData => m.authorities.push(negative_soa(qname(query), ttl)),
		BlockingMode::NullIp => m.answers.extend(address_record(
			query,
			ttl,
			Ipv4Addr::UNSPECIFIED,
			Ipv6Addr::UNSPECIFIED,
		)),
		BlockingMode::CustomIp => {
			m.answers
				.extend(address_record(query, ttl, custom_v4, custom_v6));
		}
	}
	m
}

/// builds TXT data, splitting text that exceeds the limit of a single character-string.
fn txt_from_text(text: &str) -> Result<TXT, ParseError> {
	const MAX_CHARACTER_STRING: usize = 255;
	let strings: Vec<&[u8]> = match text.as_bytes() {
		// a TXT record needs at least one string, even if empty.
		[] => vec![&[]],
		bytes => bytes.chunks(MAX_CHARACTER_STRING).collect(),
	};
	TXT::try_new(strings.into_iter())
}

/// result of rewrite synthesis.
pub enum Rewritten {
	/// the response is complete.
	Done(Message),
	/// a CNAME was inserted; resolve `target` and append A/AAAA answers.
	ResolveCname {
		/// response so far, answering with the CNAME.
		message: Message,
		/// name left to resolve.
		target: Name,
	},
}

/// synthesize a response for a `$dnsrewrite` / hosts rewrite.
pub fn rewrite_response(query: &Message, data: &RewriteData, ttl: u32) -> Rewritten {
	let mut m = base(query);
	let name = qname(query);
	let qt = qtype(query);
	match data {
		RewriteData::A(ip) => {
			if qt == RecordType::A {
				m.answers
					.push(Record::from_rdata(name, ttl, RData::A(A(*ip))));
			}
			Rewritten::Done(m)
		}
		RewriteData::Aaaa(ip) => {
			if qt == RecordType::AAAA {
				m.answers
					.push(Record::from_rdata(name, ttl, RData::AAAA(AAAA(*ip))));
			}
			Rewritten::Done(m)
		}
		RewriteData::Txt(text) => {
			if qt == RecordType::TXT {
				// text too long for any DNS message is answered with no data.
				if let Ok(txt) = txt_from_text(text) {
					m.answers
						.push(Record::from_rdata(name, ttl, RData::TXT(txt)));
				}
			}
			Rewritten::Done(m)
		}
		RewriteData::Mx {
			preference,
			exchange,
		} => {
			if qt == RecordType::MX {
				let ex = Name::from_str(exchange).unwrap_or_else(|_| Name::root());
				m.answers.push(Record::from_rdata(
					name,
					ttl,
					RData::MX(MX::new(*preference, ex)),
				));
			}
			Rewritten::Done(m)
		}
		RewriteData::Ptr(target) => {
			if qt == RecordType::PTR {
				let t = Name::from_str(target).unwrap_or_else(|_| Name::root());
				m.answers
					.push(Record::from_rdata(name, ttl, RData::PTR(PTR(t))));
			}
			Rewritten::Done(m)
		}
		RewriteData::Rcode(rc) => {
			m.metadata.response_code = match rc {
				RewriteRcode::NoError => ResponseCode::NoError,
				RewriteRcode::NxDomain => ResponseCode::NXDomain,
				RewriteRcode::Refused => ResponseCode::Refused,
				RewriteRcode::ServFail => ResponseCode::ServFail,
			};
			Rewritten::Done(m)
		}
		RewriteData::Cname(target) => {
			let target_name = Name::from_str(target).unwrap_or_else(|_| Name::root());
			m.answers.push(Record::from_rdata(
				name,
				ttl,
				RData::CNAME(CNAME(target_name.clone())),
			));
			if matches!(qt, RecordType::A | RecordType::AAAA) {
				Rewritten::ResolveCname {
					message: m,
					target: target_name,
				}
			} else {
				Rewritten::Done(m)
			}
		}
	}
}

/// builds an error response.
pub fn error_response(query: &Message, rcode: ResponseCode) -> Message {
	let mut m = base(query);
	m.metadata.response_code = rcode;
	m
}

#[cfg(test)]
mod tests {
	use super::*;
	use hickory_proto::op::{OpCode, Query};
	use hickory_proto::rr::DNSClass;

	fn query(name: &str, rtype: RecordType) -> Message {
		let mut m = Message::new(7, MessageType::Query, OpCode::Query);
		let mut q = Query::query(Name::from_str(name).unwrap(), rtype);
		q.set_query_class(DNSClass::IN);
		m.queries.push(q);
		m
	}

	#[test]
	fn nxdomain_block() {
		let r = block_response(
			&query("a.com.", RecordType::A),
			BlockingMode::NxDomain,
			Ipv4Addr::UNSPECIFIED,
			Ipv6Addr::UNSPECIFIED,
			10,
		);
		assert_eq!(r.metadata.response_code, ResponseCode::NXDomain);
		assert_eq!(r.metadata.id, 7);
	}

	#[test]
	fn nxdomain_and_nodata_carry_soa_for_negative_caching() {
		for mode in [BlockingMode::NxDomain, BlockingMode::NoData] {
			let r = block_response(
				&query("a.com.", RecordType::A),
				mode,
				Ipv4Addr::UNSPECIFIED,
				Ipv6Addr::UNSPECIFIED,
				42,
			);
			assert_eq!(r.authorities.len(), 1, "{mode:?} should carry an SOA");
			match &r.authorities[0].data {
				RData::SOA(soa) => {
					assert_eq!(soa.minimum, 42, "SOA minimum drives the negative-cache TTL")
				}
				other => panic!("expected SOA authority, got {other:?}"),
			}
			assert_eq!(r.authorities[0].ttl, 42);
		}
	}

	#[test]
	fn null_ip_block_a() {
		let r = block_response(
			&query("a.com.", RecordType::A),
			BlockingMode::NullIp,
			Ipv4Addr::UNSPECIFIED,
			Ipv6Addr::UNSPECIFIED,
			10,
		);
		assert_eq!(r.answers.len(), 1);
		assert!(matches!(&r.answers[0].data, RData::A(A(ip)) if ip.is_unspecified()));
	}

	#[test]
	fn null_ip_block_aaaa_for_a_query_is_nodata() {
		let r = block_response(
			&query("a.com.", RecordType::HTTPS),
			BlockingMode::NullIp,
			Ipv4Addr::UNSPECIFIED,
			Ipv6Addr::UNSPECIFIED,
			10,
		);
		assert!(r.answers.is_empty());
		assert_eq!(r.metadata.response_code, ResponseCode::NoError);
	}

	#[test]
	fn rewrite_a() {
		let data = RewriteData::A(Ipv4Addr::new(1, 2, 3, 4));
		match rewrite_response(&query("a.com.", RecordType::A), &data, 30) {
			Rewritten::Done(m) => assert_eq!(m.answers.len(), 1),
			_ => panic!("expected done"),
		}
	}

	#[test]
	fn rewrite_txt_splits_long_text() {
		for (len, strings) in [(0, 1), (255, 1), (256, 2), (600, 3)] {
			let text = "x".repeat(len);
			let data = RewriteData::Txt(text.clone());
			let Rewritten::Done(m) = rewrite_response(&query("a.com.", RecordType::TXT), &data, 30)
			else {
				panic!("expected done");
			};
			let decoded = Message::from_vec(&m.to_vec().unwrap()).unwrap();
			let RData::TXT(txt) = &decoded.answers[0].data else {
				panic!("expected TXT");
			};
			assert_eq!(txt.txt_data.len(), strings, "{len} bytes");
			assert_eq!(txt.txt_data.concat(), text.as_bytes());
		}
	}

	#[test]
	fn rewrite_cname_requests_resolution() {
		let data = RewriteData::Cname("target.example.net.".into());
		match rewrite_response(&query("a.com.", RecordType::A), &data, 30) {
			Rewritten::ResolveCname { target, .. } => {
				assert_eq!(target.to_ascii(), "target.example.net.")
			}
			_ => panic!("expected cname resolution"),
		}
	}
}
