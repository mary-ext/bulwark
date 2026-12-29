//! checks the codec against hickory's.

use std::str::FromStr;

use hickory_proto::op::{Edns, Message as Reference, MessageType, OpCode, Query as Question};
use hickory_proto::rr::rdata::{A, CNAME, SOA};
use hickory_proto::rr::{Name, RData, Record, RecordType};

use crate::consts::{
	RCODE_FORMERR, RCODE_NOERROR, RCODE_NOTIMP, TYPE_A, TYPE_AAAA, TYPE_HTTPS, TYPE_TXT,
};
use crate::message::Message;
use crate::query::{KeyFlags, Query, QueryKey, Rejection, ReplyTransport};
use crate::response::{answers, cache_ttl, normalize, Response, Synthesized};
use crate::text::describe_answers;

fn name(text: &str) -> Name {
	Name::from_ascii(text).unwrap()
}

/// a query, with EDNS of the given payload size and DO bit if any.
fn query(qname: &str, edns: Option<(u16, bool)>) -> Reference {
	let mut m = Reference::new(0x1234, MessageType::Query, OpCode::Query);
	m.metadata.recursion_desired = true;
	m.queries.push(Question::query(name(qname), RecordType::A));
	if let Some((payload, dnssec_ok)) = edns {
		let mut e = Edns::new();
		e.set_max_payload(payload);
		e.set_dnssec_ok(dnssec_ok);
		m.set_edns(e);
	}
	m
}

/// an upstream's compressed response with a CNAME, `addresses` A records, and EDNS.
fn upstream_response(qname: &str, addresses: u8) -> Vec<u8> {
	let mut m = query(qname, Some((4096, false)));
	m.metadata.message_type = MessageType::Response;
	m.metadata.recursion_available = true;
	m.metadata.authentic_data = true;
	let target = name("cdn.example.net.");
	m.answers.push(Record::from_rdata(
		name(qname),
		300,
		RData::CNAME(CNAME(target.clone())),
	));
	for i in 0..addresses {
		let address = RData::A(A::new(192, 0, 2, i));
		m.answers
			.push(Record::from_rdata(target.clone(), 60, address));
	}
	m.to_vec().unwrap()
}

fn key(qname: &str) -> QueryKey {
	QueryKey::for_name(qname, TYPE_A).unwrap()
}

fn decode(bytes: &[u8]) -> Reference {
	Reference::from_vec(bytes).unwrap()
}

#[test]
fn reads_queries() {
	for (edns, dnssec_ok) in [
		(None, false),
		(Some((1232, false)), false),
		(Some((4096, true)), true),
	] {
		let wire = query("MixedCase.Example.", edns).to_vec().unwrap();
		let q = Query::parse(&wire).unwrap();
		assert_eq!(q.key().name(), "mixedcase.example");
		assert_eq!(q.key().rtype(), TYPE_A);
		assert_eq!(q.key().flags().dnssec_ok, dnssec_ok);
	}
}

#[test]
fn key_ignores_case_but_not_flags_or_type() {
	assert_eq!(key("A.test"), key("a.TEST."));
	assert_ne!(
		key("a.test"),
		QueryKey::for_name("a.test", TYPE_AAAA).unwrap()
	);
	let flagged = |dnssec_ok, checking_disabled| {
		let flags = KeyFlags {
			dnssec_ok,
			checking_disabled,
		};
		QueryKey::new(key("a.test").question(), flags)
	};
	assert_ne!(flagged(false, false), flagged(true, false));
	assert_ne!(flagged(false, false), flagged(false, true));
	// the HTTPS type's code is that of the letter `A`.
	let https = QueryKey::for_name("a.test", TYPE_HTTPS).unwrap();
	assert_eq!(https.rtype(), TYPE_HTTPS);
}

#[test]
fn rejects_what_is_not_a_query() {
	let mut response = query("a.test.", None);
	response.metadata.message_type = MessageType::Response;
	let response = response.to_vec().unwrap();
	assert_eq!(Query::parse(&response).unwrap_err(), Rejection::Ignore);
	assert_eq!(Query::parse(&[0; 11]).unwrap_err(), Rejection::Ignore);

	let rcode = |wire: &[u8]| match Query::parse(wire) {
		Err(Rejection::Reply(reply)) => {
			assert_eq!(reply[..2], wire[..2]);
			Message::parse(&reply).unwrap().rcode()
		}
		other => panic!("expected an error reply, got {other:?}"),
	};
	let valid = query("a.test.", None).to_vec().unwrap();
	let mut notify = valid.clone();
	notify[2] |= 4 << 3;
	assert_eq!(rcode(&notify), RCODE_NOTIMP);
	assert_eq!(rcode(&valid[..valid.len() - 1]), RCODE_FORMERR);
	let mut two_questions = valid.clone();
	two_questions[5] = 2;
	assert_eq!(rcode(&two_questions), RCODE_FORMERR);
	// the name points at the header, or at itself.
	for target in [0, 12] {
		let mut compressed = valid[..12].to_vec();
		compressed.extend([1, b'x', 0xC0, target, 0, 1, 0, 1]);
		assert_eq!(rcode(&compressed), RCODE_FORMERR);
	}
	let mut no_question = valid;
	no_question[5] = 0;
	assert_eq!(rcode(&no_question), RCODE_FORMERR);
}

#[test]
fn upstream_query_matches_reference() {
	let flags = KeyFlags {
		dnssec_ok: true,
		checking_disabled: true,
	};
	let wire = QueryKey::new(key("a.test").question(), flags).to_query();
	let m = decode(&wire);
	assert_eq!(m.queries[0].name().to_ascii(), "a.test.");
	assert!(m.metadata.recursion_desired && m.metadata.checking_disabled);
	assert!(m.edns.unwrap().flags().dnssec_ok);
	let m = decode(&key("a.test").to_query_without_edns());
	assert!(m.edns.is_none());
	assert_eq!(m.queries[0].name().to_ascii(), "a.test.");
}

#[test]
fn normalizing_strips_edns_and_keeps_answers() {
	let wire = upstream_response("www.Example.com.", 2);
	let normalized = normalize(&wire, &key("www.example.com")).unwrap();
	let m = decode(normalized.bytes());
	assert!(m.edns.is_none());
	assert_eq!(m.answers, decode(&wire).answers);
	assert!(normalize(&wire, &key("other.example.com")).is_none());
	assert!(normalize(&wire[..wire.len() - 20], &key("www.example.com")).is_none());
}

#[test]
fn normalizing_fills_in_a_missing_question() {
	let mut refused = Reference::new(0, MessageType::Response, OpCode::Query);
	refused.metadata.response_code = hickory_proto::op::ResponseCode::Refused;
	let refused = refused.to_vec().unwrap();
	let k = key("a.test");
	assert!(answers(&k.to_query(), &refused));
	let m = decode(normalize(&refused, &k).unwrap().bytes());
	assert_eq!(m.queries.len(), 1);
	assert_eq!(u16::from(m.metadata.response_code), 5);
}

#[test]
fn matches_answers_to_their_query() {
	let wire = upstream_response("a.test.", 1);
	assert!(answers(&key("A.test").to_query(), &wire));
	assert!(!answers(&key("b.test").to_query(), &wire));
	let aaaa = QueryKey::for_name("a.test", TYPE_AAAA).unwrap();
	assert!(!answers(&aaaa.to_query(), &wire));
	let echo = key("a.test").to_query();
	assert!(!answers(&echo, &echo), "a query is not an answer");
}

#[test]
fn reply_fits_the_client() {
	let stored = normalize(
		&upstream_response("www.example.com.", 2),
		&key("www.example.com"),
	);
	let stored = stored.unwrap();
	let wire = query("wWw.eXample.com.", Some((1232, false)))
		.to_vec()
		.unwrap();
	let q = Query::parse(&wire).unwrap();
	let m = decode(&q.reply(&stored, Some(7), ReplyTransport::Udp).unwrap());
	assert_eq!(m.metadata.id, 0x1234);
	assert_eq!(m.queries[0].name().to_ascii(), "wWw.eXample.com.");
	assert!(m.answers.iter().all(|r| r.ttl == 7));
	assert_eq!(m.answers.len(), 3);
	assert!(m.edns.is_some());
	assert!(!m.metadata.authentic_data, "the client did not ask for AD");

	let wire = query("www.example.com.", None).to_vec().unwrap();
	let q = Query::parse(&wire).unwrap();
	let m = decode(&q.reply(&stored, None, ReplyTransport::Udp).unwrap());
	assert!(m.edns.is_none(), "the client does not speak EDNS");
	assert_eq!(m.answers[1].ttl, 60, "TTLs are kept without a replacement");
}

#[test]
fn oversized_udp_replies_are_truncated() {
	let k = key("big.test");
	let stored = normalize(&upstream_response("big.test.", 60), &k).unwrap();
	let small = query("big.test.", None).to_vec().unwrap();
	let small = Query::parse(&small).unwrap();
	let m = decode(&small.reply(&stored, None, ReplyTransport::Udp).unwrap());
	assert!(m.metadata.truncation && m.answers.is_empty());
	let m = decode(&small.reply(&stored, None, ReplyTransport::Tcp).unwrap());
	assert_eq!(m.answers.len(), 61);
	let large = query("big.test.", Some((4096, false))).to_vec().unwrap();
	let large = Query::parse(&large).unwrap();
	let m = decode(&large.reply(&stored, None, ReplyTransport::Udp).unwrap());
	assert!(!m.metadata.truncation);
}

#[test]
fn rejects_overlong_names() {
	let mut wire = query("a.test.", None).to_vec().unwrap();
	let label = [&[63][..], &[b'a'; 63]].concat();
	wire.splice(12..12, label.repeat(4));
	assert!(matches!(Query::parse(&wire), Err(Rejection::Reply(_))));
}

#[test]
fn cache_ttls() {
	let ttl = |wire: &[u8]| cache_ttl(&Message::parse(wire).unwrap());
	assert_eq!(ttl(&upstream_response("a.test.", 1)), Some(60));

	let mut negative = query("a.test.", None);
	negative.metadata.message_type = MessageType::Response;
	assert_eq!(ttl(&negative.to_vec().unwrap()), Some(30), "no SOA");
	let soa = SOA::new(name("ns.test."), name("admin.test."), 1, 2, 3, 4, 120);
	negative
		.authorities
		.push(Record::from_rdata(name("test."), 900, RData::SOA(soa)));
	assert_eq!(ttl(&negative.to_vec().unwrap()), Some(120), "SOA minimum");
	let alias = RData::CNAME(CNAME(name("b.test.")));
	negative
		.answers
		.push(Record::from_rdata(name("a.test."), 86_400, alias));
	let wire = negative.to_vec().unwrap();
	assert_eq!(ttl(&wire), Some(120), "nothing behind an alias");
	negative.metadata.response_code = hickory_proto::op::ResponseCode::ServFail;
	assert_eq!(ttl(&negative.to_vec().unwrap()), None);
}

#[test]
fn synthesized_records_match_reference() {
	let owner = crate::name::encode("alias.test").unwrap();
	let wire = Synthesized::new(&key("a.test"), RCODE_NOERROR)
		.answer(TYPE_A, 9, &[192, 0, 2, 1])
		.answer_from(&owner, TYPE_A, 9, &[192, 0, 2, 2])
		.finish();
	let m = decode(wire.bytes());
	assert_eq!(m.answers.len(), 2);
	assert_eq!(m.answers[0].name, name("a.test."));
	assert_eq!(m.answers[1].name, Name::from_str("alias.test.").unwrap());
	assert_eq!(m.answers[1].data, RData::A(A::new(192, 0, 2, 2)));

	let oversized = Synthesized::new(&key("a.test"), RCODE_NOERROR)
		.answer(TYPE_TXT, 9, &vec![0; 70_000])
		.finish();
	assert!(decode(oversized.bytes()).answers.is_empty());
}

#[test]
fn reads_addresses() {
	use hickory_proto::rr::rdata::svcb::{Alpn, IpHint, SvcParamKey, SvcParamValue, SVCB};
	use hickory_proto::rr::rdata::{AAAA, HTTPS};

	let v4 = A::new(192, 0, 2, 7);
	let v6 = AAAA::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7);
	let params = vec![
		(
			SvcParamKey::Alpn,
			SvcParamValue::Alpn(Alpn(vec!["h2".into()])),
		),
		(
			SvcParamKey::Ipv4Hint,
			SvcParamValue::Ipv4Hint(IpHint(vec![v4])),
		),
		(
			SvcParamKey::Ipv6Hint,
			SvcParamValue::Ipv6Hint(IpHint(vec![v6])),
		),
	];
	let binding = HTTPS(SVCB::new(1, name("svc.test."), params));
	let mut m = query("a.test.", None);
	for data in [RData::A(v4), RData::AAAA(v6), RData::HTTPS(binding)] {
		m.answers.push(Record::from_rdata(name("a.test."), 1, data));
	}
	let wire = m.to_vec().unwrap();
	let found: Vec<Vec<std::net::IpAddr>> = Message::parse(&wire)
		.unwrap()
		.answers()
		.map(|r| r.addresses().collect())
		.collect();
	let (v4, v6): (std::net::IpAddr, std::net::IpAddr) = (v4.0.into(), v6.0.into());
	assert_eq!(found, [vec![v4], vec![v6], vec![v4, v6]]);
}

#[test]
fn never_panics_on_corrupt_input() {
	let wire = upstream_response("www.example.com.", 3);
	let valid = query("www.example.com.", Some((1232, true)))
		.to_vec()
		.unwrap();
	let k = key("www.example.com");
	// a record of each type that has a text form, all with a compressed name where they allow one.
	let texts: [(u16, &[u8]); 9] = [
		(5, &[0xC0, 12]),
		(
			6,
			&[
				0xC0, 12, 0xC0, 16, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5,
			],
		),
		(15, &[0, 1, 0xC0, 12]),
		(16, b"\x03abc\x02de"),
		(28, &[1; 16]),
		(33, &[0, 1, 0, 2, 0, 3, 0xC0, 12]),
		(
			65,
			b"\0\x01\0\0\x01\0\x06\x02h3\x02h2\0\x04\0\x04\x01\x02\x03\x04",
		),
		(257, b"\0\x05issueca"),
		(65400, &[1, 2, 3]),
	];
	let start = Synthesized::new(&k, RCODE_NOERROR);
	let varied = texts
		.iter()
		.fold(start, |response, (rtype, data)| {
			response.answer(*rtype, 60, data)
		})
		.finish()
		.bytes()
		.to_vec();
	let mut seed = 1_u32;
	for _ in 0..200_000 {
		let mut next = || {
			seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
			usize::try_from(seed >> 8).unwrap()
		};
		let mut corrupt = [&wire, &valid, &varied][next() % 3].clone();
		for _ in 0..=next() % 3 {
			let at = next() % corrupt.len();
			corrupt[at] = next().to_le_bytes()[0];
		}
		corrupt.truncate(next() % (corrupt.len() * 2));
		if let Some(stored) = normalize(&corrupt, &k) {
			let restored = Response::from_bytes(stored.bytes());
			assert_eq!(restored.as_ref(), Some(&stored), "is well-formed");
			let (header, sections) = stored.answers_only(next() % 300);
			let answers = Response::from_bytes(&[&header, sections].concat());
			assert!(describe_answers(&answers.unwrap().message()).len() <= 65535);
			let q = Query::parse(&valid).unwrap();
			let reply = q.reply(&stored, Some(1), ReplyTransport::Udp).unwrap();
			let reply = Message::parse(&reply).unwrap();
			let _ = reply
				.records()
				.map(|r| r.addresses().count())
				.sum::<usize>();
		}
		if let Ok(q) = Query::parse(&corrupt) {
			let _ = (q.key().name(), q.key().to_query());
		}
	}
}

#[test]
fn types_that_look_like_letters_are_told_apart() {
	// `A` and `a` in the low byte.
	let [https, other] = [0x41, 0x61].map(|rtype| QueryKey::for_name("a.test", rtype).unwrap());
	assert!(https.is_for(https.question()));
	assert!(!https.is_for(other.question()));
	let response = Synthesized::new(&other, RCODE_NOERROR).finish();
	assert!(!answers(&https.to_query(), response.bytes()));
	assert!(normalize(response.bytes(), &https).is_none());
}
