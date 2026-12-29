//! blocked and rewritten response synthesis.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

use bulwark_config::BlockingMode;
use bulwark_filter::rule::{RewriteData, RewriteRcode};
use bulwark_wire::consts::{
	RCODE_NOERROR, RCODE_NXDOMAIN, RCODE_REFUSED, RCODE_SERVFAIL, TYPE_A, TYPE_AAAA, TYPE_CNAME,
	TYPE_MX, TYPE_PTR, TYPE_SOA, TYPE_TXT,
};
use bulwark_wire::message::Message;
use bulwark_wire::name;
use bulwark_wire::query::QueryKey;
use bulwark_wire::response::Synthesized;

/// how blocked queries are answered.
#[derive(Debug, Clone, Copy)]
pub struct BlockSettings {
	/// kind of answer.
	pub mode: BlockingMode,
	/// a answer in [`BlockingMode::CustomIp`].
	pub v4: Ipv4Addr,
	/// AAAA answer in [`BlockingMode::CustomIp`].
	pub v6: Ipv6Addr,
	/// TTL of synthesized answers, in seconds.
	pub ttl: u32,
}

/// answers an address query with the address of the matching family, and others with no data.
fn address_response(key: &QueryKey, ttl: u32, v4: Ipv4Addr, v6: Ipv6Addr) -> Vec<u8> {
	let response = Synthesized::new(key, RCODE_NOERROR);
	let response = match key.rtype() {
		TYPE_A => response.answer(TYPE_A, ttl, &v4.octets()),
		TYPE_AAAA => response.answer(TYPE_AAAA, ttl, &v6.octets()),
		_ => response,
	};
	response.finish()
}

/// answers without records, but with an SOA so that clients cache the answer (RFC 2308).
fn negative_response(key: &QueryKey, rcode: u8, ttl: u32) -> Vec<u8> {
	static NAMES: LazyLock<Vec<u8>> = LazyLock::new(|| {
		[
			"fake-for-negative-caching.bulwark.invalid",
			"hostmaster.bulwark.invalid",
		]
		.into_iter()
		.filter_map(name::encode)
		.collect::<Vec<_>>()
		.concat()
	});
	let mut soa = NAMES.clone();
	// serial, refresh, retry, expire, and the minimum, which is the negative-cache TTL.
	for field in [1, ttl, ttl, ttl.saturating_mul(10), ttl] {
		soa.extend(field.to_be_bytes());
	}
	Synthesized::new(key, rcode)
		.authority(TYPE_SOA, ttl, &soa)
		.finish()
}

/// synthesize a blocked response per the configured [`BlockingMode`].
pub fn block_response(key: &QueryKey, settings: &BlockSettings) -> Vec<u8> {
	let BlockSettings { mode, v4, v6, ttl } = *settings;
	match mode {
		BlockingMode::NxDomain => negative_response(key, RCODE_NXDOMAIN, ttl),
		BlockingMode::NoData => negative_response(key, RCODE_NOERROR, ttl),
		BlockingMode::Refused => Synthesized::new(key, RCODE_REFUSED).finish(),
		BlockingMode::NullIp => {
			address_response(key, ttl, Ipv4Addr::UNSPECIFIED, Ipv6Addr::UNSPECIFIED)
		}
		BlockingMode::CustomIp => address_response(key, ttl, v4, v6),
	}
}

/// encodes TXT data, splitting text that exceeds the limit of a single character-string.
fn txt_data(text: &str) -> Vec<u8> {
	const MAX_CHARACTER_STRING: usize = 255;
	if text.is_empty() {
		// a TXT record needs at least one string, even if empty.
		return vec![0];
	}
	let mut data = Vec::with_capacity(text.len() + 1);
	for chunk in text.as_bytes().chunks(MAX_CHARACTER_STRING) {
		data.extend(u8::try_from(chunk.len()));
		data.extend_from_slice(chunk);
	}
	data
}

/// result of rewrite synthesis.
pub enum Rewritten {
	/// the response is complete.
	Done(Vec<u8>),
	/// the response holds a CNAME, to be followed by the target's addresses.
	ResolveCname {
		/// response so far.
		response: Synthesized,
		/// the target's address query.
		target: QueryKey,
	},
}

/// synthesize a response for a `$dnsrewrite` / hosts rewrite. queries for other record types than the
/// rewrite's are answered with no data.
pub fn rewrite_response(key: &QueryKey, data: &RewriteData, ttl: u32) -> Rewritten {
	let (rtype, record) = match data {
		RewriteData::A(ip) => (TYPE_A, Some(ip.octets().to_vec())),
		RewriteData::Aaaa(ip) => (TYPE_AAAA, Some(ip.octets().to_vec())),
		RewriteData::Txt(text) => (TYPE_TXT, Some(txt_data(text))),
		RewriteData::Mx {
			preference,
			exchange,
		} => {
			let exchange = name::encode(exchange);
			let data = exchange.map(|e| [preference.to_be_bytes().to_vec(), e].concat());
			(TYPE_MX, data)
		}
		RewriteData::Ptr(target) => (TYPE_PTR, name::encode(target)),
		RewriteData::Rcode(rcode) => {
			let rcode = match rcode {
				RewriteRcode::NoError => RCODE_NOERROR,
				RewriteRcode::NxDomain => RCODE_NXDOMAIN,
				RewriteRcode::Refused => RCODE_REFUSED,
				RewriteRcode::ServFail => RCODE_SERVFAIL,
			};
			return Rewritten::Done(Synthesized::new(key, rcode).finish());
		}
		RewriteData::Cname(target) => {
			let mut response = Synthesized::new(key, RCODE_NOERROR);
			if let Some(name) = name::encode(target) {
				response = response.answer(TYPE_CNAME, ttl, &name);
			}
			let wants_address = matches!(key.rtype(), TYPE_A | TYPE_AAAA);
			let target = QueryKey::for_name(target, key.rtype()).filter(|_| wants_address);
			return match target {
				Some(target) => Rewritten::ResolveCname { response, target },
				None => Rewritten::Done(response.finish()),
			};
		}
	};
	let mut response = Synthesized::new(key, RCODE_NOERROR);
	if let Some(record) = record.filter(|_| key.rtype() == rtype) {
		response = response.answer(rtype, ttl, &record);
	}
	Rewritten::Done(response.finish())
}

/// appends the addresses in `resolved`, and the aliases leading to them. `ttl` replaces their TTLs.
pub fn append_addresses(response: Synthesized, resolved: &[u8], ttl: Option<u32>) -> Synthesized {
	let Some(message) = Message::parse(resolved) else {
		return response;
	};
	message.answers().fold(response, |response, record| {
		let data = match record.rtype {
			TYPE_A | TYPE_AAAA => Some(record.data.to_vec()),
			TYPE_CNAME => name::expand(resolved, record.data_offset),
			_ => None,
		};
		match (name::expand(resolved, record.start), data) {
			(Some(owner), Some(data)) => {
				response.answer_from(&owner, record.rtype, ttl.unwrap_or(record.ttl), &data)
			}
			_ => response,
		}
	})
}

#[cfg(test)]
mod tests {
	use bulwark_wire::consts::TYPE_HTTPS;
	use hickory_proto::op::{Message as Reference, ResponseCode};
	use hickory_proto::rr::RData;

	use super::*;

	fn key(rtype: u16) -> QueryKey {
		QueryKey::for_name("a.com", rtype).unwrap()
	}

	fn block(rtype: u16, mode: BlockingMode) -> Reference {
		let settings = BlockSettings {
			mode,
			v4: Ipv4Addr::new(10, 0, 0, 1),
			v6: Ipv6Addr::LOCALHOST,
			ttl: 42,
		};
		Reference::from_vec(&block_response(&key(rtype), &settings)).unwrap()
	}

	fn rewrite(rtype: u16, data: RewriteData) -> Reference {
		match rewrite_response(&key(rtype), &data, 30) {
			Rewritten::Done(response) => Reference::from_vec(&response).unwrap(),
			Rewritten::ResolveCname { .. } => panic!("expected a complete response"),
		}
	}

	#[test]
	fn negative_blocks_carry_an_soa() {
		for (mode, rcode) in [
			(BlockingMode::NxDomain, ResponseCode::NXDomain),
			(BlockingMode::NoData, ResponseCode::NoError),
		] {
			let r = block(TYPE_A, mode);
			assert_eq!(r.metadata.response_code, rcode);
			assert!(r.answers.is_empty());
			assert_eq!(r.authorities[0].ttl, 42);
			let RData::SOA(soa) = &r.authorities[0].data else {
				panic!("expected an SOA");
			};
			assert_eq!(soa.minimum, 42, "drives the negative-cache TTL");
		}
	}

	#[test]
	fn address_blocks_match_the_query_type() {
		let r = block(TYPE_A, BlockingMode::NullIp);
		assert!(matches!(&r.answers[0].data, RData::A(ip) if ip.is_unspecified()));
		let r = block(TYPE_AAAA, BlockingMode::CustomIp);
		assert!(matches!(&r.answers[0].data, RData::AAAA(ip) if ip.is_loopback()));
		let r = block(TYPE_HTTPS, BlockingMode::NullIp);
		assert!(r.answers.is_empty());
		assert_eq!(r.metadata.response_code, ResponseCode::NoError);
	}

	#[test]
	fn rewrites_answer_only_their_type() {
		let data = RewriteData::A(Ipv4Addr::new(1, 2, 3, 4));
		assert_eq!(rewrite(TYPE_A, data.clone()).answers.len(), 1);
		assert!(rewrite(TYPE_AAAA, data).answers.is_empty());

		let mx = RewriteData::Mx {
			preference: 10,
			exchange: "mail.test".into(),
		};
		let r = rewrite(TYPE_MX, mx);
		assert_eq!(r.answers[0].data.to_string(), "10 mail.test.");
		let r = rewrite(TYPE_PTR, RewriteData::Ptr("host.test".into()));
		assert_eq!(r.answers[0].data.to_string(), "host.test.");
	}

	#[test]
	fn rewrite_txt_splits_long_text() {
		for (len, strings) in [(0, 1), (255, 1), (256, 2), (600, 3)] {
			let text = "x".repeat(len);
			let r = rewrite(TYPE_TXT, RewriteData::Txt(text.clone()));
			let RData::TXT(txt) = &r.answers[0].data else {
				panic!("expected TXT");
			};
			assert_eq!(txt.txt_data.len(), strings, "{len} bytes");
			assert_eq!(txt.txt_data.concat(), text.as_bytes());
		}
		let r = rewrite(TYPE_TXT, RewriteData::Txt("x".repeat(70_000)));
		assert!(r.answers.is_empty(), "too long for any message");
	}

	#[test]
	fn cname_rewrite_is_followed_for_addresses() {
		let data = RewriteData::Cname("target.example.net".into());
		let Rewritten::ResolveCname { response, target } =
			rewrite_response(&key(TYPE_A), &data, 30)
		else {
			panic!("expected cname resolution");
		};
		assert_eq!(target.name(), "target.example.net");
		let resolved = Synthesized::new(&target, RCODE_NOERROR)
			.answer(TYPE_A, 60, &[1, 2, 3, 4])
			.finish();
		let response = append_addresses(response, &resolved, Some(7)).finish();
		let r = Reference::from_vec(&response).unwrap();
		assert_eq!(r.answers.len(), 2);
		assert_eq!(r.answers[1].name.to_ascii(), "target.example.net.");
		assert_eq!(r.answers[1].ttl, 7);
		assert_eq!(rewrite(TYPE_TXT, data).answers.len(), 1);
	}
}
