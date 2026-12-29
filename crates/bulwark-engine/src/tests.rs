//! engine integration tests: full pipeline (filter → cache → upstream) against
//! an in-process mock UDP upstream.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bulwark_config::{BlockingMode, ClientConfig};
use bulwark_filter::list::compile_one;
use bulwark_upstream::pool::{PoolEntry, PoolSettings, UpstreamPool};
use bulwark_wire::query::{KeyFlags, QueryKey, ReplyTransport};
use bulwark_wire::text::describe_answers;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::svcb::{IpHint, SvcParamKey, SvcParamValue, SVCB};
use hickory_proto::rr::rdata::{A, AAAA, CNAME, HTTPS};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use tokio::net::UdpSocket;

use crate::block::BlockSettings;
use crate::cache::{CacheSettings, DnsCache};
use crate::clients::ClientMatcher;
use crate::querylog::{
	LogFilter, PageRange, QueryAction, QueryLog, QueryLogEntry, QueryLogSettings,
};
use crate::stats::{Stats, StatsSettings};
use crate::{Engine, EngineState};

/// answers every query with `answers`, whose owner names default to the question's.
async fn mock(answers: Vec<(Option<&'static str>, RData)>) -> (SocketAddr, Arc<AtomicU64>) {
	let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
	let addr = sock.local_addr().unwrap();
	let count = Arc::new(AtomicU64::new(0));
	let counter = count.clone();
	tokio::spawn(async move {
		let mut buf = [0u8; 4096];
		while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
			counter.fetch_add(1, Ordering::SeqCst);
			let mut resp = Message::from_vec(&buf[..n]).unwrap();
			resp.metadata.message_type = MessageType::Response;
			for (owner, data) in &answers {
				let owner = match owner {
					Some(owner) => Name::from_str(owner).unwrap(),
					None => resp.queries[0].name().clone(),
				};
				resp.answers
					.push(Record::from_rdata(owner, 300, data.clone()));
			}
			let _ = sock.send_to(&resp.to_vec().unwrap(), peer).await;
		}
	});
	(addr, count)
}

async fn mock_upstream(answer_ip: Ipv4Addr) -> (SocketAddr, Arc<AtomicU64>) {
	mock(vec![(None, RData::A(A(answer_ip)))]).await
}

async fn mock_upstream_cname(target: &'static str, answer_ip: Ipv4Addr) -> SocketAddr {
	let alias = RData::CNAME(CNAME(Name::from_str(target).unwrap()));
	let address = RData::A(A(answer_ip));
	mock(vec![(None, alias), (Some(target), address)]).await.0
}

async fn mock_upstream_https(hints: Vec<Ipv4Addr>) -> SocketAddr {
	let hints = SvcParamValue::Ipv4Hint(IpHint(hints.into_iter().map(A).collect()));
	let svcb = SVCB::new(1, Name::root(), vec![(SvcParamKey::Ipv4Hint, hints)]);
	mock(vec![(None, RData::HTTPS(HTTPS(svcb)))]).await.0
}

async fn mock_upstream_aaaa(answer_ip: Ipv6Addr) -> SocketAddr {
	mock(vec![(None, RData::AAAA(AAAA(answer_ip)))]).await.0
}

pub async fn make_engine(rules: &str, upstream: SocketAddr) -> Arc<Engine> {
	let pool = Arc::new(
		UpstreamPool::build(
			&[PoolEntry {
				spec: format!("udp://{upstream}"),
				name: Some("mock".into()),
			}],
			PoolSettings {
				query_timeout: Duration::from_millis(500),
				..Default::default()
			},
		)
		.unwrap(),
	);
	let state = state_with(rules, pool, ClientMatcher::default());
	Engine::new(
		state,
		Arc::new(DnsCache::new(CacheSettings {
			capacity: 100,
			..Default::default()
		})),
		Arc::new(QueryLog::in_memory(QueryLogSettings::default())),
		Arc::new(Stats::new(StatsSettings {
			retention_days: 1,
			..Default::default()
		})),
	)
}

fn query(name: &str, rtype: RecordType) -> Message {
	let mut m = Message::new(0xABCD, MessageType::Query, OpCode::Query);
	m.metadata.recursion_desired = true;
	let mut q = Query::query(Name::from_str(name).unwrap(), rtype);
	q.set_query_class(DNSClass::IN);
	m.queries.push(q);
	m
}

fn local() -> IpAddr {
	"127.0.0.1".parse().unwrap()
}

async fn ask_from(engine: &Engine, query: Message, client: IpAddr) -> Message {
	let query = query.to_vec().unwrap();
	let reply = engine.handle(&query, client, ReplyTransport::Tcp).await;
	Message::from_vec(&reply.expect("a query gets a reply")).unwrap()
}

async fn ask(engine: &Engine, query: Message) -> Message {
	ask_from(engine, query, local()).await
}

fn last_logged(engine: &Engine) -> QueryLogEntry {
	let range = PageRange {
		before: None,
		after: None,
		limit: 1,
	};
	let page = engine
		.log()
		.page(&LogFilter::default(), range, &engine.clients())
		.unwrap();
	page.entries
		.into_iter()
		.next()
		.expect("a logged query")
		.entry
}

#[tokio::test]
async fn forwards_and_caches() {
	let (up, count) = mock_upstream(Ipv4Addr::new(1, 2, 3, 4)).await;
	let engine = make_engine("", up).await;

	let r1 = ask(&engine, query("good.com.", RecordType::A)).await;
	assert_eq!(r1.metadata.response_code, ResponseCode::NoError);
	assert_eq!(r1.answers.len(), 1);
	assert_eq!(r1.metadata.id, 0xABCD);
	let r2 = ask(&engine, query("good.com.", RecordType::A)).await;
	assert_eq!(r2.answers.len(), 1);
	assert_eq!(count.load(Ordering::SeqCst), 1);
	assert_eq!(engine.cache().counters().hits, 1);
}

#[tokio::test]
async fn cache_hit_serves_patched_wire() {
	let (up, count) = mock_upstream(Ipv4Addr::new(9, 8, 7, 6)).await;
	let engine = make_engine("", up).await;
	let _ = ask(&engine, query("hit.com.", RecordType::A)).await;
	let mut q = query("hit.com.", RecordType::A);
	q.metadata.id = 0x4242;
	let r = ask(&engine, q).await;

	assert_eq!(
		count.load(Ordering::SeqCst),
		1,
		"cache hit must not touch upstream"
	);
	assert_eq!(r.metadata.id, 0x4242, "id must be patched to the new query");
	assert_eq!(r.metadata.message_type, MessageType::Response);
	assert_eq!(r.answers.len(), 1);
	assert!(matches!(&r.answers[0].data, RData::A(A(ip)) if *ip == Ipv4Addr::new(9, 8, 7, 6)));
	assert!(r.answers[0].ttl >= 1 && r.answers[0].ttl <= 300);
}

#[tokio::test]
async fn reply_echoes_the_question_case_from_cache() {
	let (up, count) = mock_upstream(Ipv4Addr::new(5, 6, 7, 8)).await;
	let engine = make_engine("", up).await;
	for name in ["case.test.", "cAsE.tEsT."] {
		let mut q = query(name, RecordType::A);
		q.queries[0].set_name(Name::from_ascii(name).unwrap());
		let r = ask(&engine, q).await;
		assert_eq!(r.queries[0].name().to_ascii(), name);
		assert_eq!(r.answers.len(), 1);
	}
	assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn ignores_responses_and_rejects_other_opcodes() {
	let (up, count) = mock_upstream(Ipv4Addr::new(5, 6, 7, 8)).await;
	let engine = make_engine("", up).await;
	let mut response = query("loop.test.", RecordType::A);
	response.metadata.message_type = MessageType::Response;
	let response = response.to_vec().unwrap();
	let reply = engine.handle(&response, local(), ReplyTransport::Udp).await;
	assert!(reply.is_none(), "replying to a response could loop");

	let mut notify = query("a.test.", RecordType::A).to_vec().unwrap();
	notify[2] |= 4 << 3;
	let reply = engine.handle(&notify, local(), ReplyTransport::Udp).await;
	let reply = Message::from_vec(&reply.unwrap()).unwrap();
	assert_eq!(reply.metadata.response_code, ResponseCode::NotImp);
	assert_eq!(count.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn cname_rewrite_resolves_the_target() {
	let (up, count) = mock_upstream(Ipv4Addr::new(5, 6, 7, 8)).await;
	let engine = make_engine("||alias.lan^$dnsrewrite=target.example", up).await;
	for _ in 0..2 {
		let r = ask(&engine, query("alias.lan.", RecordType::A)).await;
		assert_eq!(r.answers.len(), 2);
		assert_eq!(r.answers[1].name.to_ascii(), "target.example.");
	}
	assert_eq!(count.load(Ordering::SeqCst), 1, "the target is cached");
}

#[tokio::test]
async fn logs_the_query_as_asked() {
	let (up, _) = mock_upstream(Ipv4Addr::new(5, 6, 7, 8)).await;
	let engine = make_engine("", up).await;
	ask(&engine, query("logged.test.", RecordType::A)).await;
	let entry = last_logged(&engine);
	let message = entry.response.message();
	let name = QueryKey::new(message.question(), KeyFlags::default()).name();
	assert_eq!(name, "logged.test");
	assert_eq!(describe_answers(&message), ["A 5.6.7.8"]);
	let upstream = "mock".into();
	assert_eq!(entry.action, QueryAction::Forwarded { upstream });
	assert_eq!(entry.client_ip, Some(local()));
}

#[tokio::test]
async fn blocks_filtered_domain() {
	let (up, count) = mock_upstream(Ipv4Addr::new(1, 2, 3, 4)).await;
	let engine = make_engine("||ads.example.com^", up).await;
	let r = ask(&engine, query("ads.example.com.", RecordType::A)).await;
	assert_eq!(r.metadata.response_code, ResponseCode::NXDomain);
	assert_eq!(count.load(Ordering::SeqCst), 0);

	let action = last_logged(&engine).action;
	assert!(matches!(action, QueryAction::Blocked { .. }));
}

#[tokio::test]
async fn uncloaks_blocked_cname_target() {
	let up = mock_upstream_cname("tracker.evil.net.", Ipv4Addr::new(1, 2, 3, 4)).await;
	let engine = make_engine("||tracker.evil.net^", up).await;

	let r = ask(&engine, query("data.brand.com.", RecordType::A)).await;
	assert_eq!(
		r.metadata.response_code,
		ResponseCode::NXDomain,
		"a blocked CNAME target should turn the whole response into a block"
	);

	let action = last_logged(&engine).action;
	assert!(matches!(action, QueryAction::Blocked { .. }));
}

#[tokio::test]
async fn allowed_names_may_lead_to_blocked_ones() {
	let up = mock_upstream_cname("tracker.evil.net.", Ipv4Addr::new(1, 2, 3, 4)).await;
	let engine = make_engine("||tracker.evil.net^\n@@||data.brand.com^", up).await;
	let r = ask(&engine, query("data.brand.com.", RecordType::A)).await;
	assert_eq!(r.metadata.response_code, ResponseCode::NoError);
	assert_eq!(r.answers.len(), 2);
}

#[tokio::test]
async fn uncloak_block_is_cached() {
	let up = mock_upstream_cname("tracker.evil.net.", Ipv4Addr::new(1, 2, 3, 4)).await;
	let engine = make_engine("||tracker.evil.net^", up).await;

	let q = || query("data.brand.com.", RecordType::A);
	let r1 = ask(&engine, q()).await;
	assert_eq!(r1.metadata.response_code, ResponseCode::NXDomain);

	let r2 = ask(&engine, q()).await;
	assert_eq!(r2.metadata.response_code, ResponseCode::NXDomain);
	assert_eq!(
		engine.cache().counters().hits,
		1,
		"the second query must hit the cached block, not re-resolve"
	);
}

#[tokio::test]
async fn blocks_response_by_resolved_ip() {
	let (up, _count) = mock_upstream(Ipv4Addr::new(9, 9, 9, 9)).await;
	let engine = make_engine("||9.9.9.9^", up).await;

	let r = ask(&engine, query("sneaky.com.", RecordType::A)).await;
	assert_eq!(
		r.metadata.response_code,
		ResponseCode::NXDomain,
		"an answer resolving to a blocked IP should be blocked"
	);
}

#[tokio::test]
async fn blocks_response_on_blocked_https_hint() {
	let up = mock_upstream_https(vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(6, 6, 6, 6)]).await;
	let engine = make_engine("||6.6.6.6^", up).await;

	let r = ask(&engine, query("site.com.", RecordType::HTTPS)).await;
	assert_eq!(
		r.metadata.response_code,
		ResponseCode::NXDomain,
		"a blocked ipv4hint should block the whole response"
	);
}

#[tokio::test]
async fn aaaa_answer_is_forwarded_untouched() {
	let v6 = Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111);
	let up = mock_upstream_aaaa(v6).await;
	let engine = make_engine("||tracker.evil.net^", up).await;

	let r = ask(&engine, query("ipv6.example.com.", RecordType::AAAA)).await;
	assert_eq!(r.metadata.response_code, ResponseCode::NoError);
	assert_eq!(r.answers.len(), 1);
	assert!(matches!(&r.answers[0].data, RData::AAAA(AAAA(ip)) if *ip == v6));
}

#[tokio::test]
async fn blocks_response_by_resolved_ipv6() {
	let v6 = Ipv6Addr::new(0x1234, 0, 0, 0, 0, 0, 0, 0xcdef);
	let up = mock_upstream_aaaa(v6).await;
	let engine = make_engine("1234::cdef", up).await;

	let r = ask(&engine, query("sneaky6.com.", RecordType::AAAA)).await;
	assert_eq!(
		r.metadata.response_code,
		ResponseCode::NXDomain,
		"an answer resolving to a blocked v6 address should be blocked"
	);
}

#[tokio::test]
async fn clean_https_hint_is_forwarded() {
	let up = mock_upstream_https(vec![Ipv4Addr::new(1, 1, 1, 1)]).await;
	let engine = make_engine("||6.6.6.6^", up).await;

	let r = ask(&engine, query("site.com.", RecordType::HTTPS)).await;
	assert_eq!(r.metadata.response_code, ResponseCode::NoError);
	assert_eq!(r.answers.len(), 1, "the HTTPS record should pass through");
	assert!(matches!(&r.answers[0].data, RData::HTTPS(_)));
}

#[tokio::test]
async fn clean_cname_chain_is_forwarded() {
	let up = mock_upstream_cname("cdn.good.net.", Ipv4Addr::new(5, 6, 7, 8)).await;
	let engine = make_engine("||tracker.evil.net^", up).await;

	let r = ask(&engine, query("www.brand.com.", RecordType::A)).await;
	assert_eq!(r.metadata.response_code, ResponseCode::NoError);
	assert_eq!(r.answers.len(), 2);
	assert!(r
		.answers
		.iter()
		.any(|a| matches!(&a.data, RData::A(A(ip)) if *ip == Ipv4Addr::new(5, 6, 7, 8))));
}

#[tokio::test]
async fn rewrites_to_custom_ip() {
	let (up, _count) = mock_upstream(Ipv4Addr::new(1, 2, 3, 4)).await;
	let engine = make_engine("||router.lan^$dnsrewrite=10.0.0.1", up).await;

	let r = ask(&engine, query("router.lan.", RecordType::A)).await;
	assert_eq!(r.answers.len(), 1);
	assert!(matches!(&r.answers[0].data, RData::A(A(ip)) if *ip == Ipv4Addr::new(10, 0, 0, 1)));
}

#[tokio::test]
async fn records_statistics() {
	let (up, _) = mock_upstream(Ipv4Addr::new(1, 2, 3, 4)).await;
	let engine = make_engine("||bad.com^", up).await;

	ask(&engine, query("bad.com.", RecordType::A)).await;
	ask(&engine, query("good.com.", RecordType::A)).await;

	let snap = engine.stats().snapshot(10, &engine.clients());
	assert_eq!(snap.total, 2);
	assert_eq!(snap.blocked, 1);
	assert!(snap.top_blocked_domains.iter().any(|t| t.name == "bad.com"));
	assert!(snap.top_upstreams.iter().any(|t| t.name == "mock"));
}

#[tokio::test]
async fn servfail_when_no_upstream_answers() {
	let dead: SocketAddr = "127.0.0.1:1".parse().unwrap();
	let engine = make_engine("", dead).await;
	let r = ask(&engine, query("anything.com.", RecordType::A)).await;
	assert_eq!(r.metadata.response_code, ResponseCode::ServFail);
}
fn state_with(rules: &str, pool: Arc<UpstreamPool>, clients: ClientMatcher) -> EngineState {
	EngineState {
		filter: Arc::new(compile_one(rules)),
		pool,
		clients: Arc::new(clients),
		filtering_enabled: true,
		blocking: BlockSettings {
			mode: BlockingMode::NxDomain,
			v4: Ipv4Addr::UNSPECIFIED,
			v6: Ipv6Addr::UNSPECIFIED,
			ttl: 10,
		},
	}
}

#[tokio::test]
async fn reload_unblocks_cached_cloaked_answer() {
	let up = mock_upstream_cname("tracker.evil.net.", Ipv4Addr::new(1, 2, 3, 4)).await;
	let engine = make_engine("||tracker.evil.net^", up).await;

	let r1 = ask(&engine, query("data.brand.com.", RecordType::A)).await;
	assert_eq!(
		r1.metadata.response_code,
		ResponseCode::NXDomain,
		"blocked while the rule is active"
	);
	engine.swap_state(state_with("", engine.pool(), ClientMatcher::default()));

	let r2 = ask(&engine, query("data.brand.com.", RecordType::A)).await;
	assert_eq!(
		r2.metadata.response_code,
		ResponseCode::NoError,
		"the reload must un-block the cached answer"
	);
	assert!(
		r2.answers
			.iter()
			.any(|a| matches!(&a.data, RData::A(A(ip)) if *ip == Ipv4Addr::new(1, 2, 3, 4))),
		"the previously-cloaked raw answer is served straight from cache"
	);
	assert_eq!(
		engine.cache().counters().hits,
		1,
		"served from the cached raw answer, not re-resolved upstream"
	);
}

#[tokio::test]
async fn reload_blocks_cached_clean_answer() {
	let up = mock_upstream_cname("tracker.evil.net.", Ipv4Addr::new(1, 2, 3, 4)).await;
	let engine = make_engine("", up).await; // nothing blocked yet

	let r1 = ask(&engine, query("data.brand.com.", RecordType::A)).await;
	assert_eq!(
		r1.metadata.response_code,
		ResponseCode::NoError,
		"clean while no rule matches"
	);

	engine.swap_state(state_with(
		"||tracker.evil.net^",
		engine.pool(),
		ClientMatcher::default(),
	));

	let r2 = ask(&engine, query("data.brand.com.", RecordType::A)).await;
	assert_eq!(
		r2.metadata.response_code,
		ResponseCode::NXDomain,
		"the reload must block the now-matching cached answer"
	);
	assert_eq!(
		engine.cache().counters().hits,
		1,
		"decided from the cached raw answer, no re-resolve"
	);
}

#[tokio::test]
async fn unfiltered_client_cache_does_not_leak_to_filtered_client() {
	let up = mock_upstream_cname("tracker.evil.net.", Ipv4Addr::new(1, 2, 3, 4)).await;
	let engine = make_engine("||tracker.evil.net^", up).await;
	let clients = ClientMatcher::build(&[ClientConfig {
		id: "nofilter".into(),
		name: "nofilter".into(),
		ids: vec!["127.0.0.2".into()],
		tags: vec![],
		filtering_enabled: false,
	}]);
	engine.swap_state(state_with("||tracker.evil.net^", engine.pool(), clients));
	let unfiltered: IpAddr = "127.0.0.2".parse().unwrap();
	let rb = ask_from(&engine, query("data.brand.com.", RecordType::A), unfiltered).await;
	assert_eq!(
		rb.metadata.response_code,
		ResponseCode::NoError,
		"the unfiltered client is not filtered"
	);
	let ra = ask(&engine, query("data.brand.com.", RecordType::A)).await;
	assert_eq!(
		ra.metadata.response_code,
		ResponseCode::NXDomain,
		"the filtered client must be blocked despite the cached raw answer"
	);
	assert_eq!(
		engine.cache().counters().hits,
		1,
		"the filtered client decided from cache, with no second upstream round-trip"
	);
}
