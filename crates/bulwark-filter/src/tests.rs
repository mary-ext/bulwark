use std::net::{IpAddr, Ipv4Addr};

use bulwark_wire::consts::{TYPE_A, TYPE_AAAA, TYPE_MX, TYPE_PTR, TYPE_TXT};

use crate::engine::Verdict;
use crate::list::{compile_one, Compiler};
use crate::rule::{ClientInfo, RewriteData, RewriteRcode};

fn ci<'a>() -> ClientInfo<'a> {
	ClientInfo::default()
}

#[test]
fn blocks_domain_and_subdomains() {
	let e = compile_one("||ads.example.com^");
	assert!(e.check("ads.example.com", TYPE_A, &ci()).is_blocked());
	assert!(e.check("a.b.ads.example.com", TYPE_A, &ci()).is_blocked());
	assert!(!e.check("notads.example.com", TYPE_A, &ci()).is_blocked());
	assert!(!e.check("example.com", TYPE_A, &ci()).is_blocked());
}

#[test]
fn bare_domain_treated_as_subdomain_block() {
	let e = compile_one("doubleclick.net");
	assert!(e.check("doubleclick.net", TYPE_A, &ci()).is_blocked());
	assert!(e.check("ad.doubleclick.net", TYPE_A, &ci()).is_blocked());
}

#[test]
fn redundant_child_pruned_verdict_preserved() {
	let e = compile_one("||doubleclick.net^\n||ads.doubleclick.net^");
	assert_eq!(e.len(), 1, "redundant child should be pruned");
	assert!(e.check("doubleclick.net", TYPE_A, &ci()).is_blocked());
	assert!(e.check("ads.doubleclick.net", TYPE_A, &ci()).is_blocked());
	assert!(e.check("x.ads.doubleclick.net", TYPE_A, &ci()).is_blocked());
}

#[test]
fn exact_host_under_subdomain_pruned() {
	let e = compile_one("||example.com^\n0.0.0.0 ads.example.com");
	assert_eq!(e.len(), 1);
	assert!(e.check("ads.example.com", TYPE_A, &ci()).is_blocked());
}

#[test]
fn unrelated_and_exact_only_rules_not_pruned() {
	assert_eq!(compile_one("||a.com^\n||b.com^").len(), 2);
	assert_eq!(
		compile_one("0.0.0.0 example.com\n0.0.0.0 ads.example.com").len(),
		2
	);
}

#[test]
fn allow_wildcard_overrides_domain_block() {
	let e = compile_one("||example.com^\n@@/^sub\\.example\\.com$/");
	assert!(e.check("other.example.com", TYPE_A, &ci()).is_blocked());
	assert!(!e.check("sub.example.com", TYPE_A, &ci()).is_blocked());
}

#[test]
fn important_wildcard_overrides_domain_allow() {
	let e = compile_one("@@||example.com^\n/tracker\\.example\\.com/$important");
	assert!(e.check("tracker.example.com", TYPE_A, &ci()).is_blocked());
	assert!(!e.check("safe.example.com", TYPE_A, &ci()).is_blocked());
}

#[test]
fn block_only_wildcard_matches_without_domain_rule() {
	let e = compile_one("/^ads[0-9]+\\.example\\.net$/");
	assert!(e.check("ads123.example.net", TYPE_A, &ci()).is_blocked());
	assert!(!e.check("safe.example.net", TYPE_A, &ci()).is_blocked());
}

#[test]
fn special_children_kept_despite_blocked_parent() {
	let e = compile_one(
		"||example.com^\n\
         @@||ok.example.com^\n\
         ||imp.example.com^$important\n\
         ||typed.example.com^$dnstype=AAAA",
	);
	assert_eq!(e.len(), 4, "exception/important/modified children are kept");
	assert!(!e.check("ok.example.com", TYPE_A, &ci()).is_blocked());
	assert!(e.check("imp.example.com", TYPE_A, &ci()).is_blocked());
}

#[test]
fn exception_unblocks() {
	let e = compile_one("||example.com^\n@@||good.example.com^");
	assert!(e.check("bad.example.com", TYPE_A, &ci()).is_blocked());
	assert!(!e.check("good.example.com", TYPE_A, &ci()).is_blocked());
	assert!(!e.check("x.good.example.com", TYPE_A, &ci()).is_blocked());
}

#[test]
fn important_beats_exception() {
	let e = compile_one("@@||example.com^\n||tracker.example.com^$important");
	assert!(e.check("tracker.example.com", TYPE_A, &ci()).is_blocked());
	assert!(!e.check("other.example.com", TYPE_A, &ci()).is_blocked());
}

#[test]
fn badfilter_disables_rule() {
	let e = compile_one("||example.com^\n||example.com^$badfilter");
	assert!(!e.check("example.com", TYPE_A, &ci()).is_blocked());
}

#[test]
fn badfilter_only_disables_matching_signature() {
	let e = compile_one("||a.com^\n||b.com^\n||a.com^$badfilter");
	assert!(!e.check("a.com", TYPE_A, &ci()).is_blocked());
	assert!(e.check("b.com", TYPE_A, &ci()).is_blocked());
}

#[test]
fn hosts_format_blocking() {
	let text = "0.0.0.0 ads.example.com\n127.0.0.1 tracker.test\n# comment\n";
	let e = compile_one(text);
	assert!(e.check("ads.example.com", TYPE_A, &ci()).is_blocked());
	assert!(e.check("tracker.test", TYPE_A, &ci()).is_blocked());
	assert!(!e.check("sub.ads.example.com", TYPE_A, &ci()).is_blocked());
}

#[test]
fn hosts_noise_and_localhost_skipped() {
	let e = compile_one("127.0.0.1 localhost\n::1 ip6-localhost\n");
	assert!(matches!(
		e.check("localhost", TYPE_A, &ci()),
		Verdict::Allow { .. }
	));
	assert!(e.is_empty());
}

#[test]
fn bare_ip_literals_block_exactly() {
	let e = compile_one("1.2.3.4\n1234::cdef\n");
	assert!(e.check("1.2.3.4", TYPE_A, &ci()).is_blocked());
	assert!(e.check("1234::cdef", TYPE_AAAA, &ci()).is_blocked());
	assert!(!e.check("1.2.3.5", TYPE_A, &ci()).is_blocked());
	assert!(!e.check("1234::cdee", TYPE_AAAA, &ci()).is_blocked());
}

#[test]
fn v6_literal_is_canonicalized() {
	let e = compile_one("2001:0DB8:0000:0000:0000:0000:0000:0001");
	assert!(e.check("2001:db8::1", TYPE_AAAA, &ci()).is_blocked());
}

#[test]
fn bracketed_and_anchored_v6_rule() {
	let e = compile_one("||[2606:4700::1111]^");
	assert!(e.check("2606:4700::1111", TYPE_AAAA, &ci()).is_blocked());
}

#[test]
fn hosts_rewrite_to_ip() {
	let e = compile_one("192.168.1.5 router.lan");
	match e.check("router.lan", TYPE_A, &ci()) {
		Verdict::Rewrite { data, .. } => {
			assert_eq!(data, RewriteData::A(Ipv4Addr::new(192, 168, 1, 5)));
		}
		other => panic!("expected rewrite, got {other:?}"),
	}
}

#[test]
fn dnstype_modifier() {
	let e = compile_one("||example.com^$dnstype=AAAA");
	assert!(!e.check("example.com", TYPE_A, &ci()).is_blocked());
	assert!(e.check("example.com", TYPE_AAAA, &ci()).is_blocked());
}

#[test]
fn dnstype_negation() {
	let e = compile_one("||example.com^$dnstype=~A");
	assert!(!e.check("example.com", TYPE_A, &ci()).is_blocked());
	assert!(e.check("example.com", TYPE_AAAA, &ci()).is_blocked());
}

#[test]
fn dnsrewrite_short_ip() {
	let e = compile_one("||example.com^$dnsrewrite=1.2.3.4");
	match e.check("example.com", TYPE_A, &ci()) {
		Verdict::Rewrite { data, .. } => {
			assert_eq!(data, RewriteData::A(Ipv4Addr::new(1, 2, 3, 4)))
		}
		other => panic!("expected rewrite, got {other:?}"),
	}
}

#[test]
fn dnsrewrite_full_form_and_rcodes() {
	let e = compile_one(
        "||a.com^$dnsrewrite=NOERROR;A;9.9.9.9\n||b.com^$dnsrewrite=NXDOMAIN\n||c.com^$dnsrewrite=REFUSED",
    );
	assert!(matches!(
		e.check("a.com", TYPE_A, &ci()),
		Verdict::Rewrite {
			data: RewriteData::A(_),
			..
		}
	));
	assert!(matches!(
		e.check("b.com", TYPE_A, &ci()),
		Verdict::Rewrite {
			data: RewriteData::Rcode(RewriteRcode::NxDomain),
			..
		}
	));
	assert!(matches!(
		e.check("c.com", TYPE_A, &ci()),
		Verdict::Rewrite {
			data: RewriteData::Rcode(RewriteRcode::Refused),
			..
		}
	));
}

#[test]
fn dnsrewrite_txt_mx_ptr() {
	let e = compile_one(
		"||a.com^$dnsrewrite=NOERROR;TXT;hello world\n\
         ||b.com^$dnsrewrite=NOERROR;MX;10 mail.b.com\n\
         ||c.com^$dnsrewrite=NOERROR;PTR;host.c.com",
	);
	assert!(matches!(
		e.check("a.com", TYPE_TXT, &ci()),
		Verdict::Rewrite { data: RewriteData::Txt(t), .. } if t == "hello world"
	));
	assert!(matches!(
		e.check("b.com", TYPE_MX, &ci()),
		Verdict::Rewrite {
			data: RewriteData::Mx { preference: 10, .. },
			..
		}
	));
	assert!(matches!(
		e.check("c.com", TYPE_PTR, &ci()),
		Verdict::Rewrite {
			data: RewriteData::Ptr(_),
			..
		}
	));
}

#[test]
fn client_modifier_by_ip() {
	let e = compile_one("||example.com^$client=10.0.0.5");
	let ip: IpAddr = "10.0.0.5".parse().unwrap();
	let other: IpAddr = "10.0.0.6".parse().unwrap();
	let c1 = ClientInfo {
		ip: Some(ip),
		..Default::default()
	};
	let c2 = ClientInfo {
		ip: Some(other),
		..Default::default()
	};
	assert!(e.check("example.com", TYPE_A, &c1).is_blocked());
	assert!(!e.check("example.com", TYPE_A, &c2).is_blocked());
}

#[test]
fn client_modifier_by_cidr_and_name() {
	let e = compile_one("||example.com^$client=10.0.0.0/24|laptop");
	let in_net = ClientInfo {
		ip: Some("10.0.0.99".parse().unwrap()),
		..Default::default()
	};
	let by_name = ClientInfo {
		name: Some("laptop"),
		..Default::default()
	};
	let neither = ClientInfo {
		ip: Some("192.168.0.1".parse().unwrap()),
		name: Some("phone"),
		..Default::default()
	};
	assert!(e.check("example.com", TYPE_A, &in_net).is_blocked());
	assert!(e.check("example.com", TYPE_A, &by_name).is_blocked());
	assert!(!e.check("example.com", TYPE_A, &neither).is_blocked());
}

#[test]
fn ctag_modifier() {
	let e = compile_one("||example.com^$ctag=device_kids");
	let tags = vec!["device_kids".to_string()];
	let kid = ClientInfo {
		tags: &tags,
		..Default::default()
	};
	let adult = ClientInfo::default();
	assert!(e.check("example.com", TYPE_A, &kid).is_blocked());
	assert!(!e.check("example.com", TYPE_A, &adult).is_blocked());
}

#[test]
fn denyallow_excludes_domains() {
	let e = compile_one("||example.com^$denyallow=good.example.com");
	assert!(e.check("bad.example.com", TYPE_A, &ci()).is_blocked());
	assert!(!e.check("good.example.com", TYPE_A, &ci()).is_blocked());
	assert!(!e.check("x.good.example.com", TYPE_A, &ci()).is_blocked());
}

#[test]
fn wildcard_rule() {
	let e = compile_one("||*.doubleclick.net^");
	assert!(e.check("ad.doubleclick.net", TYPE_A, &ci()).is_blocked());
}

#[test]
fn regex_rule() {
	let e = compile_one(r"/^ads?\d*\./");
	assert!(e.check("ads123.example.com", TYPE_A, &ci()).is_blocked());
	assert!(e.check("ad.example.com", TYPE_A, &ci()).is_blocked());
	assert!(!e.check("banner.example.com", TYPE_A, &ci()).is_blocked());
}

#[test]
fn comments_and_blank_lines_ignored() {
	let e = compile_one("! a comment\n\n# another\n[Adblock Plus 2.0]\n||x.com^");
	assert_eq!(e.len(), 1);
}

#[test]
fn unsupported_http_modifier_skipped() {
	let mut c = Compiler::new();
	let stats = c.add_list(0, "t", "||example.com^$third-party");
	assert_eq!(stats.rules, 0);
	assert_eq!(stats.unsupported, 1);
}

#[test]
fn case_insensitive_and_trailing_dot() {
	let e = compile_one("||Example.COM^");
	assert!(e.check("WWW.example.com.", TYPE_A, &ci()).is_blocked());
}

#[test]
fn multi_list_stats_and_priority() {
	let mut c = Compiler::new();
	c.add_list(1, "block", "||example.com^");
	c.add_list(2, "allow", "@@||shop.example.com^");
	let (engine, stats) = c.build();
	assert_eq!(stats.len(), 2);
	assert!(engine.check("ads.example.com", TYPE_A, &ci()).is_blocked());
	assert!(!engine.check("shop.example.com", TYPE_A, &ci()).is_blocked());
}

#[test]
fn duplicate_rules_are_deduplicated() {
	let mut c = Compiler::new();
	c.add_list(1, "a", "||ads.example.com^\n0.0.0.0 dup.test");
	c.add_list(2, "b", "||ads.example.com^\n0.0.0.0 dup.test");
	c.add_list(3, "c", "||ads.example.com^");
	let (engine, _) = c.build();
	assert_eq!(engine.len(), 2);
	assert!(engine.check("ads.example.com", TYPE_A, &ci()).is_blocked());
	assert!(engine.check("dup.test", TYPE_A, &ci()).is_blocked());
}

#[test]
fn regexset_fallback_matches_multiple_regex_rules() {
	let e = compile_one("/^ads?\\./\n/tracker/\n/^[0-9]+cdn/");
	assert!(e.check("ads.example.com", TYPE_A, &ci()).is_blocked());
	assert!(e.check("x.tracker.net", TYPE_A, &ci()).is_blocked());
	assert!(e.check("123cdn.example.com", TYPE_A, &ci()).is_blocked());
	assert!(!e.check("safe.example.com", TYPE_A, &ci()).is_blocked());
}

#[test]
fn wildcard_reverse_index_correctness() {
	let e = compile_one(
		"||*.doubleclick.net^\n*.ads.example.com\n||cdn-*.tracker.io^\n/^evil[0-9]+\\./",
	);
	assert!(e.check("x.doubleclick.net", TYPE_A, &ci()).is_blocked());
	assert!(e.check("a.b.ads.example.com", TYPE_A, &ci()).is_blocked());
	assert!(e.check("cdn-1.tracker.io", TYPE_A, &ci()).is_blocked());
	assert!(e.check("evil42.example.org", TYPE_A, &ci()).is_blocked()); // regex (fallback)
	assert!(!e
		.check("doubleclick.net.evil.com", TYPE_A, &ci())
		.is_blocked());
	assert!(!e.check("safe.example.org", TYPE_A, &ci()).is_blocked());
}

#[test]
fn many_wildcards_match_fast() {
	let mut text = String::new();
	for i in 0..20_000 {
		text.push_str(&format!("||*.evilcdn{i}.example^\n"));
	}
	let e = compile_one(&text);
	let start = std::time::Instant::now();
	for i in 0..5_000 {
		let host = format!("node.evilcdn{}.example", i % 20_000);
		assert!(e.check(&host, TYPE_A, &ci()).is_blocked());
	}
	let elapsed = start.elapsed();
	assert!(
		elapsed.as_secs() < 10,
		"wildcard lookups too slow: {elapsed:?}"
	);
	assert!(!e.check("node.safe.example", TYPE_A, &ci()).is_blocked());
}

#[test]
fn large_list_matches_fast() {
	let mut text = String::new();
	for i in 0..50_000 {
		text.push_str(&format!("||evil{i}.example.com^\n"));
	}
	let e = compile_one(&text);
	assert_eq!(e.len(), 50_000);
	let start = std::time::Instant::now();
	for i in 0..10_000 {
		let _ = e.check(&format!("evil{}.example.com", i % 50_000), TYPE_A, &ci());
	}
	let elapsed = start.elapsed();
	assert!(elapsed.as_secs() < 2, "lookups too slow: {elapsed:?}");
	assert!(e.check("evil42.example.com", TYPE_A, &ci()).is_blocked());
	assert!(!e.check("safe.example.com", TYPE_A, &ci()).is_blocked());
}

#[test]
fn empty_scoped_modifier_drops_rule_not_match_all() {
	for rule in [
		"||corp.example^$client=",
		"||corp.example^$ctag=",
		"||corp.example^$dnstype=",
		"||corp.example^$denyallow=",
	] {
		let e = compile_one(rule);
		assert_eq!(e.len(), 0, "rule should be dropped: {rule:?}");
		let some_client = ClientInfo {
			ip: Some("10.0.0.1".parse().unwrap()),
			..Default::default()
		};
		assert!(
			!e.check("corp.example", TYPE_A, &some_client).is_blocked(),
			"empty modifier must not match-all: {rule:?}"
		);
	}
	let e = compile_one("||corp.example^$client=10.0.0.1");
	let target = ClientInfo {
		ip: Some("10.0.0.1".parse().unwrap()),
		..Default::default()
	};
	let other = ClientInfo {
		ip: Some("10.0.0.2".parse().unwrap()),
		..Default::default()
	};
	assert!(e.check("corp.example", TYPE_A, &target).is_blocked());
	assert!(!e.check("corp.example", TYPE_A, &other).is_blocked());
}

#[test]
fn cosmetic_rules_are_skipped() {
	for rule in [
		"example.com##.ad-banner",
		"example.com#@#.ad",
		"example.com#?#div:has(> .ad)",
		"example.com#$#body { color: red }",
		"example.com#%#//scriptlet('foo')",
		"example.com$$script[data-ad]",
	] {
		let e = compile_one(rule);
		assert_eq!(e.len(), 0, "cosmetic rule should be skipped: {rule:?}");
		assert!(
			!e.check("example.com", TYPE_A, &ci()).is_blocked(),
			"cosmetic rule must not block the domain: {rule:?}"
		);
	}
	let e = compile_one("0.0.0.0 ads.example.com ## inline note");
	assert!(e.check("ads.example.com", TYPE_A, &ci()).is_blocked());
}

#[test]
fn non_dns_hostname_patterns_rejected() {
	for rule in [
		"||example.com/path^", // URL path
		"||has space^",        // whitespace
		"||foo|bar^",          // stray pipe (not a valid host)
	] {
		let e = compile_one(rule);
		assert_eq!(e.len(), 0, "non-DNS pattern should be rejected: {rule:?}");
	}
	assert_eq!(compile_one("||xn--80ak6aa92e.com^").len(), 1);
	assert_eq!(compile_one("||_dmarc.example.com^").len(), 1);
}

#[test]
fn oversized_regex_rule_rejected() {
	let long = "a".repeat(2000);
	let e = compile_one(&format!("/{long}/"));
	assert_eq!(e.len(), 0, "over-long regex rule should be dropped");
	let e = compile_one(r"/^ads\d+\./");
	assert!(e.check("ads42.example.com", TYPE_A, &ci()).is_blocked());
}

#[test]
fn many_regex_fallback_rules_match_across_chunks() {
	let mut text = String::new();
	for i in 0..600 {
		text.push_str(&format!("/^ads{i}\\./\n"));
	}
	let e = compile_one(&text);
	assert_eq!(e.len(), 600);
	assert!(e.check("ads0.example.com", TYPE_A, &ci()).is_blocked());
	assert!(e.check("ads599.example.com", TYPE_A, &ci()).is_blocked());
	assert!(!e.check("safe.example.com", TYPE_A, &ci()).is_blocked());
}

fn blocking_rule(engine: &crate::engine::FilterEngine, domain: &str) -> (u32, String) {
	match engine.check(domain, TYPE_A, &ci()) {
		Verdict::Block(info) => (info.list_id, info.rule),
		other => panic!("expected {domain} to be blocked, got {other:?}"),
	}
}

#[test]
fn plain_rules_report_their_source_line() {
	let e = compile_one("||a.test^\nb.test\n0.0.0.0 c.test\n127.0.0.1 d.test\n||UPPER.test^");
	for (domain, rule) in [
		("x.a.test", "||a.test^"),
		("b.test", "b.test"),
		("c.test", "0.0.0.0 c.test"),
		("d.test", "127.0.0.1 d.test"),
		("upper.test", "||UPPER.test^"),
	] {
		assert_eq!(blocking_rule(&e, domain).1, rule);
	}
}

#[test]
fn hosts_lines_are_plain_however_they_are_spaced() {
	let text = "0.0.0.0\ta.test\n127.0.0.1   b.test # why\n0.0.0.0 c.test d.test\n0.0.0.0 # none";
	let e = compile_one(text);
	for (domain, rule) in [
		("a.test", "0.0.0.0 a.test"),
		("b.test", "127.0.0.1 b.test"),
		("d.test", "0.0.0.0 d.test"),
	] {
		assert_eq!(blocking_rule(&e, domain).1, rule);
	}
	assert_eq!(e.len(), 4);
	assert_eq!(
		e.mem_report().1,
		2,
		"only the line with two names is special"
	);
}

#[test]
fn read_list_skips_only_undecodable_lines() {
	let mut c = Compiler::new();
	let text = b"||a.test^\r\n||b\xFF.test^\n||c.test^";
	let stats = c.read_list(1, "l", text.as_slice()).unwrap();
	assert_eq!((stats.rules, stats.errors), (2, 1));
	let e = c.build().0;
	assert!(e.check("a.test", TYPE_A, &ci()).is_blocked());
	assert!(e.check("c.test", TYPE_A, &ci()).is_blocked());
}

#[test]
fn list_ids_beyond_compact_storage_work() {
	let mut c = Compiler::new();
	c.add_list(70_000, "big id", "||a.test^\n0.0.0.0 b.test");
	let e = c.build().0;
	assert_eq!(blocking_rule(&e, "x.a.test").0, 70_000);
	assert_eq!(blocking_rule(&e, "b.test").0, 70_000);
}

#[test]
fn earliest_of_equal_rules_wins_across_storage_kinds() {
	// `parent.test` makes compaction move every later plain rule.
	let mut c = Compiler::new();
	c.add_list(1, "a", "||x.parent.test^\n||y.parent.test^\n||parent.test^");
	c.add_list(2, "b", "||first.test^$dnstype=A\n||second.test^");
	c.add_list(
		3,
		"c",
		"||first.test^\n||second.test^$dnstype=A\n||last.test^$dnstype=A",
	);
	let e = c.build().0;
	assert_eq!(blocking_rule(&e, "first.test").0, 2);
	assert_eq!(blocking_rule(&e, "second.test").0, 2);
	assert_eq!(blocking_rule(&e, "last.test").0, 3);
}

#[test]
fn closest_domain_wins_among_equal_priorities() {
	let e = compile_one("||example.test^$dnsrewrite=1.1.1.1\n||deep.example.test^");
	assert!(e.check("deep.example.test", TYPE_A, &ci()).is_blocked());
	assert!(matches!(
		e.check("example.test", TYPE_A, &ci()),
		Verdict::Rewrite { .. }
	));
}

#[test]
fn rules_overriding_a_rewrite_are_not_redundant() {
	let e = compile_one(
		"||example.test^$dnsrewrite=1.1.1.1\n||deep.example.test^\n0.0.0.0 host.example.test\n||test^",
	);
	assert!(e.check("deep.example.test", TYPE_A, &ci()).is_blocked());
	assert!(e.check("host.example.test", TYPE_A, &ci()).is_blocked());
	assert!(matches!(
		e.check("other.example.test", TYPE_A, &ci()),
		Verdict::Rewrite { .. }
	));
}

#[test]
fn internationalized_rewrite_target() {
	let e = compile_one("||a.test^$dnsrewrite=Bücher.example");
	assert!(matches!(
		e.check("a.test", TYPE_A, &ci()),
		Verdict::Rewrite { data: RewriteData::Cname(t), .. } if t == "xn--bcher-kva.example"
	));
}

#[test]
fn patterns_may_be_for_part_of_a_hostname() {
	let blocked =
		|rule: &str, name: &str| compile_one(rule).check(name, TYPE_A, &ci()).is_blocked();
	for (rule, matching, others) in [
		(
			"||adservice.google.",
			&["adservice.google.com", "x.adservice.google.co.id"][..],
			&["myadservice.google.com", "adservice.google", "google.com"][..],
		),
		(
			"||countly-",
			&["countly-x.test", "a.countly-.test"],
			&["my-countly-x.test"],
		),
		(
			"-telemetry.live.test^",
			&["eu-telemetry.live.test"],
			&["telemetry.live.test", "eu-telemetry.live.test.org"],
		),
		(
			".webhop.test^",
			&["a.webhop.test"],
			&["webhop.test", "awebhop.test"],
		),
		("-ads1.", &["x-ads1.test"], &["ads1.test", "x-ads12.test"]),
		("-ad123-", &["x-ad123-y.test"], &["ad123.test"]),
		("://exact.test^", &["exact.test"], &["a.exact.test"]),
		// a whole domain, as in other lists.
		("ads.test.", &["ads.test", "x.ads.test"], &["ads.test.org"]),
		("||ads.test", &["ads.test", "x.ads.test"], &["ads.test.org"]),
	] {
		for name in matching {
			assert!(blocked(rule, name), "{rule} should block {name}");
		}
		for name in others {
			assert!(!blocked(rule, name), "{rule} should not block {name}");
		}
	}
	for invalid in [".", "||.", "://", ".a/b^", "-é."] {
		assert!(compile_one(invalid).is_empty(), "{invalid}");
	}
}

#[test]
fn regexes_are_for_ascii() {
	let e = compile_one(r"/^(mon|tue)\d{1,2}\.\w{2}\d{1,6}\w{4}\.com$/");
	assert!(e.check("mon12.ab1234wxyz.com", TYPE_A, &ci()).is_blocked());
	assert!(!e.check("mon12.ab.com", TYPE_A, &ci()).is_blocked());
	let e = compile_one("/^Ad.\\.test$/");
	assert!(e.check("ads.test", TYPE_A, &ci()).is_blocked());
}

#[test]
fn addresses_match_rules_like_names_do() {
	let e = compile_one("||1.2.3.4^\n||6.7^\n/^9\\.9\\./\n@@||9.9.9.9^\n8.8.*\n::1\n||a.test^");
	let is_blocked = |ip: &str| {
		let by_address = e.check_address(ip.parse().unwrap(), TYPE_A, &ci());
		assert_eq!(by_address, e.check(ip, TYPE_A, &ci()));
		by_address.is_blocked()
	};
	for ip in ["1.2.3.4", "4.5.6.7", "9.9.1.1", "8.8.4.4", "::1"] {
		assert!(is_blocked(ip), "{ip}");
	}
	for ip in ["1.2.3.5", "9.9.9.9", "::2"] {
		assert!(!is_blocked(ip), "{ip}");
	}
	let plain = compile_one("||a.test^");
	let verdict = plain.check_address("1.2.3.4".parse().unwrap(), TYPE_A, &ci());
	assert_eq!(verdict, Verdict::Allow { rule: None });
}

#[test]
fn never_panics_on_strange_lists() {
	let parts = [
		"||",
		"|",
		"@@",
		"^",
		"*",
		"$",
		",",
		"/",
		"=",
		"~",
		";",
		"#",
		"$$",
		"$@$",
		" ",
		"\t",
		".",
		"a",
		"é",
		"a.test",
		"0.0.0.0",
		"::1",
		"[",
		"]",
		"!",
		"(",
		"\\",
		"{9}",
		"important",
		"badfilter",
		"dnstype=",
		"client=",
		"ctag=",
		"denyallow=",
		"dnsrewrite=",
		"NOERROR;",
		"MX;",
		"TXT;",
		"1.2.3.0/33",
		"\"",
		"\0",
	];
	let mut seed = 1_u32;
	let mut next = |limit: usize| {
		seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
		usize::try_from(seed >> 8).unwrap() % limit
	};
	for _ in 0..200 {
		let lines: Vec<String> = (0..50)
			.map(|_| (0..=next(8)).map(|_| parts[next(parts.len())]).collect())
			.collect();
		let engine = compile_one(&lines.join("\n"));
		for line in &lines {
			let _ = engine.check(line, TYPE_A, &ci());
			let _ = engine.check("a.a.test", TYPE_A, &ci());
		}
	}
}
