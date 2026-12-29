//! hosts-file and AdGuard rule parsing.

use std::net::IpAddr;

use bulwark_wire::punycode::to_ascii;
use bulwark_wire::text::parse_rtype;
use regex::bytes::RegexBuilder;

use crate::glob::{Anchors, Glob, Start};
use crate::plain::Form;
use crate::rule::{
	Action, BuildRule, ClientFilter, ClientMatch, CtagFilter, DnsTypeFilter, Pattern, RewriteData,
	RewriteRcode, Rule, RuleMods,
};

/// maximum source length of a regex rule.
const MAX_REGEX_LEN: usize = 1000;

/// maximum compiled size of one regex.
const REGEX_SIZE_LIMIT: usize = 256 * 1024;

// #region lines

/// outcome of parsing one line.
#[derive(Debug)]
pub enum Parsed {
	/// one or more rules (hosts lines can yield several).
	Rules(Vec<BuildRule>),
	/// a comment, blank line, or list header — nothing to do.
	Ignored,
	/// a syntactically valid line we intentionally skip (e.g. it carries only
	/// HTTP-only modifiers irrelevant to DNS).
	Unsupported,
}

/// reason a line is not a usable rule.
#[derive(Debug, thiserror::Error)]
pub enum ParseError {
	/// the regex is malformed or exceeds the size limits.
	#[error("invalid regex rule: {0}")]
	Regex(String),
	/// the pattern or a modifier value is malformed.
	#[error("invalid rule: {0}")]
	Invalid(String),
}

/// hostnames commonly present in hosts files that must never be blocked.
const HOSTS_NOISE: &[&str] = &[
	"localhost",
	"localhost.localdomain",
	"local",
	"broadcasthost",
	"ip6-localhost",
	"ip6-loopback",
	"ip6-localnet",
	"ip6-mcastprefix",
	"ip6-allnodes",
	"ip6-allrouters",
	"ip6-allhosts",
	"0.0.0.0",
];

fn is_blocking_ip(ip: IpAddr) -> bool {
	match ip {
		IpAddr::V4(v4) => v4.is_unspecified() || v4.is_loopback(),
		IpAddr::V6(v6) => v6.is_unspecified() || v6.is_loopback(),
	}
}

/// normalise a domain: lowercase, strip a trailing dot.
fn norm_domain(d: &str) -> String {
	d.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// normalizes the target of a rewrite, which may be internationalized.
fn norm_target(d: &str) -> Result<String, ParseError> {
	let domain = norm_domain(d);
	to_ascii(&domain)
		.ok_or_else(|| ParseError::Invalid(format!("bad domain in dnsrewrite: {domain}")))
}

/// canonicalizes bare or bracketed IP literals.
fn ip_literal(s: &str) -> Option<String> {
	let bare = s
		.strip_prefix('[')
		.and_then(|r| r.strip_suffix(']'))
		.unwrap_or(s);
	bare.parse::<IpAddr>().ok().map(|ip| ip.to_string())
}

/// detects AdGuard/ABP cosmetic and HTML-filtering markers.
fn is_cosmetic(line: &str) -> bool {
	let b = line.as_bytes();
	let n = b.len();
	let mut i = 0;
	while i < n {
		match b[i] {
			b'#' => {
				let mut j = i + 1;
				while j < n && matches!(b[j], b'@' | b'?' | b'$' | b'%') {
					j += 1;
				}
				if j < n && b[j] == b'#' {
					return true;
				}
			}
			b'$' if line[i..].starts_with("$$") || line[i..].starts_with("$@$") => {
				return true;
			}
			_ => {}
		}
		i += 1;
	}
	false
}

/// checks whether a string is a plausible ASCII DNS hostname.
fn is_dns_hostname(d: &str) -> bool {
	!d.is_empty()
		&& d.len() <= 253
		&& d.split('.').all(|label| {
			!label.is_empty()
				&& label.len() <= 63
				&& label
					.bytes()
					.all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
		})
}

/// parses a line that is just a plain domain block, as nearly every line of a blocklist is, without
/// allocating. other lines return `None` and need [`parse_line`].
pub fn parse_plain(line: &str) -> Option<(Form, &str)> {
	let (form, domain) = Form::split(line.trim());
	let last_label = domain.rsplit('.').next()?;
	// IP literals match exactly however they are written.
	let is_domain = is_dns_hostname(domain) && !last_label.bytes().all(|c| c.is_ascii_digit());
	let is_lowercase = !domain.bytes().any(|c| c.is_ascii_uppercase());
	let is_noise = form.is_exact() && HOSTS_NOISE.contains(&domain);
	// may be part of a longer label.
	let is_partial = form == Form::Bare && (domain.starts_with('-') || domain.ends_with('-'));
	(is_domain && is_lowercase && !is_noise && !is_partial).then_some((form, domain))
}

/// parse one line into zero or more rules.
///
/// # Errors
///
/// returns an error if the pattern or a modifier value is malformed.
pub fn parse_line(line: &str) -> Result<Parsed, ParseError> {
	let line = line.trim();
	if line.is_empty() {
		return Ok(Parsed::Ignored);
	}
	if line.starts_with('!') || line.starts_with('#') || line.starts_with('[') {
		return Ok(Parsed::Ignored);
	}

	if let Some(rules) = try_parse_hosts(line) {
		return Ok(if rules.is_empty() {
			Parsed::Ignored
		} else {
			Parsed::Rules(rules)
		});
	}

	if is_cosmetic(line) {
		return Ok(Parsed::Unsupported);
	}

	parse_adblock(line)
}

// #endregion

// #region hosts files

/// attempt to parse a hosts-file line. returns `None` if it is not one.
fn try_parse_hosts(line: &str) -> Option<Vec<BuildRule>> {
	let mut parts = line.split_whitespace();
	let first = parts.next()?;
	let ip: IpAddr = first.parse().ok()?;
	let mut hosts = Vec::new();
	for tok in parts {
		if tok.starts_with('#') {
			break;
		}
		hosts.push(tok);
	}
	if hosts.is_empty() {
		return None;
	}

	let block = is_blocking_ip(ip);
	let mut rules = Vec::new();
	for host in hosts {
		let domain = norm_domain(host);
		if domain.is_empty() || HOSTS_NOISE.contains(&domain.as_str()) {
			continue;
		}
		let action = if block {
			Action::Block
		} else {
			Action::Rewrite(ip_rewrite(ip))
		};
		rules.push(BuildRule {
			rule: Rule {
				raw: format!("{first} {host}"),
				action,
				pattern: Pattern::Exact(domain.clone()),
				mods: None,
			},
			badfilter: false,
			signature: format!("hosts|{domain}|{}", if block { "block" } else { "rewrite" }),
		});
	}
	Some(rules)
}

// #endregion

// #region adblock rules

/// split a rule into its pattern part and optional modifier string.
fn split_modifiers(s: &str) -> (&str, Option<&str>) {
	if s.starts_with('/') {
		// regex rule: `/regex/` or `/regex/$modifiers`.
		if let Some(idx) = s.find("/$") {
			return (&s[..=idx], Some(&s[idx + 2..]));
		}
		return (s, None);
	}
	match s.find('$') {
		Some(idx) => (&s[..idx], Some(&s[idx + 1..])),
		None => (s, None),
	}
}

fn parse_adblock(line: &str) -> Result<Parsed, ParseError> {
	let mut action = Action::Block;
	let mut body = line;
	if let Some(rest) = body.strip_prefix("@@") {
		action = Action::Allow;
		body = rest;
	}

	let (pattern_str, mods_str) = split_modifiers(body);
	let pattern_str = pattern_str.trim();
	if pattern_str.is_empty() {
		return Err(ParseError::Invalid("empty pattern".into()));
	}

	let signature = make_signature(&action, pattern_str, mods_str);

	let pattern = parse_pattern(pattern_str)?;
	let mut badfilter = false;
	let mut m = RuleMods::default();

	if let Some(mods) = mods_str {
		for tok in mods.split(',') {
			let tok = tok.trim();
			if tok.is_empty() {
				continue;
			}
			let (key, value) = match tok.split_once('=') {
				Some((k, v)) => (k, Some(v)),
				None => (tok, None),
			};
			match key {
				"important" => m.important = true,
				"badfilter" => badfilter = true,
				"dnstype" => m.dnstype = Some(parse_dnstype(value.unwrap_or(""))?),
				"client" => m.client = Some(parse_client(value.unwrap_or(""))?),
				"ctag" => m.ctag = Some(parse_ctag(value.unwrap_or(""))?),
				"denyallow" => {
					let domains: Vec<String> = value
						.unwrap_or("")
						.split('|')
						.filter(|s| !s.is_empty())
						.map(norm_domain)
						.collect();
					if domains.is_empty() {
						return Err(ParseError::Invalid(
							"$denyallow requires at least one domain".into(),
						));
					}
					m.denyallow = domains;
				}
				"dnsrewrite" => {
					let data = parse_dnsrewrite(value.unwrap_or(""))?;
					if action != Action::Allow {
						action = Action::Rewrite(data);
					}
				}
				_ => return Ok(Parsed::Unsupported),
			}
		}
	}

	let rule = BuildRule {
		rule: Rule {
			raw: line.to_string(),
			action,
			pattern,
			mods: if m.is_empty() {
				None
			} else {
				Some(Box::new(m))
			},
		},
		badfilter,
		signature,
	};

	Ok(Parsed::Rules(vec![rule]))
}

/// builds a canonical signature for deduplication and `$badfilter`.
fn make_signature(action: &Action, pattern: &str, mods: Option<&str>) -> String {
	let prefix = if *action == Action::Allow { "@@" } else { "" };
	let mut parts: Vec<String> = mods
		.map(|m| {
			m.split(',')
				.map(|s| s.trim())
				.filter(|s| !s.is_empty() && *s != "badfilter")
				.map(|s| s.to_string())
				.collect()
		})
		.unwrap_or_default();
	parts.sort();
	format!(
		"{prefix}{}|${}",
		pattern.to_ascii_lowercase(),
		parts.join(",")
	)
}

/// whether a pattern without wildcards is for part of a hostname, such as `||adservice.` or `-ads.net^`,
/// rather than a whole one. a bare domain may end in a dot.
fn is_partial(body: &str, anchors: Anchors) -> bool {
	let is_hostname_part = body
		.bytes()
		.all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c));
	let starts_inside = anchors.start == Start::Anywhere && body.starts_with(['.', '-']);
	let ends_inside = !anchors.end
		&& match body.as_bytes().last() {
			Some(b'-') => true,
			Some(b'.') => starts_inside || anchors.start != Start::Anywhere,
			_ => false,
		};
	is_hostname_part && !body.trim_matches(['.', '-']).is_empty() && (starts_inside || ends_inside)
}

fn parse_pattern(p: &str) -> Result<Pattern, ParseError> {
	if p.starts_with('/') && p.ends_with('/') && p.len() >= 2 {
		let inner = &p[1..p.len() - 1];
		if inner.len() > MAX_REGEX_LEN {
			return Err(ParseError::Regex(format!(
				"regex too long ({} > {MAX_REGEX_LEN} chars)",
				inner.len()
			)));
		}
		let source = format!("(?i){inner}");
		RegexBuilder::new(&source)
			.unicode(false)
			.size_limit(REGEX_SIZE_LIMIT)
			.build()
			.map_err(|e| ParseError::Regex(e.to_string()))?;
		return Ok(Pattern::Regex(source));
	}

	let mut s = p;
	let mut anchors = Anchors {
		start: Start::Anywhere,
		end: false,
	};
	if let Some(rest) = s.strip_prefix("||") {
		anchors.start = Start::Label;
		s = rest;
	} else if let Some(rest) = s.strip_prefix('|') {
		anchors.start = Start::Hostname;
		s = rest;
	}
	if let Some(rest) = s.strip_suffix('^') {
		anchors.end = true;
		s = rest;
	} else if let Some(rest) = s.strip_suffix('|') {
		anchors.end = true;
		s = rest;
	}
	let mut s = s.trim_end_matches('^'); // tolerate stray separators
	if let Some(rest) = s.strip_prefix("://") {
		// what precedes the hostname in a URL.
		anchors.start = Start::Hostname;
		s = rest;
	}

	if s.contains('*') || s.contains('^') || is_partial(s, anchors) {
		return Ok(Pattern::Wildcard(Glob::new(
			&s.to_ascii_lowercase(),
			anchors,
		)));
	}

	if let Some(ip) = ip_literal(s) {
		return Ok(Pattern::Exact(ip));
	}

	let domain = norm_domain(s);
	if domain.is_empty() {
		return Err(ParseError::Invalid("empty domain".into()));
	}
	if !is_dns_hostname(&domain) {
		return Err(ParseError::Invalid(format!("not a DNS hostname: {domain}")));
	}
	if anchors.start == Start::Hostname {
		Ok(Pattern::Exact(domain))
	} else {
		Ok(Pattern::Subdomain(domain))
	}
}

// #endregion

// #region modifiers

fn parse_dnstype(value: &str) -> Result<DnsTypeFilter, ParseError> {
	let mut f = DnsTypeFilter::default();
	for t in value.split('|').filter(|s| !s.is_empty()) {
		let (types, label) = match t.strip_prefix('~') {
			Some(label) => (&mut f.exclude, label),
			None => (&mut f.include, t),
		};
		let rtype = parse_rtype(label)
			.ok_or_else(|| ParseError::Invalid(format!("unknown record type: {label}")))?;
		types.push(rtype);
	}
	if f.include.is_empty() && f.exclude.is_empty() {
		return Err(ParseError::Invalid(
			"$dnstype requires at least one record type".into(),
		));
	}
	Ok(f)
}

fn parse_client(value: &str) -> Result<ClientFilter, ParseError> {
	let mut f = ClientFilter::default();
	for raw in value.split('|').filter(|s| !s.is_empty()) {
		let (neg, spec) = match raw.strip_prefix('~') {
			Some(rest) => (true, rest),
			None => (false, raw),
		};
		let spec = spec.trim_matches('"').trim_matches('\'');
		let m = if let Ok(net) = spec.parse::<ipnet::IpNet>() {
			ClientMatch::Net(net)
		} else if let Ok(ip) = spec.parse::<IpAddr>() {
			ClientMatch::Ip(ip)
		} else {
			ClientMatch::Name(spec.to_string())
		};
		if neg {
			f.exclude.push(m);
		} else {
			f.include.push(m);
		}
	}
	if f.include.is_empty() && f.exclude.is_empty() {
		return Err(ParseError::Invalid(
			"$client requires at least one client".into(),
		));
	}
	Ok(f)
}

fn parse_ctag(value: &str) -> Result<CtagFilter, ParseError> {
	let mut f = CtagFilter::default();
	for t in value.split('|').filter(|s| !s.is_empty()) {
		if let Some(neg) = t.strip_prefix('~') {
			f.exclude.push(neg.to_string());
		} else {
			f.include.push(t.to_string());
		}
	}
	if f.include.is_empty() && f.exclude.is_empty() {
		return Err(ParseError::Invalid(
			"$ctag requires at least one tag".into(),
		));
	}
	Ok(f)
}

fn parse_dnsrewrite(value: &str) -> Result<RewriteData, ParseError> {
	let v = value.trim();
	match v.to_ascii_uppercase().as_str() {
		"NOERROR" => return Ok(RewriteData::Rcode(RewriteRcode::NoError)),
		"NXDOMAIN" => return Ok(RewriteData::Rcode(RewriteRcode::NxDomain)),
		"REFUSED" => return Ok(RewriteData::Rcode(RewriteRcode::Refused)),
		"SERVFAIL" => return Ok(RewriteData::Rcode(RewriteRcode::ServFail)),
		_ => {}
	}
	if let Ok(ip) = v.parse::<IpAddr>() {
		return Ok(ip_rewrite(ip));
	}
	let segs: Vec<&str> = v.splitn(3, ';').collect();
	if segs.len() == 3 {
		let rtype = segs[1].to_ascii_uppercase();
		let data = segs[2];
		match rtype.as_str() {
			"A" => {
				let ip: std::net::Ipv4Addr = data
					.parse()
					.map_err(|_| ParseError::Invalid(format!("bad A in dnsrewrite: {data}")))?;
				return Ok(RewriteData::A(ip));
			}
			"AAAA" => {
				let ip: std::net::Ipv6Addr = data
					.parse()
					.map_err(|_| ParseError::Invalid(format!("bad AAAA in dnsrewrite: {data}")))?;
				return Ok(RewriteData::Aaaa(ip));
			}
			"CNAME" => return Ok(RewriteData::Cname(norm_target(data)?)),
			"TXT" => return Ok(RewriteData::Txt(data.trim_matches('"').to_string())),
			"PTR" => return Ok(RewriteData::Ptr(norm_target(data)?)),
			"MX" => {
				let mut it = data.split_whitespace();
				let preference: u16 = it
					.next()
					.and_then(|s| s.parse().ok())
					.ok_or_else(|| ParseError::Invalid(format!("bad MX in dnsrewrite: {data}")))?;
				let exchange = it
					.next()
					.ok_or_else(|| ParseError::Invalid(format!("bad MX in dnsrewrite: {data}")))?;
				return Ok(RewriteData::Mx {
					preference,
					exchange: norm_target(exchange)?,
				});
			}
			_ => {}
		}
	}
	if v.contains('.') && !v.contains(';') {
		return Ok(RewriteData::Cname(norm_target(v)?));
	}
	Err(ParseError::Invalid(format!(
		"unsupported dnsrewrite: {value}"
	)))
}

fn ip_rewrite(ip: IpAddr) -> RewriteData {
	match ip {
		IpAddr::V4(v4) => RewriteData::A(v4),
		IpAddr::V6(v6) => RewriteData::Aaaa(v6),
	}
}

// #endregion
