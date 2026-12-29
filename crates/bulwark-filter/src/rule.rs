//! filtering rule model.

use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use regex::Regex;
use serde::{Deserialize, Serialize};

/// what a rule does when it matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
	/// block the query (synthesize a blocked response).
	Block,
	/// allow / unblock the query (an `@@` exception).
	Allow,
	/// rewrite the response (`$dnsrewrite=` or a hosts-file IP).
	Rewrite,
}

/// how a rule matches a query name.
#[derive(Debug, Clone)]
pub enum Pattern {
	/// matches the domain itself and any subdomain (`||example.org^` or a bare
	/// `example.org` line in a blocklist).
	Subdomain(String),
	/// matches only the exact domain (hosts-file entries, fully-anchored rules).
	Exact(String),
	/// a wildcard pattern compiled to a regex (`*.example.org`, `ads.*`).
	Wildcard(Regex),
	/// a user-supplied regex rule (`/regexp/`).
	Regex(Regex),
}

impl Pattern {
	/// returns the indexable domain for exact and subdomain patterns.
	pub fn index_key(&self) -> Option<(&str, bool)> {
		match self {
			Pattern::Subdomain(d) => Some((d.as_str(), true)),
			Pattern::Exact(d) => Some((d.as_str(), false)),
			_ => None,
		}
	}
}

/// a DNS record type filter from `$dnstype=A|AAAA` (with optional `~` negation).
#[derive(Debug, Clone, Default)]
pub struct DnsTypeFilter {
	/// allowed record types (uppercase, e.g. `A`, `AAAA`, `HTTPS`). empty means
	/// "any".
	pub include: Vec<String>,
	/// negated record types — the rule applies to everything *except* these.
	pub exclude: Vec<String>,
}

impl DnsTypeFilter {
	/// does this filter apply to the given (uppercase) record type string?
	pub fn matches(&self, rtype: &str) -> bool {
		if !self.exclude.is_empty() && self.exclude.iter().any(|t| t == rtype) {
			return false;
		}
		if !self.include.is_empty() {
			return self.include.iter().any(|t| t == rtype);
		}
		true
	}
}

/// one entry of a `$client=` or `$ctag=` filter.
#[derive(Debug, Clone)]
pub enum ClientMatch {
	/// a single address.
	Ip(std::net::IpAddr),
	/// a CIDR range.
	Net(IpNet),
	/// a configured client name.
	Name(String),
}

/// a `$client=` filter (IPs, CIDRs, or client names), with `~` negation.
#[derive(Debug, Clone, Default)]
pub struct ClientFilter {
	/// entries the rule applies to; empty means "any".
	pub include: Vec<ClientMatch>,
	/// entries the rule does not apply to; takes precedence over `include`.
	pub exclude: Vec<ClientMatch>,
}

/// information about the client issuing a query, used for `$client`/`$ctag`.
#[derive(Debug, Clone, Default)]
pub struct ClientInfo<'a> {
	/// source address.
	pub ip: Option<std::net::IpAddr>,
	/// configured name.
	pub name: Option<&'a str>,
	/// configured tags.
	pub tags: &'a [String],
}

impl ClientFilter {
	fn entry_matches(m: &ClientMatch, client: &ClientInfo<'_>) -> bool {
		match m {
			ClientMatch::Ip(ip) => client.ip == Some(*ip),
			ClientMatch::Net(net) => client.ip.is_some_and(|ip| net.contains(&ip)),
			ClientMatch::Name(n) => client.name == Some(n.as_str()),
		}
	}

	/// whether the filter applies to `client`.
	pub fn matches(&self, client: &ClientInfo<'_>) -> bool {
		if self.exclude.iter().any(|m| Self::entry_matches(m, client)) {
			return false;
		}
		if !self.include.is_empty() {
			return self.include.iter().any(|m| Self::entry_matches(m, client));
		}
		true
	}
}

/// a `$ctag=` filter on client tags, with `~` negation.
#[derive(Debug, Clone, Default)]
pub struct CtagFilter {
	/// tags the rule applies to; empty means "any".
	pub include: Vec<String>,
	/// tags the rule does not apply to; takes precedence over `include`.
	pub exclude: Vec<String>,
}

impl CtagFilter {
	/// whether the filter applies to a client with `tags`.
	pub fn matches(&self, tags: &[String]) -> bool {
		let has = |t: &String| tags.iter().any(|x| x == t);
		if self.exclude.iter().any(has) {
			return false;
		}
		if !self.include.is_empty() {
			return self.include.iter().any(has);
		}
		true
	}
}

/// the response a `$dnsrewrite` (or hosts IP) produces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RewriteData {
	/// force an IPv4 answer.
	A(Ipv4Addr),
	/// force an IPv6 answer.
	Aaaa(Ipv6Addr),
	/// force a CNAME answer (the engine resolves the target).
	Cname(String),
	/// force a TXT answer.
	Txt(String),
	/// force an MX answer (`preference exchange`).
	Mx {
		/// lower values are preferred.
		preference: u16,
		/// mail server hostname.
		exchange: String,
	},
	/// force a PTR answer (a hostname).
	Ptr(String),
	/// force a specific response code (NXDOMAIN / REFUSED / NOERROR / SERVFAIL).
	Rcode(RewriteRcode),
}

/// response codes expressible via `$dnsrewrite=`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RewriteRcode {
	/// NOERROR, answering with no records.
	NoError,
	/// NXDOMAIN.
	NxDomain,
	/// REFUSED.
	Refused,
	/// SERVFAIL.
	ServFail,
}

/// optional DNS rule modifiers.
#[derive(Debug, Clone, Default)]
pub struct RuleMods {
	/// `$important`, outranking rules without it.
	pub important: bool,
	/// `$dnstype=` record type filter.
	pub dnstype: Option<DnsTypeFilter>,
	/// `$client=` filter.
	pub client: Option<ClientFilter>,
	/// `$ctag=` filter.
	pub ctag: Option<CtagFilter>,
	/// `$denyallow=` domains excluded from this (blocking) rule.
	pub denyallow: Vec<String>,
	/// `$dnsrewrite=` answer; set only on rewrite rules.
	pub rewrite: Option<RewriteData>,
}

impl RuleMods {
	/// whether no modifier is set.
	pub fn is_empty(&self) -> bool {
		!self.important
			&& self.dnstype.is_none()
			&& self.client.is_none()
			&& self.ctag.is_none()
			&& self.denyallow.is_empty()
			&& self.rewrite.is_none()
	}
}

/// filtering rule retained by the compiled engine.
#[derive(Debug, Clone)]
pub struct Rule {
	/// stable id (index into the engine's rule vector).
	pub id: u32,
	/// which loaded list this rule came from.
	pub list_id: u32,
	/// the original source line, kept for display & logging.
	pub raw: String,
	/// what to do on a match.
	pub action: Action,
	/// which query names match.
	pub pattern: Pattern,
	/// optional DNS modifiers; `None` for the common plain-block rule.
	pub mods: Option<Box<RuleMods>>,
}

/// rule plus build-only metadata.
#[derive(Debug, Clone)]
pub struct BuildRule {
	/// the parsed rule.
	pub rule: Rule,
	/// `$badfilter` — this rule disables a matching rule rather than acting.
	pub badfilter: bool,
	/// canonical signature (pattern + sorted modifiers minus badfilter), used to
	/// pair `$badfilter` rules and de-duplicate.
	pub signature: String,
	/// safe interior token hashes for the wildcard reverse index.
	pub index_tokens: Vec<u32>,
}

impl Rule {
	/// priority score used to choose a winner among matching rules. higher wins:
	/// `$important` adds a large bonus; among equal importance, allow beats
	/// block, and rewrites sit alongside blocks.
	pub fn priority(&self) -> u32 {
		let mut score = match self.action {
			Action::Allow => 2,
			Action::Block | Action::Rewrite => 1,
		};
		if self.mods.as_ref().is_some_and(|m| m.important) {
			score += 100;
		}
		score
	}

	/// the rewrite data, if this is a rewrite rule.
	pub fn rewrite(&self) -> Option<&RewriteData> {
		self.mods.as_ref().and_then(|m| m.rewrite.as_ref())
	}
}
