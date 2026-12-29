//! compiled filtering engine.

use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::HashMap;
use std::net::IpAddr;

use regex::bytes::{RegexSet, RegexSetBuilder};

use crate::plain::{PlainRule, PlainRules};
use crate::rule::{Action, ClientInfo, Pattern, RewriteData, Rule};
use crate::token::{for_each_query_token, tokenize_pattern_safe};

// #region verdicts

/// where a matching rule came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchInfo {
	/// list the rule was loaded from; 0 is the custom rules.
	pub list_id: u32,
	/// the rule's source line.
	pub rule: String,
}

/// the outcome of matching a query against the rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
	/// not filtered.
	Allow {
		/// the explicit `@@` exception that matched, if any.
		rule: Option<MatchInfo>,
	},
	/// the query should be blocked.
	Block(MatchInfo),
	/// the response should be rewritten.
	Rewrite {
		/// the rule that matched.
		info: MatchInfo,
		/// what to answer with.
		data: RewriteData,
	},
}

impl Verdict {
	/// whether the query should be blocked.
	pub fn is_blocked(&self) -> bool {
		matches!(self, Verdict::Block(_))
	}
}

// #endregion

// #region indexes

/// a rule that is not a plain domain block.
#[derive(Debug)]
pub(crate) struct SpecialRule {
	/// list the rule was loaded from.
	pub list_id: u32,
	/// the parsed rule.
	pub rule: Rule,
	/// position among all rules in source order.
	pub order: u32,
}

/// wildcard rules indexed by the rarest word that a matching name must contain.
#[derive(Debug, Default)]
struct WildcardIndex {
	by_token: HashMap<u32, Vec<u32>>,
	/// rules without a usable word, checked against every name.
	unindexed: Vec<u32>,
}

impl WildcardIndex {
	/// indexes `(rule, words)` pairs.
	fn build(rules: Vec<(u32, Vec<u32>)>) -> Self {
		let mut frequency: HashMap<u32, u32> = HashMap::default();
		for token in rules.iter().flat_map(|(_, tokens)| tokens) {
			*frequency.entry(*token).or_default() += 1;
		}
		let mut index = Self::default();
		for (id, tokens) in rules {
			match tokens.iter().min_by_key(|t| frequency.get(t)) {
				Some(rarest) => index.by_token.entry(*rarest).or_default().push(id),
				None => index.unindexed.push(id),
			}
		}
		index
	}

	fn for_each_candidate(&self, domain: &str, mut f: impl FnMut(u32)) {
		self.unindexed.iter().copied().for_each(&mut f);
		if self.by_token.is_empty() {
			return;
		}
		for_each_query_token(domain, |token| {
			if let Some(ids) = self.by_token.get(&token) {
				ids.iter().copied().for_each(&mut f);
			}
		});
	}
}

/// regex rules matched in one pass per set.
#[derive(Debug)]
struct RegexGroup {
	set: RegexSet,
	/// rule of each pattern in `set`.
	ids: Vec<u32>,
}

/// maximum patterns per [`RegexGroup`].
const REGEX_GROUP_LEN: usize = 256;

/// compiled-size cap for each [`RegexGroup`] (bytes).
const REGEX_GROUP_SIZE_LIMIT: usize = 16 * 1024 * 1024;

/// compiles `(rule, source)` pairs, halving groups that exceed the size limit. hostnames are ASCII, and
/// classes like `\w` would be many times larger if they covered Unicode.
fn regex_groups(rules: &[(u32, &str)]) -> Vec<RegexGroup> {
	let set = RegexSetBuilder::new(rules.iter().map(|(_, source)| source))
		.unicode(false)
		.size_limit(REGEX_GROUP_SIZE_LIMIT)
		.build();
	match set {
		Ok(set) => vec![RegexGroup {
			set,
			ids: rules.iter().map(|(id, _)| *id).collect(),
		}],
		Err(_) if rules.len() > 1 => {
			let (left, right) = rules.split_at(rules.len() / 2);
			let mut groups = regex_groups(left);
			groups.extend(regex_groups(right));
			groups
		}
		Err(e) => {
			tracing::warn!(error = %e, "skipping a regex rule that no longer compiles");
			Vec::new()
		}
	}
}

// #endregion

// #region engine

/// a compiled, read-only set of filtering rules.
#[derive(Debug, Default)]
pub struct FilterEngine {
	plain: PlainRules,
	special: Vec<SpecialRule>,
	/// exact and subdomain rules in `special`, by domain.
	by_domain: HashMap<Box<str>, Vec<u32>>,
	wildcards: WildcardIndex,
	regexes: Vec<RegexGroup>,
}

/// decides between matching rules; the lowest wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Precedence<'a> {
	priority: Reverse<u32>,
	/// labels between the query name and the rule's domain, so that closer matches win.
	distance: usize,
	hit: Hit<'a>,
}

/// a matching rule. plain and special rules never have the same domain, so only the order of special
/// ones, which is their source order, decides anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Hit<'a> {
	/// index into the special rules.
	Special(u32),
	/// a plain rule.
	Plain(PlainRule<'a>),
}

/// the parent domains of `domain`, nearest first.
fn parents(domain: &str) -> impl Iterator<Item = &str> {
	std::iter::successors(Some(domain), |d| d.split_once('.').map(|(_, rest)| rest)).skip(1)
}

/// returns true if `domain` equals `base` or is a subdomain of it.
fn is_subdomain_of(domain: &str, base: &str) -> bool {
	domain
		.strip_suffix(base)
		.is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

/// checks rule modifiers against a query.
fn applicable(rule: &Rule, domain: &str, rtype: u16, client: &ClientInfo<'_>) -> bool {
	let Some(m) = &rule.mods else {
		return true;
	};
	let honors_denyallow = matches!(rule.action, Action::Block | Action::Rewrite(_));
	let denied = honors_denyallow && m.denyallow.iter().any(|base| is_subdomain_of(domain, base));
	!denied
		&& m.dnstype.as_ref().is_none_or(|f| f.matches(rtype))
		&& m.client.as_ref().is_none_or(|f| f.matches(client))
		&& m.ctag.as_ref().is_none_or(|f| f.matches(client.tags))
}

impl FilterEngine {
	/// indexes rules prepared by [`crate::list::Compiler`].
	pub(crate) fn new(plain: PlainRules, special: Vec<SpecialRule>) -> Self {
		let mut by_domain: HashMap<Box<str>, Vec<u32>> = HashMap::default();
		let mut wildcards: Vec<(u32, Vec<u32>)> = Vec::new();
		let mut regexes: Vec<(u32, &str)> = Vec::new();
		for (id, r) in (0u32..).zip(&special) {
			match &r.rule.pattern {
				Pattern::Exact(d) | Pattern::Subdomain(d) => {
					by_domain.entry(d.as_str().into()).or_default().push(id);
				}
				Pattern::Wildcard(glob) => {
					wildcards.push((id, tokenize_pattern_safe(glob)));
				}
				Pattern::Regex(source) => regexes.push((id, source)),
			}
		}
		Self {
			by_domain,
			wildcards: WildcardIndex::build(wildcards),
			regexes: regexes
				.chunks(REGEX_GROUP_LEN)
				.flat_map(regex_groups)
				.collect(),
			plain,
			special,
		}
	}

	/// number of active rules.
	pub fn len(&self) -> usize {
		self.plain.len() + self.special.len()
	}

	/// whether there are no active rules.
	pub fn is_empty(&self) -> bool {
		self.len() == 0
	}

	/// heap bytes retained by plain rules, and the number of other rules.
	#[doc(hidden)]
	pub fn mem_report(&self) -> (usize, usize) {
		(self.plain.heap_bytes(), self.special.len())
	}

	/// finds the winning rule for a normalized domain, given the plain rule that matches it.
	fn best_match<'a>(
		&self,
		domain: &'a str,
		plain: Option<PlainRule<'a>>,
		rtype: u16,
		client: &ClientInfo<'_>,
	) -> Option<Precedence<'a>> {
		let mut best: Option<Precedence<'a>> = None;
		let mut consider = |candidate: Precedence<'a>| {
			if best.is_none_or(|b| candidate < b) {
				best = Some(candidate);
			}
		};
		let special = |id: u32, distance: usize| {
			let r = &self.special[id as usize];
			applicable(&r.rule, domain, rtype, client).then(|| Precedence {
				priority: Reverse(r.rule.priority()),
				distance,
				hit: Hit::Special(id),
			})
		};

		if let Some(rule) = plain {
			let labels = domain[..domain.len() - rule.domain.len()]
				.matches('.')
				.count();
			consider(Precedence {
				priority: Reverse(1),
				distance: if rule.form.is_exact() { 0 } else { labels + 1 },
				hit: Hit::Plain(rule),
			});
		}

		// exact matches are the closest, then the name itself and its parents.
		for (distance, suffix) in (1..).zip(std::iter::once(domain).chain(parents(domain))) {
			for &id in self.by_domain.get(suffix).into_iter().flatten() {
				let distance = match self.special[id as usize].rule.pattern {
					Pattern::Exact(_) if distance == 1 => 0,
					Pattern::Exact(_) => continue,
					_ => distance,
				};
				special(id, distance).into_iter().for_each(&mut consider);
			}
		}

		self.wildcards.for_each_candidate(domain, |id| {
			if let Pattern::Wildcard(glob) = &self.special[id as usize].rule.pattern {
				if glob.matches(domain) {
					special(id, usize::MAX).into_iter().for_each(&mut consider);
				}
			}
		});
		for group in &self.regexes {
			if !group.set.is_match(domain.as_bytes()) {
				continue;
			}
			for index in group.set.matches(domain.as_bytes()) {
				special(group.ids[index], usize::MAX)
					.into_iter()
					.for_each(&mut consider);
			}
		}
		best
	}

	/// matches a query for a name and record type.
	pub fn check(&self, domain: &str, rtype: u16, client: &ClientInfo<'_>) -> Verdict {
		let domain = domain.trim_end_matches('.');
		let domain = if domain.bytes().any(|b| b.is_ascii_uppercase()) {
			Cow::Owned(domain.to_ascii_lowercase())
		} else {
			Cow::Borrowed(domain)
		};
		let plain = self.plain.find(&domain);
		self.verdict(self.best_match(&domain, plain, rtype, client))
	}

	/// matches an address in the answer to a query. `rtype` is the type of the record holding it.
	pub fn check_address(&self, ip: IpAddr, rtype: u16, client: &ClientInfo<'_>) -> Verdict {
		// plain rules are only for hostnames.
		if self.special.is_empty() {
			return Verdict::Allow { rule: None };
		}
		self.verdict(self.best_match(&ip.to_string(), None, rtype, client))
	}

	/// what to do about a query that `best` is the winning rule for.
	fn verdict(&self, best: Option<Precedence<'_>>) -> Verdict {
		let id = match best.map(|best| best.hit) {
			None => return Verdict::Allow { rule: None },
			Some(Hit::Plain(rule)) => {
				return Verdict::Block(MatchInfo {
					list_id: rule.list_id,
					rule: rule.raw(),
				});
			}
			Some(Hit::Special(id)) => id,
		};
		let SpecialRule { list_id, rule, .. } = &self.special[id as usize];
		let info = MatchInfo {
			list_id: *list_id,
			rule: rule.raw.clone(),
		};
		match &rule.action {
			Action::Allow => Verdict::Allow { rule: Some(info) },
			Action::Block => Verdict::Block(info),
			Action::Rewrite(data) => Verdict::Rewrite {
				info,
				data: data.clone(),
			},
		}
	}
}

// #endregion
