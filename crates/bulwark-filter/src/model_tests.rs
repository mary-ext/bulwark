//! compares engines built from random rules with a model that checks every rule in turn.

use std::cmp::Reverse;
use std::net::Ipv4Addr;

use bulwark_wire::consts::TYPE_A;

use crate::engine::{FilterEngine, MatchInfo, Verdict};
use crate::list::Compiler;
use crate::rule::{ClientInfo, RewriteData};

/// a small deterministic generator (xorshift).
pub struct Random(pub u64);

impl Random {
	pub fn below(&mut self, limit: usize) -> usize {
		self.0 ^= self.0 << 13;
		self.0 ^= self.0 >> 7;
		self.0 ^= self.0 << 17;
		usize::try_from(self.0 % u64::try_from(limit).unwrap()).unwrap()
	}

	pub fn pick<T: Copy>(&mut self, items: &[T]) -> T {
		items[self.below(items.len())]
	}

	/// a domain likely to equal, contain or sort next to another one.
	fn domain(&mut self) -> String {
		let labels: Vec<&str> = (0..=self.below(4))
			.map(|_| self.pick(&["a", "b", "ab", "a-b", "-a", "a0", "_"]))
			.collect();
		labels.join(".")
	}
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Effect {
	Block,
	Allow,
	Rewrite,
}

/// a way to write a rule for a domain.
#[derive(Debug, Clone, Copy)]
struct Template {
	prefix: &'static str,
	suffix: &'static str,
	is_exact: bool,
	is_plain: bool,
	priority: u32,
	effect: Effect,
}

/// a special rule blocking a domain and its subdomains, which the templates differ from.
const BLOCK: Template = Template {
	prefix: "",
	suffix: "",
	is_exact: false,
	is_plain: false,
	priority: 1,
	effect: Effect::Block,
};

const PLAIN: [Template; 4] = [
	Template {
		prefix: "||",
		suffix: "^",
		is_plain: true,
		..BLOCK
	},
	Template {
		is_plain: true,
		..BLOCK
	},
	Template {
		prefix: "0.0.0.0 ",
		is_exact: true,
		is_plain: true,
		..BLOCK
	},
	Template {
		prefix: "127.0.0.1 ",
		is_exact: true,
		is_plain: true,
		..BLOCK
	},
];

const SPECIAL: [Template; 8] = [
	Template {
		prefix: "||",
		suffix: "^$dnstype=A",
		..BLOCK
	},
	Template {
		prefix: "|",
		suffix: "^",
		is_exact: true,
		..BLOCK
	},
	Template {
		prefix: "||",
		suffix: "^$important",
		priority: 101,
		..BLOCK
	},
	Template {
		prefix: "@@||",
		suffix: "^",
		priority: 2,
		effect: Effect::Allow,
		..BLOCK
	},
	Template {
		prefix: "@@|",
		suffix: "^",
		is_exact: true,
		priority: 2,
		effect: Effect::Allow,
		..BLOCK
	},
	Template {
		prefix: "||",
		suffix: "^$dnsrewrite=1.1.1.1",
		effect: Effect::Rewrite,
		..BLOCK
	},
	Template {
		prefix: "|",
		suffix: "^$dnsrewrite=1.1.1.1",
		is_exact: true,
		effect: Effect::Rewrite,
		..BLOCK
	},
	Template {
		prefix: "1.1.1.1 ",
		is_exact: true,
		effect: Effect::Rewrite,
		..BLOCK
	},
];

#[derive(Debug, Clone)]
struct ModelRule {
	list_id: u32,
	domain: String,
	template: Template,
}

impl ModelRule {
	fn raw(&self) -> String {
		let Template { prefix, suffix, .. } = self.template;
		format!("{prefix}{}{suffix}", self.domain)
	}

	fn covers(&self, name: &str) -> bool {
		let is_parent = name.ends_with(&format!(".{}", self.domain));
		self.domain == name || (!self.template.is_exact && is_parent)
	}
}

/// whether a broader plain rule makes this one pointless. it doesn't if a rewrite on the way there
/// would otherwise win.
fn is_redundant(rule: &ModelRule, rules: &[ModelRule]) -> bool {
	let is_within =
		|inner: &str, outer: &str| inner == outer || inner.ends_with(&format!(".{outer}"));
	rule.template.is_plain
		&& rules.iter().any(|other| {
			let is_broader = other.domain != rule.domain || rule.template.is_exact;
			let has_rewrite = rules.iter().any(|between| {
				between.template.effect == Effect::Rewrite
					&& is_within(&rule.domain, &between.domain)
					&& is_within(&between.domain, &other.domain)
			});
			other.template.is_plain
				&& !other.template.is_exact
				&& is_broader
				&& other.covers(&rule.domain)
				&& !has_rewrite
		})
}

fn model_verdict(rules: &[ModelRule], name: &str) -> Verdict {
	let winner = rules
		.iter()
		.filter(|rule| rule.covers(name))
		// the first of equal rules wins.
		.min_by_key(|rule| {
			let closeness = (rule.domain.len(), rule.template.is_exact);
			(Reverse(rule.template.priority), Reverse(closeness))
		});
	let Some(rule) = winner else {
		return Verdict::Allow { rule: None };
	};
	let info = MatchInfo {
		list_id: rule.list_id,
		rule: rule.raw(),
	};
	match rule.template.effect {
		Effect::Block => Verdict::Block(info),
		Effect::Allow => Verdict::Allow { rule: Some(info) },
		Effect::Rewrite => Verdict::Rewrite {
			info,
			data: RewriteData::A(Ipv4Addr::new(1, 1, 1, 1)),
		},
	}
}

/// builds an engine and the rules expected to be active in it.
fn random_engine(random: &mut Random) -> (FilterEngine, Vec<ModelRule>) {
	let mut compiler = Compiler::new();
	let mut rules: Vec<ModelRule> = Vec::new();
	let mut disabled: Vec<String> = Vec::new();
	let special_percent = random.pick(&[0, 5, 30]);
	let rules_per_list = random.pick(&[3, 12, 60]);
	for list_id in 1..=3 {
		let mut text = String::new();
		for _ in 0..random.below(rules_per_list) {
			let mut rule = ModelRule {
				list_id,
				domain: random.domain(),
				template: if random.below(100) < special_percent {
					random.pick(&SPECIAL)
				} else {
					random.pick(&PLAIN)
				},
			};
			// on its own, it would be for part of a label.
			if rule.raw().starts_with('-') {
				rule.template = PLAIN[0];
			}
			let raw = rule.raw();
			// `$badfilter` only exists in adblock syntax.
			if raw.contains('|') && random.below(100) < special_percent / 3 {
				let separator = if raw.contains('$') { "," } else { "$" };
				text.push_str(&format!("{raw}{separator}badfilter\n"));
				disabled.push(raw);
				continue;
			}
			text.push_str(&format!("{raw}\n"));
			if !rules.iter().any(|other| other.raw() == raw) {
				rules.push(rule);
			}
		}
		compiler.add_list(list_id, &text);
	}
	rules.retain(|rule| !disabled.contains(&rule.raw()));
	let kept = rules
		.iter()
		.filter(|rule| !is_redundant(rule, &rules))
		.cloned()
		.collect();
	(compiler.build().0, kept)
}

#[test]
fn random_rules_match_like_the_model() {
	let mut random = Random(0x9e37_79b9_7f4a_7c15);
	for round in 0..1_000 {
		let (engine, rules) = random_engine(&mut random);
		let mut names: Vec<String> = (0..30).map(|_| random.domain()).collect();
		for rule in &rules {
			names.push(rule.domain.clone());
			names.push(format!("b.{}", rule.domain));
			// neighbours that share bytes, but no label boundary, and names no rule can hold.
			names.push(format!("b{}", rule.domain));
			names.push(format!("*.{}", rule.domain));
			names.push(rule.domain.replacen('.', "-", 1));
			names.push(format!("é{}", rule.domain));
		}
		for name in &names {
			assert_eq!(
				engine.check(name, TYPE_A, &ClientInfo::default()),
				model_verdict(&rules, name),
				"round {round}: {name} with {rules:#?}",
			);
		}
	}
}
