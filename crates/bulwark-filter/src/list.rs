//! filter-list compilation.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::engine::{FilterEngine, SpecialRule};
use crate::parser::{parse_line, parse_plain, Parsed};
use crate::plain::{Form, PlainRule, PlainRules};
use crate::rule::{Action, Pattern};

/// per-list statistics gathered while compiling.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ListStats {
	/// id passed to [`Compiler::add_list`].
	pub list_id: u32,
	/// display name passed to [`Compiler::add_list`].
	pub name: String,
	/// total non-empty, non-comment lines that produced rules.
	pub rules: usize,
	/// lines skipped because they carried only unsupported (HTTP) modifiers.
	pub unsupported: usize,
	/// lines that failed to parse.
	pub errors: usize,
}

/// accumulates rules from one or more lists, resolves `$badfilter`, and builds a
/// [`FilterEngine`].
#[derive(Default)]
pub struct Compiler {
	plain: PlainRules,
	special: Vec<SpecialRule>,
	/// signature of each rule in `special`, with its index.
	signatures: HashMap<String, usize>,
	badfilter_sigs: HashSet<String>,
	stats: Vec<ListStats>,
}

impl Compiler {
	/// creates a compiler with no rules.
	pub fn new() -> Self {
		Self::default()
	}

	/// parse and add every line of `text` as belonging to list `list_id`.
	pub fn add_list(&mut self, list_id: u32, name: &str, text: &str) -> ListStats {
		let mut stats = ListStats {
			list_id,
			name: name.to_string(),
			..Default::default()
		};
		// ids too large for compact storage take the slow path.
		let compact_id = u16::try_from(list_id).ok();
		for line in text.lines() {
			if let (Some(list_id), Some((form, domain))) = (compact_id, parse_plain(line)) {
				stats.rules += 1;
				self.plain.insert(PlainRule {
					list_id,
					form,
					domain,
				});
				continue;
			}
			match parse_line(line) {
				Ok(Parsed::Rules(rules)) => {
					for r in rules {
						if r.badfilter {
							self.badfilter_sigs.insert(r.signature);
							continue;
						}
						stats.rules += 1;
						if let Entry::Vacant(slot) = self.signatures.entry(r.signature) {
							slot.insert(self.special.len());
							self.special.push(SpecialRule {
								list_id,
								rule: r.rule,
								plain_offset: self.plain.next_offset(),
							});
						}
					}
				}
				Ok(Parsed::Ignored) => {}
				Ok(Parsed::Unsupported(_)) => stats.unsupported += 1,
				Err(_) => stats.errors += 1,
			}
		}
		self.stats.push(stats.clone());
		stats
	}

	/// builds an engine after applying `$badfilter` and deduplication.
	pub fn build(self) -> (FilterEngine, Vec<ListStats>) {
		let Compiler {
			mut plain,
			special,
			signatures,
			badfilter_sigs,
			stats,
		} = self;
		for signature in &badfilter_sigs {
			if let Some((form, domain)) = plain_from_signature(signature) {
				plain.remove(form, domain);
			}
		}
		let disabled: HashSet<usize> = badfilter_sigs
			.iter()
			.filter_map(|signature| signatures.get(signature).copied())
			.collect();
		drop(signatures);
		let mut special: Vec<SpecialRule> = special
			.into_iter()
			.enumerate()
			.filter(|(index, _)| !disabled.contains(index))
			.map(|(_, rule)| rule)
			.collect();

		let rewritten: HashSet<String> = special
			.iter()
			.filter(|r| r.rule.action == Action::Rewrite)
			.filter_map(|r| match &r.rule.pattern {
				Pattern::Exact(domain) | Pattern::Subdomain(domain) => Some(domain.clone()),
				Pattern::Wildcard(_) | Pattern::Regex(_) => None,
			})
			.collect();

		// keep special rules ordered among the plain rules that move.
		let mut unmoved = 0;
		let plain = plain.compact(&rewritten, |from, to| {
			while let Some(rule) = special.get_mut(unmoved).filter(|r| r.plain_offset <= from) {
				rule.plain_offset = to;
				unmoved += 1;
			}
		});
		for rule in &mut special[unmoved..] {
			rule.plain_offset = plain.next_offset();
		}
		(FilterEngine::new(plain, special), stats)
	}
}

/// the plain rule that a `$badfilter` signature disables, if it is one.
fn plain_from_signature(signature: &str) -> Option<(Form, &str)> {
	parse_plain(signature.strip_suffix("|$")?)
}

/// convenience: compile a single list's text into an engine.
pub fn compile_one(text: &str) -> FilterEngine {
	let mut c = Compiler::new();
	c.add_list(0, "inline", text);
	c.build().0
}
