//! filter-list compilation.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::io::{self, BufRead};

use serde::{Deserialize, Serialize};

use crate::domain_map::key_bytes;
use crate::engine::{FilterEngine, SpecialRule};
use crate::parser::{parse_line, parse_plain, Parsed};
use crate::plain::{DomainContext, Form, PlainRule, PlainRulesBuilder};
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

impl ListStats {
	fn new(list_id: u32, name: &str) -> Self {
		Self {
			list_id,
			name: name.to_string(),
			..Default::default()
		}
	}
}

/// accumulates rules from one or more lists, resolves `$badfilter`, and builds a
/// [`FilterEngine`].
#[derive(Default)]
pub struct Compiler {
	/// number of rules read so far, which orders the kept ones.
	rules_read: u32,
	plain: PlainRulesBuilder,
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
		let mut stats = ListStats::new(list_id, name);
		for line in text.lines() {
			self.add_line(line, &mut stats);
		}
		self.stats.push(stats.clone());
		stats
	}

	/// like [`add_list`](Self::add_list), but without holding the whole list in memory.
	///
	/// # Errors
	///
	/// returns an error if reading fails, having added the lines before the failure.
	pub fn read_list(
		&mut self,
		list_id: u32,
		name: &str,
		mut reader: impl BufRead,
	) -> io::Result<ListStats> {
		let mut stats = ListStats::new(list_id, name);
		let mut line = Vec::new();
		let result = loop {
			line.clear();
			match reader.read_until(b'\n', &mut line) {
				Ok(0) => break Ok(()),
				Ok(_) => match std::str::from_utf8(&line) {
					Ok(line) => self.add_line(line, &mut stats),
					Err(_) => stats.errors += 1,
				},
				Err(e) => break Err(e),
			}
		};
		self.stats.push(stats.clone());
		result.map(|()| stats)
	}

	fn add_line(&mut self, line: &str, stats: &mut ListStats) {
		if let Some((form, domain)) = parse_plain(line) {
			stats.rules += 1;
			let rule = PlainRule {
				list_id: stats.list_id,
				form,
				domain,
			};
			self.plain.insert(self.rules_read, rule);
			self.rules_read += 1;
			return;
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
							list_id: stats.list_id,
							rule: r.rule,
							order: self.rules_read,
						});
						self.rules_read += 1;
					}
				}
			}
			Ok(Parsed::Ignored) => {}
			Ok(Parsed::Unsupported) => stats.unsupported += 1,
			Err(_) => stats.errors += 1,
		}
	}

	/// builds an engine after applying `$badfilter` and deduplication.
	pub fn build(self) -> (FilterEngine, Vec<ListStats>) {
		let Compiler {
			plain,
			special,
			signatures,
			badfilter_sigs,
			stats,
			..
		} = self;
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

		let mut contexts: HashMap<Vec<u8>, DomainContext> = HashMap::new();
		for (form, domain) in badfilter_sigs
			.iter()
			.filter_map(|signature| plain_from_signature(signature))
		{
			let context = contexts.entry(key_bytes(domain).collect()).or_default();
			context.disabled.push(form);
		}
		for SpecialRule { rule, .. } in &special {
			if let Pattern::Exact(domain) | Pattern::Subdomain(domain) = &rule.pattern {
				let context = contexts.entry(key_bytes(domain).collect()).or_default();
				context.is_special = true;
				context.is_rewritten |= matches!(rule.action, Action::Rewrite(_));
			}
		}
		let (plain, contested) = plain.build(&contexts);
		special.extend(contested);
		special.sort_unstable_by_key(|rule| rule.order);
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
