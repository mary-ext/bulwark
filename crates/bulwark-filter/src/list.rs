//! filter-list compilation.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::io::{self, BufRead};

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
		// ids too large for compact storage take the slow path.
		let compact_id = u16::try_from(stats.list_id).ok();
		if let (Some(list_id), Some((form, domain))) = (compact_id, parse_plain(line)) {
			stats.rules += 1;
			self.plain.insert(PlainRule {
				list_id,
				form,
				domain,
			});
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
							plain_offset: self.plain.next_offset(),
						});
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
			.filter(|r| matches!(r.rule.action, Action::Rewrite(_)))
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
