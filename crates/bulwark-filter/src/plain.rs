//! compact storage for plain domain blocks, which make up nearly all of a typical blocklist.

use std::cmp::Reverse;
use std::collections::binary_heap::PeekMut;
use std::collections::{BinaryHeap, HashMap};

use crate::domain_map::{self, key_bytes, key_domain, DomainMap, Reader, SEPARATOR};
use crate::engine::SpecialRule;
use crate::rule::{Action, Pattern, Rule};

/// how a plain rule was written, which decides both its meaning and its source line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum Form {
	/// `||domain^`, matching the domain and its subdomains.
	Adblock,
	/// `domain`, matching the domain and its subdomains.
	Bare,
	/// `0.0.0.0 domain`, matching only the domain.
	HostsNull,
	/// `127.0.0.1 domain`, matching only the domain.
	HostsLoopback,
}

impl Form {
	const ALL: [Form; 4] = [
		Form::Adblock,
		Form::Bare,
		Form::HostsNull,
		Form::HostsLoopback,
	];

	/// text surrounding the domain on the source line.
	fn affixes(self) -> (&'static str, &'static str) {
		match self {
			Form::Adblock => ("||", "^"),
			Form::Bare => ("", ""),
			Form::HostsNull => ("0.0.0.0 ", ""),
			Form::HostsLoopback => ("127.0.0.1 ", ""),
		}
	}

	/// whether the rule matches only the domain itself, not its subdomains.
	pub fn is_exact(self) -> bool {
		matches!(self, Form::HostsNull | Form::HostsLoopback)
	}

	/// splits a source line into its form and domain, if it has the shape of a plain rule. the
	/// domain is not validated.
	pub fn split(line: &str) -> (Form, &str) {
		if let Some(domain) = line.strip_prefix("||").and_then(|d| d.strip_suffix('^')) {
			return (Form::Adblock, domain);
		}
		let mut words = line.split_whitespace();
		let form = match words.next() {
			Some("0.0.0.0") => Form::HostsNull,
			Some("127.0.0.1") => Form::HostsLoopback,
			_ => return (Form::Bare, line),
		};
		match (words.next(), words.next()) {
			(Some(domain), None) => (form, domain),
			(Some(domain), Some(comment)) if comment.starts_with('#') => (form, domain),
			_ => (Form::Bare, line),
		}
	}
}

/// a plain rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PlainRule<'a> {
	/// list the rule was loaded from.
	pub list_id: u32,
	/// how the rule was written.
	pub form: Form,
	/// lowercase domain.
	pub domain: &'a str,
}

impl PlainRule<'_> {
	/// rebuilds the rule's source line.
	pub fn raw(&self) -> String {
		let (prefix, suffix) = self.form.affixes();
		format!("{prefix}{}{suffix}", self.domain)
	}

	/// the same rule in the general form. `order` is its position among all rules.
	fn to_special(self, order: u32) -> SpecialRule {
		let domain = self.domain.to_string();
		SpecialRule {
			list_id: self.list_id,
			rule: Rule {
				raw: self.raw(),
				action: Action::Block,
				pattern: if self.form.is_exact() {
					Pattern::Exact(domain)
				} else {
					Pattern::Subdomain(domain)
				},
				mods: None,
			},
			order,
		}
	}
}

/// packs a rule's form and a number into one map value.
///
/// # Panics
///
/// panics if the number exceeds 30 bits.
fn pack(number: u32, form: Form) -> u32 {
	assert!(number < 1 << 30, "too many rules");
	(number << 2) | form as u32
}

/// the number and form in a map value.
fn unpack(value: u32) -> (u32, Form) {
	(value >> 2, Form::ALL[(value & 3) as usize])
}

/// whether a key is for the domain of `base` or one of its subdomains.
fn is_within(key: &[u8], base: &[u8]) -> bool {
	key.strip_prefix(base)
		.is_some_and(|rest| rest.is_empty() || rest[0] == SEPARATOR)
}

// #region storage

/// plain rules of which at most one matches any name.
#[derive(Debug, Default)]
pub struct PlainRules {
	/// index into `lists` and form of each domain's rule.
	domains: DomainMap,
	/// ids of the lists that the rules were loaded from.
	lists: Vec<u32>,
}

impl PlainRules {
	/// number of rules.
	pub fn len(&self) -> usize {
		self.domains.len()
	}

	/// finds the rule matching `name`. its domain is a suffix of `name`.
	pub fn find<'a>(&self, name: &'a str) -> Option<PlainRule<'a>> {
		let mut key = [0; MAX_KEY_LEN + 1];
		let len = key
			.iter_mut()
			.zip(key_bytes(name))
			.map(|(to, from)| *to = from)
			.count();
		let key = &key[..len];
		// a rule for a parent of `name` is the last one up to it, as any between the two would be for
		// other subdomains of that parent and therefore redundant.
		let (len, value) = self.domains.find_prefix(key)?;
		let (list, form) = unpack(value);
		let matches = match key.get(len) {
			None => true,
			Some(&next) => !form.is_exact() && next == SEPARATOR,
		};
		matches.then(|| PlainRule {
			list_id: self.lists[list as usize],
			form,
			domain: &name[name.len() - len..],
		})
	}

	/// bytes retained on the heap.
	pub fn heap_bytes(&self) -> usize {
		self.domains.heap_bytes() + self.lists.capacity() * size_of::<u32>()
	}
}

// #endregion

// #region building

/// longest hostname.
const MAX_KEY_LEN: usize = 253;

/// most rules that are sorted at once.
const RUN_LEN: usize = 32 * 1024;

/// a rule waiting to be sorted.
#[derive(Debug)]
struct Pending {
	/// the first bytes of the key as a number, which decides most comparisons without looking it up.
	prefix: u64,
	/// where the key starts in [`PlainRulesBuilder::pending_keys`].
	start: usize,
	/// length of the key.
	len: u8,
	/// how the rule was written.
	form: Form,
	/// position among all rules.
	order: u32,
}

impl Pending {
	fn key<'a>(&self, keys: &'a [u8]) -> &'a [u8] {
		&keys[self.start..self.start + usize::from(self.len)]
	}
}

/// sorted rules of one list.
#[derive(Debug)]
struct Run {
	/// index into [`PlainRulesBuilder::lists`].
	list: u32,
	/// order and form of each rule. a domain has an entry for every form it was written in.
	domains: DomainMap,
}

/// the next rule of a run. the fields are in the order that rules are merged by: the ones for a
/// domain directly follow each other, starting with the broadest and earliest.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Head {
	key: Vec<u8>,
	is_exact: bool,
	order: u32,
	form: Form,
	/// index of the run.
	run: usize,
}

impl Head {
	/// reads the next rule of a run. `key` must hold the previous one's.
	fn read(reader: &mut Reader<'_>, mut key: Vec<u8>, run: usize) -> Option<Self> {
		let (order, form) = unpack(reader.advance_key(&mut key)?);
		Some(Self {
			key,
			is_exact: form.is_exact(),
			order,
			form,
			run,
		})
	}
}

/// passes the rules of all runs to `each` in order.
fn merge(runs: &[Run], mut each: impl FnMut(&Run, &Head)) {
	let mut readers: Vec<Reader<'_>> = runs.iter().map(|run| run.domains.reader()).collect();
	let mut heads: BinaryHeap<Reverse<Head>> = readers
		.iter_mut()
		.enumerate()
		.filter_map(|(run, reader)| Head::read(reader, Vec::new(), run).map(Reverse))
		.collect();
	while let Some(mut lowest) = heads.peek_mut() {
		let Reverse(head) = &mut *lowest;
		let run = head.run;
		each(&runs[run], head);
		match Head::read(&mut readers[run], std::mem::take(&mut head.key), run) {
			Some(next) => *head = next,
			None => {
				PeekMut::pop(lowest);
			}
		}
	}
}

/// what the rules that are not plain say about a domain.
#[derive(Debug, Default)]
pub struct DomainContext {
	/// whether a special rule is for this domain.
	pub is_special: bool,
	/// whether a rewrite rule is for this domain, which makes it special as well.
	pub is_rewritten: bool,
	/// forms in which a plain rule for this domain is disabled by `$badfilter`.
	pub disabled: Vec<Form>,
}

/// collects plain rules in compressed sorted runs, which are merged at the end.
#[derive(Debug, Default)]
pub struct PlainRulesBuilder {
	/// ids of the lists that the rules were loaded from.
	lists: Vec<u32>,
	runs: Vec<Run>,
	/// rules of the last list that are not in a run yet.
	pending: Vec<Pending>,
	pending_keys: Vec<u8>,
}

impl PlainRulesBuilder {
	/// adds a rule. `order` is its position among all rules, and must be higher than the previous
	/// one's.
	///
	/// # Panics
	///
	/// panics if the domain is longer than 255 bytes, which no valid hostname is.
	pub fn insert(&mut self, order: u32, rule: PlainRule<'_>) {
		if self.pending.len() == RUN_LEN || self.lists.last() != Some(&rule.list_id) {
			self.finish_run();
		}
		if self.lists.last() != Some(&rule.list_id) {
			self.lists.push(rule.list_id);
		}
		let start = self.pending_keys.len();
		self.pending_keys.extend(key_bytes(rule.domain));
		let mut prefix = [0; 8];
		for (to, from) in prefix.iter_mut().zip(&self.pending_keys[start..]) {
			*to = *from;
		}
		self.pending.push(Pending {
			prefix: u64::from_be_bytes(prefix),
			start,
			len: u8::try_from(rule.domain.len()).expect("hostname exceeds 255 bytes"),
			form: rule.form,
			order,
		});
	}

	/// sorts and compresses the pending rules.
	fn finish_run(&mut self) {
		if self.pending.is_empty() {
			return;
		}
		let (keys, pending) = (&self.pending_keys, &mut self.pending);
		// in the order of `Head`.
		pending.sort_unstable_by(|a, b| {
			a.prefix
				.cmp(&b.prefix)
				.then_with(|| a.key(keys).cmp(b.key(keys)))
				.then_with(|| a.form.is_exact().cmp(&b.form.is_exact()))
				.then_with(|| a.order.cmp(&b.order))
		});

		let mut domains = domain_map::Builder::default();
		for rule in pending.iter() {
			domains.push(rule.key(keys), pack(rule.order, rule.form));
		}
		self.runs.push(Run {
			list: u32::try_from(self.lists.len() - 1).expect("too many lists"),
			domains: domains.build(),
		});
		self.pending.clear();
		self.pending_keys.clear();
	}

	/// drops disabled, repeated and redundant rules. ones that compete with others for the same names,
	/// including the rules in `contexts`, can't be in [`PlainRules`] and are returned as special rules.
	/// `contexts` is keyed by [`key_bytes`].
	pub fn build(
		mut self,
		contexts: &HashMap<Vec<u8>, DomainContext>,
	) -> (PlainRules, Vec<SpecialRule>) {
		self.finish_run();
		let Self {
			lists,
			runs,
			pending,
			pending_keys,
		} = self;
		drop((pending, pending_keys));
		let is_rewritten = |key: &[u8]| contexts.get(key).is_some_and(|c| c.is_rewritten);

		let mut contested = Vec::new();
		// merging hardly ever takes more space than the runs do. unused capacity is never touched.
		let data_len = runs.iter().map(|run| run.domains.data_len()).sum();
		let mut domains = domain_map::Builder::with_capacity(data_len);
		let mut previous = Vec::new();
		let mut previous_is_exact = false;
		// key lengths of the rules matching `previous` and its subdomains, broadest first.
		let mut covers: Vec<usize> = Vec::new();
		merge(&runs, |run, head| {
			let key = &head.key;
			let context = contexts.get(key);
			let is_disabled = context.is_some_and(|c| c.disabled.contains(&head.form));
			let is_repeated = previous == *key && previous_is_exact == head.is_exact;
			if is_disabled || is_repeated {
				return;
			}
			while covers
				.pop_if(|len| !is_within(key, &previous[..*len]))
				.is_some()
			{}
			previous.clone_from(key);
			previous_is_exact = head.is_exact;

			// a rewrite on the way to a broader rule would win over that one, but lose to this one.
			let is_redundant = covers.last().is_some_and(|&cover| {
				contexts.is_empty()
					|| !(cover..=key.len())
						.map(|len| &key[..len])
						.any(|base| is_within(key, base) && is_rewritten(base))
			});
			if is_redundant {
				return;
			}
			let is_contested = !covers.is_empty() || context.is_some_and(|c| c.is_special);
			if is_contested {
				let rule = PlainRule {
					list_id: lists[run.list as usize],
					form: head.form,
					domain: &key_domain(key),
				};
				contested.push(rule.to_special(head.order));
			} else {
				domains.push(key, pack(run.list, head.form));
			}
			if !head.is_exact {
				covers.push(key.len());
			}
		});
		let domains = domains.build();
		(PlainRules { domains, lists }, contested)
	}
}

// #endregion
