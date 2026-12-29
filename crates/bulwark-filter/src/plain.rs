//! compact storage for plain domain blocks, which make up nearly all of a typical blocklist.

use std::collections::HashSet;

use hashbrown::hash_table::Entry;
use hashbrown::HashTable;

/// how a plain rule was written, which decides both its meaning and its source line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

/// a stored plain rule.
#[derive(Debug, Clone, Copy)]
pub struct PlainRule<'a> {
	/// list the rule was loaded from.
	pub list_id: u16,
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
}

/// bytes preceding each domain in the arena: list id, form, and domain length.
const HEADER: usize = 4;

/// plain rules packed into one arena and found by domain hash. rules are identified by their arena
/// offset, which grows in insertion order.
#[derive(Debug, Default)]
pub struct PlainRules {
	/// `HEADER` bytes and the domain, for each rule.
	arena: Vec<u8>,
	/// arena offsets keyed by domain.
	table: HashTable<u32>,
	hasher: ahash::RandomState,
}

fn form_at(arena: &[u8], offset: u32) -> Form {
	Form::ALL[usize::from(arena[offset as usize + 2])]
}

fn domain_at(arena: &[u8], offset: u32) -> &[u8] {
	let at = offset as usize;
	let start = at + HEADER;
	&arena[start..start + usize::from(arena[at + 3])]
}

/// offsets of the earliest rules written for a domain.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Found {
	/// rule matching only the domain itself.
	pub exact: Option<u32>,
	/// rule that also matches the domain's subdomains.
	pub subdomain: Option<u32>,
}

impl PlainRules {
	/// number of rules.
	pub fn len(&self) -> usize {
		self.table.len()
	}

	/// the offset the next inserted rule will get.
	///
	/// # Panics
	///
	/// panics once the rules exceed 4 GiB.
	pub fn next_offset(&self) -> u32 {
		u32::try_from(self.arena.len()).expect("plain rules exceed 4 GiB")
	}

	/// the rule at an offset returned by [`find`](Self::find).
	pub fn get(&self, offset: u32) -> PlainRule<'_> {
		let at = offset as usize;
		PlainRule {
			list_id: u16::from_le_bytes([self.arena[at], self.arena[at + 1]]),
			form: form_at(&self.arena, offset),
			domain: std::str::from_utf8(domain_at(&self.arena, offset))
				.expect("domains are stored from strings"),
		}
	}

	/// adds a rule unless the same one was already added.
	///
	/// # Panics
	///
	/// panics if the domain is longer than 255 bytes, which no valid hostname is, or once the rules
	/// exceed 4 GiB.
	pub fn insert(&mut self, rule: PlainRule<'_>) {
		let len = u8::try_from(rule.domain.len()).expect("hostname exceeds 255 bytes");
		let offset = self.next_offset();
		let (arena, hasher) = (&mut self.arena, &self.hasher);
		let domain = rule.domain.as_bytes();
		let entry = self.table.entry(
			hasher.hash_one(domain),
			|&at| form_at(arena, at) == rule.form && domain_at(arena, at) == domain,
			|&at| hasher.hash_one(domain_at(arena, at)),
		);
		if let Entry::Vacant(slot) = entry {
			slot.insert(offset);
			arena.extend_from_slice(&rule.list_id.to_le_bytes());
			arena.extend_from_slice(&[rule.form as u8, len]);
			arena.extend_from_slice(domain);
		}
	}

	/// removes the rule written as `form` for `domain`.
	pub fn remove(&mut self, form: Form, domain: &str) {
		let (arena, domain) = (&self.arena, domain.as_bytes());
		let found = self.table.find_entry(self.hasher.hash_one(domain), |&at| {
			form_at(arena, at) == form && domain_at(arena, at) == domain
		});
		if let Ok(entry) = found {
			entry.remove();
		}
	}

	/// finds the earliest rules written for `domain`.
	pub fn find(&self, domain: &str) -> Found {
		let domain = domain.as_bytes();
		let mut found = Found::default();
		for &at in self.table.iter_hash(self.hasher.hash_one(domain)) {
			if domain_at(&self.arena, at) != domain {
				continue;
			}
			let earliest = if form_at(&self.arena, at).is_exact() {
				&mut found.exact
			} else {
				&mut found.subdomain
			};
			*earliest = Some(earliest.map_or(at, |other| other.min(at)));
		}
		found
	}

	/// whether another rule blocks everything that `rule` does, with no domain in `rewritten` on the
	/// way to it. a rewrite there would lose to `rule`, but win over the broader one.
	fn is_redundant(&self, rule: PlainRule<'_>, rewritten: &HashSet<String>) -> bool {
		for domain in std::iter::once(rule.domain).chain(parents(rule.domain)) {
			if rewritten.contains(domain) {
				return false;
			}
			let is_broader = rule.form.is_exact() || domain != rule.domain;
			if is_broader && self.find(domain).subdomain.is_some() {
				return true;
			}
		}
		false
	}

	/// drops removed and redundant rules from the storage, passing each kept rule's old and new offset
	/// to `moved` in order. `rewritten` holds the domains that have a rewrite rule.
	pub fn compact(self, rewritten: &HashSet<String>, mut moved: impl FnMut(u32, u32)) -> Self {
		let mut kept: Vec<u32> = self
			.table
			.iter()
			.copied()
			.filter(|&at| !self.is_redundant(self.get(at), rewritten))
			.collect();
		kept.sort_unstable();

		// this is when a build needs the most memory, so nothing is held twice.
		let Self {
			mut arena,
			table,
			hasher,
		} = self;
		drop(table);
		let mut table = HashTable::with_capacity(kept.len());
		let mut end = 0;
		for from in kept {
			let to = u32::try_from(end).expect("rules only move towards the start");
			let start = from as usize;
			let size = HEADER + domain_at(&arena, from).len();
			arena.copy_within(start..start + size, end);
			end += size;
			moved(from, to);
			table.insert_unique(hasher.hash_one(domain_at(&arena, to)), to, |&at| {
				hasher.hash_one(domain_at(&arena, at))
			});
		}
		arena.truncate(end);
		arena.shrink_to_fit();
		Self {
			arena,
			table,
			hasher,
		}
	}

	/// bytes retained on the heap.
	pub fn heap_bytes(&self) -> usize {
		self.arena.capacity() + self.table.allocation_size()
	}
}

/// the parent domains of `domain`, nearest first.
pub fn parents(domain: &str) -> impl Iterator<Item = &str> {
	std::iter::successors(Some(domain), |d| d.split_once('.').map(|(_, rest)| rest)).skip(1)
}
