//! compact sorted map from domains to numbers.
//!
//! domains are compared from their last byte to their first, so that the ones sharing a parent are
//! neighbours, and each is stored as only what differs from the one before it.

use std::cmp::Ordering;

/// entries per block. each block starts with a whole domain that lookups can jump to, so shorter
/// blocks are faster to search and longer ones are smaller.
const BLOCK_LEN: usize = 16;

/// set on the last byte of a stored domain, which is ASCII.
const END: u8 = 0x80;

/// what separates labels in a key.
pub const SEPARATOR: u8 = b'-';

/// a domain's bytes in the order they are compared: from last to first, with `.` below every other
/// byte of a hostname, so that a domain's subdomains directly follow it.
pub fn key_bytes(domain: &str) -> impl Iterator<Item = u8> + '_ {
	domain.bytes().rev().map(swap_separator)
}

/// the domain that a key was made from.
pub fn key_domain(key: &[u8]) -> String {
	key.iter()
		.rev()
		.map(|&byte| char::from(swap_separator(byte)))
		.collect()
}

/// exchanges `.` with `-`, the only byte of a hostname below it.
fn swap_separator(byte: u8) -> u8 {
	match byte {
		b'.' => SEPARATOR,
		SEPARATOR => b'.',
		_ => byte,
	}
}

/// a sorted map from domain keys to numbers.
#[derive(Debug, Default)]
pub struct DomainMap {
	/// for each entry, the number of leading bytes it shares with the previous key, the remaining
	/// bytes ending in one with [`END`], and the value as a LEB128 number.
	data: Vec<u8>,
	/// offsets of every [`BLOCK_LEN`]th entry, which shares no bytes.
	blocks: Vec<u32>,
	len: usize,
}

impl DomainMap {
	/// number of entries.
	pub fn len(&self) -> usize {
		self.len
	}

	/// bytes used by the entries.
	pub fn data_len(&self) -> usize {
		self.data.len()
	}

	/// bytes retained on the heap.
	pub fn heap_bytes(&self) -> usize {
		self.data.capacity() + self.blocks.capacity() * size_of::<u32>()
	}

	/// finds the longest key in the map that `key` starts with, returning its length and value. it
	/// may be missed if the map has other keys that start with it.
	pub fn find_prefix(&self, key: &[u8]) -> Option<(usize, u32)> {
		let after = self.blocks.partition_point(|&start| {
			let (_, order) = compare(&self.data[start as usize + 1..], key);
			order != Ordering::Greater
		});
		let start = self.blocks[after.checked_sub(1)?] as usize;

		let mut found = None;
		// leading bytes that the current entry has in common with `key`.
		let mut matched = 0;
		let mut rest = &self.data[start..];
		for _ in 0..BLOCK_LEN {
			let Some((&shared, suffix)) = rest.split_first() else {
				break;
			};
			let shared = usize::from(shared);
			// the previous entry is below `key`. one that differs from it earlier than `key` does is
			// above `key`, and one that differs later is still below.
			if shared < matched {
				break;
			}
			let is_prefix = if shared == matched {
				let (equal, order) = compare(suffix, &key[matched..]);
				if order == Ordering::Greater {
					break;
				}
				matched += equal;
				order == Ordering::Equal
			} else {
				false
			};
			let (value, next) = read_value(skip_suffix(suffix));
			if is_prefix {
				found = Some((matched, value));
			}
			rest = next;
		}
		found
	}

	/// reads the entries in order.
	pub fn reader(&self) -> Reader<'_> {
		Reader { rest: &self.data }
	}
}

/// compares a stored suffix with the rest of a key, returning how many bytes are equal. a suffix that
/// the rest starts with is `Equal`.
fn compare(suffix: &[u8], rest: &[u8]) -> (usize, Ordering) {
	for (i, &byte) in suffix.iter().enumerate() {
		match rest.get(i).map(|other| (byte & !END).cmp(other)) {
			Some(Ordering::Equal) if byte & END != 0 => return (i + 1, Ordering::Equal),
			Some(Ordering::Equal) => {}
			Some(order) => return (i, order),
			None => return (i, Ordering::Greater),
		}
	}
	unreachable!("stored suffixes have an end")
}

fn skip_suffix(data: &[u8]) -> &[u8] {
	let last = data.iter().position(|byte| byte & END != 0);
	&data[last.expect("stored suffixes have an end") + 1..]
}

fn read_value(data: &[u8]) -> (u32, &[u8]) {
	let mut value = 0;
	for (i, &byte) in data.iter().enumerate() {
		value |= u32::from(byte & 0x7f) << (7 * i);
		if byte & 0x80 == 0 {
			return (value, &data[i + 1..]);
		}
	}
	unreachable!("stored values have an end")
}

/// reads the entries of a [`DomainMap`] in order.
#[derive(Debug)]
pub struct Reader<'a> {
	rest: &'a [u8],
}

impl Reader<'_> {
	/// turns `key`, which must hold the previous entry's key, into the next one's and returns its
	/// value.
	pub fn advance_key(&mut self, key: &mut Vec<u8>) -> Option<u32> {
		let (&shared, suffix) = self.rest.split_first()?;
		let rest = skip_suffix(suffix);
		key.truncate(shared.into());
		key.extend(suffix[..suffix.len() - rest.len()].iter().map(|b| b & !END));
		let (value, rest) = read_value(rest);
		self.rest = rest;
		Some(value)
	}
}

/// builds a [`DomainMap`] from sorted entries.
#[derive(Debug, Default)]
pub struct Builder {
	map: DomainMap,
	previous: Vec<u8>,
}

impl Builder {
	/// creates a builder with room for `data_len` bytes of entries.
	pub fn with_capacity(data_len: usize) -> Self {
		Self {
			map: DomainMap {
				data: Vec::with_capacity(data_len),
				..DomainMap::default()
			},
			previous: Vec::new(),
		}
	}

	/// appends an entry. `key` must be the [`key_bytes`] of a hostname and not sort before the
	/// previous one.
	///
	/// # Panics
	///
	/// panics if `key` is empty or longer than 255 bytes, which no valid hostname is, or once the
	/// entries exceed 4 GiB.
	pub fn push(&mut self, key: &[u8], value: u32) {
		let data = &mut self.map.data;
		let shared = if self.map.len.is_multiple_of(BLOCK_LEN) {
			let start = u32::try_from(data.len()).expect("domains exceed 4 GiB");
			self.map.blocks.push(start);
			0
		} else {
			let equal = key.iter().zip(&self.previous).take_while(|(a, b)| a == b);
			// something must be left to carry the end mark.
			equal.count().min(key.len() - 1)
		};
		data.push(u8::try_from(shared).expect("hostname exceeds 255 bytes"));
		data.extend_from_slice(&key[shared..key.len() - 1]);
		data.push(key[key.len() - 1] | END);

		let mut value = value;
		while value >= 0x80 {
			data.push(value.to_le_bytes()[0] | 0x80);
			value >>= 7;
		}
		data.push(value.to_le_bytes()[0]);

		self.map.len += 1;
		self.previous.clear();
		self.previous.extend_from_slice(key);
	}

	/// the finished map.
	pub fn build(mut self) -> DomainMap {
		self.map.data.shrink_to_fit();
		self.map.blocks.shrink_to_fit();
		self.map
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn key(domain: &str) -> Vec<u8> {
		key_bytes(domain).collect()
	}

	/// a map from `names` to distinct values up to `u32::MAX`, and its sorted entries.
	fn map_of(names: impl Iterator<Item = String>) -> (DomainMap, Vec<(Vec<u8>, u32)>) {
		let mut keys: Vec<Vec<u8>> = names.map(|name| key(&name)).collect();
		keys.sort_unstable();
		let entries: Vec<(Vec<u8>, u32)> = keys
			.into_iter()
			.zip((0..).map(|i: u32| u32::MAX >> (i % 32) ^ (i / 32)))
			.collect();
		let mut builder = Builder::default();
		for (key, value) in &entries {
			builder.push(key, *value);
		}
		(builder.build(), entries)
	}

	#[test]
	fn entries_are_read_and_found() {
		// around one and several whole blocks.
		for len in [0, 1, 15, 16, 17, 32, 1000] {
			let (map, entries) = map_of((0..len).map(|i| format!("a{i}.b-{}.test", i % 7)));
			assert_eq!(map.len(), len);

			let mut reader = map.reader();
			let mut current = Vec::new();
			for (key, value) in &entries {
				assert_eq!(reader.advance_key(&mut current), Some(*value));
				assert_eq!(&current, key);
				assert_eq!(map.find_prefix(key), Some((key.len(), *value)));
			}
			assert_eq!(reader.advance_key(&mut current), None);
			assert_eq!(map.find_prefix(&key("a.b-0.test")), None);
		}
	}

	#[test]
	fn equal_keys_are_kept_apart() {
		let (map, entries) = map_of((0..40).map(|i| format!("a{}.test", i / 4)));
		let mut reader = map.reader();
		let mut current = Vec::new();
		for (key, value) in &entries {
			assert_eq!(reader.advance_key(&mut current), Some(*value));
			assert_eq!(&current, key);
		}
	}

	#[test]
	fn subdomains_directly_follow_their_parent() {
		let mut names = [
			"a-b.test", "a.test", "0.a.test", "-a.test", "aa.test", "test",
		];
		names.sort_unstable_by_key(|name| key(name));
		assert_eq!(
			names,
			["test", "a.test", "0.a.test", "-a.test", "aa.test", "a-b.test"]
		);
		assert!(names.iter().all(|name| key_domain(&key(name)) == *name));
	}
}
