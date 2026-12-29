//! tokenization for wildcard reverse indexing.

use crate::glob::{Glob, Start};

/// minimum token length. must be identical for pattern and query tokenization.
const MIN_TOKEN_LEN: usize = 3;

#[inline]
fn is_token_char(b: u8) -> bool {
	b.is_ascii_alphanumeric()
}

/// FNV-1a 32-bit hash of a byte slice (case-insensitive on ASCII).
fn fast_hash(s: &[u8]) -> u32 {
	let mut h: u32 = 0x811c_9dc5;
	for &b in s {
		h ^= u32::from(b.to_ascii_lowercase());
		h = h.wrapping_mul(0x0100_0193);
	}
	h
}

/// streams query-name token hashes without allocating or deduplicating.
#[inline]
pub fn for_each_query_token(name: &str, mut f: impl FnMut(u32)) {
	let bytes = name.as_bytes();
	let mut start = None;
	for (i, &b) in bytes.iter().enumerate() {
		if is_token_char(b) {
			if start.is_none() {
				start = Some(i);
			}
		} else if let Some(s) = start.take() {
			if i - s >= MIN_TOKEN_LEN {
				f(fast_hash(&bytes[s..i]));
			}
		}
	}
	if let Some(s) = start {
		if bytes.len() - s >= MIN_TOKEN_LEN {
			f(fast_hash(&bytes[s..]));
		}
	}
}

/// returns hashes of the tokens that every name matching a pattern contains: those that neither a `*`
/// nor an unpinned edge can extend.
pub fn tokenize_pattern_safe(glob: &Glob) -> Vec<u32> {
	let bytes = glob.body().as_bytes();
	let anchors = glob.anchors();
	let start_pinned = anchors.start != Start::Anywhere;
	let mut tokens = Vec::new();
	let mut i = 0;
	let len = bytes.len();
	while i < len {
		if !is_token_char(bytes[i]) {
			i += 1;
			continue;
		}
		let start = i;
		while i < len && is_token_char(bytes[i]) {
			i += 1;
		}
		let left_ok = match start.checked_sub(1) {
			Some(before) => bytes[before] != b'*',
			None => start_pinned,
		};
		let right_ok = match bytes.get(i) {
			Some(after) => *after != b'*',
			None => anchors.end,
		};
		if left_ok && right_ok && (i - start) >= MIN_TOKEN_LEN {
			tokens.push(fast_hash(&bytes[start..i]));
		}
	}
	tokens.sort_unstable();
	tokens.dedup();
	tokens
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::glob::Anchors;

	fn tokenize_query(name: &str) -> Vec<u32> {
		let mut tokens = Vec::new();
		for_each_query_token(name, |t| tokens.push(t));
		tokens
	}

	#[test]
	fn query_tokens() {
		let t = tokenize_query("ad.doubleclick.net");
		assert!(t.contains(&fast_hash(b"doubleclick")));
		assert!(t.contains(&fast_hash(b"net")));
		assert!(!t.contains(&fast_hash(b"ad")));
	}

	fn pattern_tokens(body: &str, start: Start, end: bool) -> Vec<u32> {
		tokenize_pattern_safe(&Glob::new(body, Anchors { start, end }))
	}

	#[test]
	fn unpinned_edges_excluded() {
		let doubleclick = fast_hash(b"doubleclick");
		let t = pattern_tokens("*.doubleclick.net", Start::Anywhere, false);
		assert_eq!(t, vec![doubleclick]);
		let t = pattern_tokens("*.doubleclick.net", Start::Label, true);
		assert_eq!(t.len(), 2, "a pinned end completes the last token");
		let t = pattern_tokens("tracker.*", Start::Anywhere, false);
		assert!(t.is_empty());
		let t = pattern_tokens("tracker.*", Start::Label, false);
		assert_eq!(t, vec![fast_hash(b"tracker")]);
	}

	#[test]
	fn star_adjacent_excluded() {
		assert!(pattern_tokens("*track*", Start::Label, true).is_empty());
	}

	#[test]
	fn case_insensitive() {
		assert_eq!(tokenize_query("EXAMPLE.com"), tokenize_query("example.COM"));
	}
}
