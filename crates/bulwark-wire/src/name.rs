//! domain names.

/// longest encoded name.
const MAX_NAME_LEN: usize = 255;

/// most compression pointers followed for a name, which is one for each label it may have. longer chains
/// only serve to waste time.
const MAX_POINTERS: usize = 127;

/// returns the offset after a name without following compression pointers.
pub(crate) fn skip(buf: &[u8], mut pos: usize) -> Option<usize> {
	loop {
		let b = *buf.get(pos)?;
		match b & 0xC0 {
			0x00 if b == 0 => return Some(pos + 1),
			0x00 => pos += 1 + usize::from(b),
			0xC0 => return (pos + 2 <= buf.len()).then_some(pos + 2),
			_ => return None,
		}
	}
}

/// returns the offset after a valid name that must not be compressed.
pub(crate) fn skip_uncompressed(buf: &[u8], start: usize) -> Option<usize> {
	let mut pos = start;
	loop {
		match *buf.get(pos)? {
			0 => return Some(pos + 1).filter(|end| end - start <= MAX_NAME_LEN),
			len @ 1..=63 => pos += 1 + usize::from(len),
			_ => return None,
		}
	}
}

/// iterates over a name's labels, following compression pointers. yields `None` and stops if the name
/// is malformed.
fn labels(buf: &[u8], start: usize) -> impl Iterator<Item = Option<&[u8]>> {
	let mut next = Some(start);
	let mut encoded_len = 1;
	let mut pointers = 0;
	std::iter::from_fn(move || {
		let mut pos = next.take()?;
		loop {
			let Some(&b) = buf.get(pos) else {
				return Some(None);
			};
			match b & 0xC0 {
				0x00 if b == 0 => return None,
				0x00 => {
					let end = pos + 1 + usize::from(b);
					encoded_len += 1 + usize::from(b);
					let label = buf.get(pos + 1..end);
					if label.is_none() || encoded_len > MAX_NAME_LEN {
						return Some(None);
					}
					next = Some(end);
					return Some(label);
				}
				0xC0 => {
					let low = buf.get(pos + 1).copied().unwrap_or_default();
					let target = usize::from(u16::from_be_bytes([b & 0x3F, low]));
					// pointers may only lead backwards, which also rules out loops.
					pointers += 1;
					if target >= pos || pointers > MAX_POINTERS {
						return Some(None);
					}
					pos = target;
				}
				_ => return Some(None),
			}
		}
	})
}

/// reads a name as text without the trailing dot, escaping unusual bytes as in zone files. the root is
/// an empty string. returns `None` if the name is malformed.
pub fn to_text(buf: &[u8], pos: usize) -> Option<String> {
	let mut text = String::new();
	for label in labels(buf, pos) {
		if !text.is_empty() {
			text.push('.');
		}
		for &b in label? {
			match b {
				b'.' | b'\\' => {
					text.push('\\');
					text.push(char::from(b));
				}
				0x21..=0x7E => text.push(char::from(b)),
				_ => text.push_str(&format!("\\{b:03}")),
			}
		}
	}
	Some(text)
}

/// copies a name without compression. returns `None` if the name is malformed.
pub fn expand(buf: &[u8], pos: usize) -> Option<Vec<u8>> {
	let mut name = Vec::new();
	for label in labels(buf, pos) {
		let label = label?;
		name.push(u8::try_from(label.len()).ok()?);
		name.extend_from_slice(label);
	}
	name.push(0);
	Some(name)
}

/// encodes an unescaped ASCII name, with or without a trailing dot. returns `None` if it is not valid.
pub fn encode(text: &str) -> Option<Vec<u8>> {
	let text = text.strip_suffix('.').unwrap_or(text);
	if !text.is_ascii() {
		return None;
	}
	let mut name = Vec::with_capacity(text.len() + 2);
	for label in text.split('.').filter(|_| !text.is_empty()) {
		let len = u8::try_from(label.len()).ok()?;
		if !(1..64).contains(&len) {
			return None;
		}
		name.push(len);
		name.extend_from_slice(label.as_bytes());
	}
	name.push(0);
	(name.len() <= MAX_NAME_LEN).then_some(name)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn text_round_trips() {
		for text in ["example.com", "a", "", "_dmarc.x-y.test"] {
			let encoded = encode(text).unwrap();
			assert_eq!(to_text(&encoded, 0).as_deref(), Some(text));
		}
		assert_eq!(encode("a.b."), encode("a.b"));
	}

	#[test]
	fn rejects_invalid_text() {
		assert!(encode("a..b").is_none());
		assert!(encode("bücher.example").is_none());
		assert!(encode(&"a".repeat(64)).is_none());
		assert!(encode(&"abc.".repeat(64)).is_none());
	}

	#[test]
	fn follows_pointers_backwards_only() {
		let mut buf = encode("example.com").unwrap();
		let start = buf.len();
		buf.extend([3, b'w', b'w', b'w', 0xC0, 0]);
		assert_eq!(to_text(&buf, start).as_deref(), Some("www.example.com"));
		assert_eq!(expand(&buf, start), encode("www.example.com"));

		assert!(to_text(&[0xC0, 0], 0).is_none(), "points at itself");
		assert!(to_text(&[0xC0, 2, 0], 0).is_none(), "points forwards");
		assert!(to_text(&[1, b'a', 0xC0, 0], 2).is_none(), "loops");
	}

	#[test]
	fn long_pointer_chains_are_rejected() {
		let chain = |len: u8| {
			// the first pointer leads to the root, and each other one to the one before it.
			let pointers = (0..len).flat_map(|i| [0xC0, (2 * i).saturating_sub(1)]);
			let buf: Vec<u8> = std::iter::once(0).chain(pointers).collect();
			to_text(&buf, buf.len() - 2)
		};
		assert_eq!(chain(127).as_deref(), Some(""));
		assert_eq!(chain(128), None);
	}

	#[test]
	fn escapes_unusual_bytes() {
		let buf = [4, b'a', b'.', b' ', 0xFF, 0];
		assert_eq!(to_text(&buf, 0).as_deref(), Some("a\\.\\032\\255"));
	}
}
