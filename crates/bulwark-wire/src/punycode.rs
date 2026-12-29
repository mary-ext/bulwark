//! ASCII form of internationalized names.

/// first character that needs encoding.
const FIRST_ENCODED: u32 = 0x80;

/// parameters of the encoding (RFC 3492 §5).
const BASE: u32 = 36;
const T_MIN: u32 = 1;
const T_MAX: u32 = 26;
const SKEW: u32 = 38;
const DAMP: u32 = 700;
const INITIAL_BIAS: u32 = 72;

/// converts a name in text form to lowercase ASCII, encoding the labels that contain other characters.
/// returns `None` if a label is far too long.
///
/// characters with several representations, such as an accented letter written as two characters, are
/// not normalized.
pub fn to_ascii(name: &str) -> Option<String> {
	let name = name.to_lowercase();
	if name.is_ascii() {
		return Some(name);
	}
	// the ideographic full stop separates labels as well.
	let labels: Option<Vec<String>> = name.split(['.', '。']).map(label_to_ascii).collect();
	Some(labels?.join("."))
}

fn label_to_ascii(label: &str) -> Option<String> {
	if label.is_ascii() {
		return Some(label.into());
	}
	Some(format!("xn--{}", encode(label)?))
}

/// encodes a string as in RFC 3492 §6.3: its ASCII characters, then the positions and values of the
/// others in order of their value.
fn encode(input: &str) -> Option<String> {
	let mut output: String = input.chars().filter(char::is_ascii).collect();
	let ascii_len = u32::try_from(output.len()).ok()?;
	if ascii_len > 0 {
		output.push('-');
	}
	let mut next = FIRST_ENCODED;
	let mut delta: u32 = 0;
	let mut bias = INITIAL_BIAS;
	let mut handled = ascii_len;
	while let Some(lowest) = input.chars().map(u32::from).filter(|c| *c >= next).min() {
		delta = delta.checked_add((lowest - next).checked_mul(handled + 1)?)?;
		next = lowest;
		for c in input.chars().map(u32::from) {
			if c < next {
				delta = delta.checked_add(1)?;
			}
			if c == next {
				push_number(&mut output, delta, bias);
				bias = adapt(delta, handled + 1, handled == ascii_len);
				delta = 0;
				handled += 1;
			}
		}
		delta = delta.checked_add(1)?;
		next += 1;
	}
	Some(output)
}

/// appends a number with variable-length digits.
fn push_number(output: &mut String, mut number: u32, bias: u32) {
	let mut k = BASE;
	loop {
		let threshold = k.saturating_sub(bias).clamp(T_MIN, T_MAX);
		if number < threshold {
			break;
		}
		output.push(digit(threshold + (number - threshold) % (BASE - threshold)));
		number = (number - threshold) / (BASE - threshold);
		k += BASE;
	}
	output.push(digit(number));
}

fn digit(value: u32) -> char {
	char::from_digit((value + 10) % BASE, BASE).expect("less than the base")
}

/// adjusts the expected size of the next number.
fn adapt(delta: u32, handled: u32, is_first: bool) -> u32 {
	let mut delta = if is_first { delta / DAMP } else { delta / 2 };
	delta += delta / handled;
	let mut k = 0;
	while delta > (BASE - T_MIN) * T_MAX / 2 {
		delta /= BASE - T_MIN;
		k += BASE;
	}
	k + (BASE - T_MIN + 1) * delta / (delta + SKEW)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn encodes_known_names() {
		for (name, expected) in [
			("Example.COM", "example.com"),
			("", ""),
			("bücher.example", "xn--bcher-kva.example"),
			("WWW.MÜNCHEN.de", "www.xn--mnchen-3ya.de"),
			("faß.de", "xn--fa-hia.de"),
			("例え。テスト", "xn--r8jz45g.xn--zckzah"),
			("пример.испытание", "xn--e1afmkfd.xn--80akhbyknj4f"),
			("💩.la", "xn--ls8h.la"),
			// from RFC 3492 §7.1.
			("他们为什么不说中文", "xn--ihqwcrb4cv8a8dqg056pqjye"),
			("3年b組金八先生", "xn--3b-ww4c5e180e575a65lsy2b"),
			(
				"安室奈美恵-with-super-monkeys",
				"xn---with-super-monkeys-pc58ag80a8qai00g7n9n",
			),
			("ليهمابتكلموشعربي؟", "xn--egbpdaj6bu4bxfgehfvwxn"),
		] {
			assert_eq!(to_ascii(name).as_deref(), Some(expected), "{name}");
		}
	}

	#[test]
	fn rejects_absurd_labels() {
		let label = format!("{}\u{10FFFF}", "é".repeat(10_000));
		assert_eq!(to_ascii(&label), None);
	}
}
