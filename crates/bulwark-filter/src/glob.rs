//! AdBlock wildcard matching on hostnames.

/// where the start of a pattern is pinned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
	/// `||`: the start of the hostname or of any label.
	Label,
	/// `|`: the start of the hostname.
	Hostname,
	/// not pinned.
	Anywhere,
}

/// where a pattern is pinned to the hostname.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Anchors {
	/// where matches may start.
	pub start: Start,
	/// `^` or `|` suffix: whether matches must reach the end of the hostname.
	pub end: bool,
}

/// a wildcard pattern, where `*` matches any text and `^` a separator or the end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Glob {
	body: Box<str>,
	anchors: Anchors,
}

impl Glob {
	/// creates a pattern from its lowercase body, without anchors.
	pub fn new(body: &str, anchors: Anchors) -> Self {
		Self {
			body: body.into(),
			anchors,
		}
	}

	/// the pattern without its anchors.
	pub fn body(&self) -> &str {
		&self.body
	}

	/// where the pattern is pinned.
	pub fn anchors(&self) -> Anchors {
		self.anchors
	}

	/// whether the pattern matches a lowercase hostname.
	pub fn matches(&self, host: &str) -> bool {
		let host = host.as_bytes();
		match self.anchors.start {
			Start::Hostname => self.matches_from(host, None),
			// an implicit leading `*`.
			Start::Anywhere => self.matches_from(host, Some((0, 0))),
			Start::Label => {
				let labels = host.iter().enumerate().filter(|(_, &b)| b == b'.');
				std::iter::once(0)
					.chain(labels.map(|(i, _)| i + 1))
					.any(|i| self.matches_from(&host[i..], None))
			}
		}
	}

	/// matches from the start of `host`, retrying from `star`: the pattern and host positions after
	/// the latest `*`. only the latest needs retrying, since earlier ones already matched the
	/// shortest text.
	fn matches_from(&self, host: &[u8], mut star: Option<(usize, usize)>) -> bool {
		let body = self.body.as_bytes();
		let (mut p, mut h) = (0, 0);
		loop {
			let matched = match (body.get(p), host.get(h)) {
				(None, None) => return true,
				(None, Some(_)) if !self.anchors.end => return true,
				(None, Some(_)) => false,
				(Some(b'*'), _) => {
					p += 1;
					star = Some((p, h));
					continue;
				}
				(Some(b'^'), None) => {
					p += 1;
					continue;
				}
				(Some(b'^'), Some(&c)) => !(c.is_ascii_alphanumeric() || b"._-".contains(&c)),
				(Some(_), None) => return false,
				(Some(a), Some(b)) => a == b,
			};
			if matched {
				p += 1;
				h += 1;
			} else {
				let Some((after, from)) = star else {
					return false;
				};
				star = Some((after, from + 1));
				(p, h) = (after, from + 1);
			}
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn glob(body: &str, start: Start, end: bool) -> Glob {
		Glob::new(body, Anchors { start, end })
	}

	#[test]
	fn anchors() {
		let label = glob("ads*.net", Start::Label, true);
		assert!(label.matches("ads.net"));
		assert!(label.matches("x.ads1.net"));
		assert!(!label.matches("xads.net"), "must start at a label");
		assert!(!label.matches("ads.net.org"), "must reach the end");

		let hostname = glob("ads*", Start::Hostname, false);
		assert!(hostname.matches("ads.example.net"));
		assert!(!hostname.matches("x.ads.example.net"));

		let anywhere = glob("track*.io", Start::Anywhere, false);
		assert!(anywhere.matches("x.mytracker.io.example"));
		assert!(!anywhere.matches("tracker.example"));
	}

	#[test]
	fn backtracks_past_partial_matches() {
		let glob = glob("a*bc", Start::Hostname, true);
		assert!(glob.matches("abbc"));
		assert!(glob.matches("abcbc"));
		assert!(!glob.matches("abcb"));
	}

	#[test]
	fn separator_only_matches_at_the_end_of_a_hostname() {
		let glob = glob("ads^*", Start::Hostname, false);
		assert!(glob.matches("ads"));
		assert!(!glob.matches("ads.example"));
	}
}
