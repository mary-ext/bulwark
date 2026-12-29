//! query log types and writer channel.

use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use arc_swap::ArcSwapOption;
use bulwark_wire::response::Response;
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::RecordType;
use serde::{Deserialize, Serialize};

/// query outcome and associated data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum QueryAction {
	/// resolved via an upstream.
	Forwarded {
		/// display name of the answering upstream.
		upstream: String,
	},
	/// served from cache.
	Cached,
	/// blocked by a filtering rule.
	Blocked {
		/// source line of the matching rule.
		rule: String,
		/// filter list the rule came from.
		list_id: u32,
	},
	/// rewritten by a rule (`$dnsrewrite` / hosts IP).
	Rewritten {
		/// source line of the matching rule.
		rule: String,
		/// filter list the rule came from.
		list_id: u32,
	},
	/// an error response (e.g. SERVFAIL) was returned.
	Error,
}

/// one logged query.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryLogEntry {
	/// row id assigned by the store; 0 until stored.
	pub id: u64,
	/// Unix epoch milliseconds.
	pub time_ms: i64,
	/// source address, or empty when anonymized.
	pub client_ip: String,
	/// queried name in its wire case.
	pub question: String,
	/// record type label.
	pub qtype: Cow<'static, str>,
	/// outcome, flattened under the `action` discriminator.
	#[serde(flatten)]
	pub action: QueryAction,
	/// whether an `@@` exception matched.
	pub allowlisted: bool,
	/// response code label.
	pub rcode: Cow<'static, str>,
	/// short answer summaries, such as `A 1.2.3.4`.
	pub answers: Vec<String>,
	/// whole-query processing time in milliseconds.
	pub elapsed_ms: f64,
}

impl QueryLogEntry {
	/// creates an entry for the caller to fill.
	pub fn empty() -> Self {
		Self {
			id: 0,
			time_ms: 0,
			client_ip: String::new(),
			question: String::new(),
			qtype: Cow::Borrowed(""),
			action: QueryAction::Cached,
			allowlisted: false,
			rcode: Cow::Borrowed(""),
			answers: Vec::new(),
			elapsed_ms: 0.0,
		}
	}

	/// whether the query was blocked.
	pub fn is_blocked(&self) -> bool {
		matches!(self.action, QueryAction::Blocked { .. })
	}

	/// the rule text that matched, if the query was blocked or rewritten.
	pub fn rule(&self) -> Option<&str> {
		match &self.action {
			QueryAction::Blocked { rule, .. } | QueryAction::Rewritten { rule, .. } => Some(rule),
			_ => None,
		}
	}

	/// the filter list responsible, if the query was blocked or rewritten.
	pub fn list_id(&self) -> Option<u32> {
		match self.action {
			QueryAction::Blocked { list_id, .. } | QueryAction::Rewritten { list_id, .. } => {
				Some(list_id)
			}
			_ => None,
		}
	}

	/// the upstream used, if the query was forwarded.
	pub fn upstream(&self) -> Option<&str> {
		match &self.action {
			QueryAction::Forwarded { upstream } => Some(upstream),
			_ => None,
		}
	}
}

/// label of a response code.
pub fn rcode_label(rcode: u8) -> Cow<'static, str> {
	let label = match ResponseCode::from_low(rcode) {
		ResponseCode::NoError => "NOERROR",
		ResponseCode::FormErr => "FORMERR",
		ResponseCode::ServFail => "SERVFAIL",
		ResponseCode::NXDomain => "NXDOMAIN",
		ResponseCode::NotImp => "NOTIMP",
		ResponseCode::Refused => "REFUSED",
		other => return format!("{other:?}").to_uppercase().into(),
	};
	label.into()
}

/// label of a record type.
pub fn rtype_label(rtype: u16) -> Cow<'static, str> {
	// the types that make up nearly all queries.
	let label = match RecordType::from(rtype) {
		RecordType::A => "A",
		RecordType::AAAA => "AAAA",
		RecordType::HTTPS => "HTTPS",
		RecordType::PTR => "PTR",
		RecordType::SRV => "SRV",
		RecordType::TXT => "TXT",
		other => return other.to_string().into(),
	};
	label.into()
}

/// describes each answer in a response, such as `A 1.2.3.4`.
pub fn summarize_answers(response: &Response) -> Vec<String> {
	let answers = Message::from_vec(response.bytes()).map(|m| m.answers);
	answers
		.unwrap_or_default()
		.iter()
		.map(|r| format!("{} {}", r.record_type(), r.data))
		.collect()
}

/// filter for querying the log.
#[derive(Debug, Default, Clone, Deserialize)]
pub struct LogFilter {
	/// case-insensitive substring match on the question name.
	pub search: Option<String>,
	/// match a specific client (IP or name).
	pub client: Option<String>,
	/// only blocked entries.
	pub blocked_only: bool,
	/// only entries stored after the one with this id.
	pub after: Option<u64>,
}

/// a page of log results.
#[derive(Debug, Serialize)]
pub struct LogPage {
	/// entries on this page, newest first.
	pub entries: Vec<QueryLogEntry>,
	/// total entries matching the filter (across all pages), for pagination.
	pub total: usize,
}

/// collection settings for a [`QueryLog`].
#[derive(Debug, Clone, Copy)]
pub struct QueryLogSettings {
	/// whether entries are forwarded to the writer.
	pub enabled: bool,
	/// omits client IPs from stored entries.
	pub anonymize: bool,
}

impl Default for QueryLogSettings {
	fn default() -> Self {
		Self {
			enabled: true,
			anonymize: false,
		}
	}
}

/// send-side gate for the query-log writer.
pub struct QueryLog {
	enabled: AtomicBool,
	anonymize: AtomicBool,
	/// entries dropped because the writer channel was full.
	dropped: AtomicU64,
	/// bounded background-writer channel.
	sink: ArcSwapOption<tokio::sync::mpsc::Sender<QueryLogEntry>>,
}

impl QueryLog {
	/// creates a log with no sink; entries are discarded until [`set_sink`](Self::set_sink).
	pub fn new(settings: QueryLogSettings) -> Self {
		Self {
			enabled: AtomicBool::new(settings.enabled),
			anonymize: AtomicBool::new(settings.anonymize),
			dropped: AtomicU64::new(0),
			sink: ArcSwapOption::empty(),
		}
	}

	/// attach the writer sink. entries pushed afterwards are sent here.
	pub fn set_sink(&self, tx: tokio::sync::mpsc::Sender<QueryLogEntry>) {
		self.sink.store(Some(Arc::new(tx)));
	}

	/// applies new settings at runtime.
	pub fn reconfigure(&self, settings: QueryLogSettings) {
		self.enabled.store(settings.enabled, Ordering::Relaxed);
		self.anonymize.store(settings.anonymize, Ordering::Relaxed);
	}

	/// whether entries are forwarded to the writer.
	pub fn is_enabled(&self) -> bool {
		self.enabled.load(Ordering::Relaxed)
	}

	/// tries to send an entry without blocking the DNS path.
	pub fn push(&self, mut entry: QueryLogEntry) {
		if !self.is_enabled() {
			return;
		}
		if self.anonymize.load(Ordering::Relaxed) {
			entry.client_ip.clear();
		}
		if let Some(tx) = self.sink.load_full() {
			if tx.try_send(entry).is_err() {
				let n = self.dropped.fetch_add(1, Ordering::Relaxed);
				if n.is_multiple_of(4096) {
					tracing::warn!(dropped = n + 1, "query log channel full; dropping entries");
				}
			}
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn gate_respects_enabled_and_missing_sink() {
		let log = QueryLog::new(QueryLogSettings {
			enabled: false,
			..Default::default()
		});
		log.push(QueryLogEntry::empty()); // disabled: dropped, no panic
		log.reconfigure(QueryLogSettings::default());
		log.push(QueryLogEntry::empty()); // enabled but no sink: dropped, no panic
		assert!(log.is_enabled());
	}

	#[test]
	fn push_forwards_to_sink_when_enabled() {
		let log = QueryLog::new(QueryLogSettings::default());
		let (tx, mut rx) = tokio::sync::mpsc::channel(8);
		log.set_sink(tx);
		let mut e = QueryLogEntry::empty();
		e.id = 42;
		log.push(e);
		let got = rx.try_recv().expect("entry forwarded");
		assert_eq!(got.id, 42);

		log.reconfigure(QueryLogSettings {
			enabled: false,
			..Default::default()
		});
		log.push(QueryLogEntry::empty());
		assert!(rx.try_recv().is_err());
	}

	#[test]
	fn anonymize_clears_client_ip_on_push() {
		let log = QueryLog::new(QueryLogSettings {
			anonymize: true,
			..Default::default()
		});
		let (tx, mut rx) = tokio::sync::mpsc::channel(8);
		log.set_sink(tx);
		let mut e = QueryLogEntry::empty();
		e.client_ip = "10.0.0.1".into();
		log.push(e);
		let got = rx.try_recv().expect("entry forwarded");
		assert!(
			got.client_ip.is_empty(),
			"client IP dropped when anonymizing"
		);
	}
}

#[cfg(test)]
mod wire_tests {
	use super::*;

	#[test]
	fn action_flattens_to_top_level_keys() {
		let mut e = QueryLogEntry {
			id: 1,
			time_ms: 0,
			client_ip: "10.0.0.1".into(),
			question: "ads.com.".into(),
			qtype: "A".into(),
			action: QueryAction::Blocked {
				rule: "||ads^".into(),
				list_id: 3,
			},
			allowlisted: false,
			rcode: "NXDOMAIN".into(),
			answers: Vec::new(),
			elapsed_ms: 0.5,
		};

		let j = serde_json::to_string(&e).unwrap();
		assert!(j.contains(r#""action":"blocked""#));
		assert!(j.contains(r#""rule":"||ads^""#));
		assert!(j.contains(r#""list_id":3"#));
		assert!(!j.contains("cached"));

		let back: QueryLogEntry = serde_json::from_str(&j).unwrap();
		assert_eq!(back.action, e.action);

		e.action = QueryAction::Forwarded {
			upstream: "1.1.1.1".into(),
		};
		let j = serde_json::to_string(&e).unwrap();
		assert!(j.contains(r#""action":"forwarded""#));
		assert!(j.contains(r#""upstream":"1.1.1.1""#));
		assert!(!j.contains("list_id"));
	}
}
