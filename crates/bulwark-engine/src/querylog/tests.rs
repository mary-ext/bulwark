use std::path::Path;

use bulwark_config::ClientConfig;
use bulwark_wire::consts::{RCODE_NOERROR, TYPE_A};
use bulwark_wire::query::QueryKey;
use bulwark_wire::response::Synthesized;

use super::*;
use crate::querylog::segments::MAX_MEMORY_SEGMENTS;

const ALL: PageRange = PageRange {
	before: None,
	after: None,
	limit: 1000,
};

fn entry(name: &str) -> QueryLogEntry {
	let key = QueryKey::for_name(name, TYPE_A).unwrap();
	QueryLogEntry {
		time_ms: crate::now_ms(),
		client_ip: Some(IpAddr::from([10, 0, 0, 1])),
		action: QueryAction::Cached,
		allowlisted: false,
		response: Synthesized::new(&key, RCODE_NOERROR)
			.answer(TYPE_A, 60, &[192, 0, 2, 1])
			.finish(),
		elapsed: Duration::from_micros(5),
	}
}

fn blocked(name: &str) -> QueryLogEntry {
	QueryLogEntry {
		action: QueryAction::Blocked {
			rule: format!("||{name}^"),
			list_id: 3,
		},
		..entry(name)
	}
}

fn open(dir: &Path) -> QueryLog {
	QueryLog::open(dir.to_path_buf(), QueryLogSettings::default()).unwrap()
}

fn read(log: &QueryLog, filter: &LogFilter, range: PageRange) -> LogPage {
	log.page(filter, range, &ClientMatcher::default()).unwrap()
}

fn name_of(stored: &StoredEntry) -> String {
	name::to_text(stored.entry.response.bytes(), HEADER_LEN).unwrap()
}

fn names(page: &LogPage) -> Vec<String> {
	page.entries.iter().map(name_of).collect()
}

fn all_names(log: &QueryLog) -> Vec<String> {
	names(&read(log, &LogFilter::default(), ALL))
}

/// starts a new segment with the next entry.
fn divide(log: &QueryLog) {
	log.tail.lock().segment_started_ms = Some(0);
	log.push(entry("divider.test"));
	log.flush().unwrap();
}

#[test]
fn reads_entries_wherever_they_are() {
	let dir = tempfile::tempdir().unwrap();
	let log = open(dir.path());
	log.push(entry("first.test"));
	divide(&log);
	log.push(entry("stored.test"));
	log.flush().unwrap();
	log.push(entry("writing.test"));
	log.next_batch().unwrap().unwrap();
	log.push(entry("pending.test"));

	let expected = [
		"pending.test",
		"writing.test",
		"stored.test",
		"divider.test",
		"first.test",
	];
	assert_eq!(all_names(&log), expected);
	log.flush().unwrap();
	assert_eq!(all_names(&log), expected);
	assert_eq!(log.segments.list().unwrap(), [1, 2]);

	let page = read(&log, &LogFilter::default(), ALL);
	assert!(page.next.is_none());
	assert!(page.entries.is_sorted_by(|a, b| a.id > b.id));
	assert_eq!(all_names(&open(dir.path())), expected, "after a restart");
}

#[test]
fn an_entry_keeps_its_id() {
	let dir = tempfile::tempdir().unwrap();
	let log = open(dir.path());
	log.push(entry("a.test"));
	divide(&log);
	log.push(entry("b.test"));
	let before = read(&log, &LogFilter::default(), ALL).entries;
	log.flush().unwrap();
	assert_eq!(read(&log, &LogFilter::default(), ALL).entries, before);
	let reopened = open(dir.path());
	assert_eq!(read(&reopened, &LogFilter::default(), ALL).entries, before);
}

#[test]
fn pages_cover_everything_once() {
	let dir = tempfile::tempdir().unwrap();
	let log = open(dir.path());
	// enough for several chunks, segments, and an unwritten batch.
	let expected: Vec<String> = (0..9000).map(|i| format!("host{i}.test")).collect();
	for (i, name) in expected.iter().enumerate() {
		if i == 7000 {
			log.flush().unwrap();
			log.tail.lock().segment_started_ms = Some(0);
		}
		if i == 8000 {
			log.flush().unwrap();
		}
		log.push(entry(name));
	}
	let mut seen = Vec::new();
	let mut range = PageRange { limit: 700, ..ALL };
	loop {
		let page = read(&log, &LogFilter::default(), range);
		seen.extend(names(&page));
		range.before = page.next;
		if page.next.is_none() {
			break;
		}
	}
	seen.reverse();
	assert_eq!(seen, expected);
}

#[test]
fn a_full_last_page_has_no_next() {
	let log = QueryLog::in_memory(QueryLogSettings::default());
	for name in ["a.test", "b.test", "c.test"] {
		log.push(entry(name));
	}
	let page = |limit| {
		let range = PageRange { limit, ..ALL };
		read(&log, &LogFilter::default(), range)
	};
	assert!(page(3).next.is_none());
	assert_eq!(page(2).next, Some(page(2).entries[1].id));
}

#[test]
fn follows_new_entries() {
	let dir = tempfile::tempdir().unwrap();
	let log = open(dir.path());
	log.push(entry("old.test"));
	log.flush().unwrap();
	let newest = read(&log, &LogFilter::default(), ALL).entries[0].id;
	let range = PageRange {
		after: Some(newest),
		..ALL
	};
	assert!(read(&log, &LogFilter::default(), range).entries.is_empty());

	log.push(entry("stored.test"));
	divide(&log);
	log.push(entry("pending.test"));
	let page = read(&log, &LogFilter::default(), range);
	assert_eq!(
		names(&page),
		["pending.test", "divider.test", "stored.test"]
	);
	assert!(page.next.is_none());
	assert_eq!(page.newest, Some(page.entries[0].id));
}

#[test]
fn reports_the_newest_entry_even_if_it_does_not_match() {
	let log = QueryLog::in_memory(QueryLogSettings::default());
	log.push(entry("a.test"));
	log.push(entry("b.test"));
	let filter = LogFilter {
		search: Some("nothing".into()),
		..Default::default()
	};
	let newest = read(&log, &filter, ALL).newest;
	assert_eq!(
		newest,
		Some(read(&log, &LogFilter::default(), ALL).entries[0].id)
	);
	let range = PageRange {
		after: newest,
		..ALL
	};
	assert_eq!(read(&log, &filter, range).newest, None);
}

#[test]
fn filters_by_name_and_outcome() {
	let log = QueryLog::in_memory(QueryLogSettings::default());
	log.push(blocked("ads.example.com"));
	log.push(entry("good.example.com"));
	log.push(entry("a-b.test"));
	let search = |text: &str| LogFilter {
		search: Some(text.into()),
		..Default::default()
	};
	assert_eq!(
		names(&read(&log, &search("GOOD.Ex"), ALL)),
		["good.example.com"]
	);
	assert_eq!(read(&log, &search("a.b"), ALL).entries.len(), 0);
	assert_eq!(read(&log, &search(""), ALL).entries.len(), 3);
	let only_blocked = LogFilter {
		blocked_only: true,
		..Default::default()
	};
	assert_eq!(names(&read(&log, &only_blocked, ALL)), ["ads.example.com"]);
}

#[test]
fn filters_by_current_client_name_or_address() {
	let log = QueryLog::in_memory(QueryLogSettings::default());
	log.push(entry("x.test"));
	let filter = |client: &str| LogFilter {
		client: Some(client.into()),
		..Default::default()
	};
	let clients = ClientMatcher::build(&[ClientConfig {
		id: "phone".into(),
		name: "Phone".into(),
		ids: vec!["10.0.0.0/8".into()],
		tags: vec![],
		filtering_enabled: true,
	}]);
	assert_eq!(read(&log, &filter("phone"), ALL).entries.len(), 0);
	assert_eq!(read(&log, &filter("10.0.0"), ALL).entries.len(), 1);
	let named = log.page(&filter("PHO"), ALL, &clients).unwrap();
	assert_eq!(named.entries.len(), 1);
}

#[test]
fn settings_apply_to_new_entries() {
	let log = QueryLog::in_memory(QueryLogSettings {
		enabled: false,
		anonymize: true,
	});
	log.push(entry("a.test"));
	assert!(all_names(&log).is_empty());
	log.reconfigure(QueryLogSettings {
		enabled: true,
		anonymize: true,
	});
	log.push(entry("b.test"));
	let page = read(&log, &LogFilter::default(), ALL);
	assert_eq!(page.entries[0].entry.client_ip, None);
}

#[test]
fn clearing_does_not_reuse_ids() {
	let dir = tempfile::tempdir().unwrap();
	let log = open(dir.path());
	log.push(entry("a.test"));
	log.flush().unwrap();
	log.push(entry("b.test"));
	let newest = read(&log, &LogFilter::default(), ALL).entries[0].id;
	log.clear().unwrap();
	assert!(all_names(&log).is_empty());

	let log = open(dir.path());
	assert!(all_names(&log).is_empty());
	log.push(entry("c.test"));
	assert!(read(&log, &LogFilter::default(), ALL).entries[0].id > newest);
}

/// logs and writes an entry with the given time, in a segment of its own.
fn log_at(log: &QueryLog, time_ms: i64) {
	log.push(QueryLogEntry {
		time_ms,
		..entry(&format!("t{time_ms}.test"))
	});
	log.tail.lock().segment_started_ms = Some(0);
	log.flush().unwrap();
}

#[test]
fn removes_expired_segments() {
	let dir = tempfile::tempdir().unwrap();
	let log = open(dir.path());
	log.push(QueryLogEntry {
		time_ms: 1000,
		..entry("old.test")
	});
	log_at(&log, 3000);
	log_at(&log, 5000);
	log.push(entry("new.test"));
	log.flush().unwrap();
	assert_eq!(log.remove_older_than(2000).unwrap(), 0, "one is newer");
	assert_eq!(log.remove_older_than(4000).unwrap(), 1);
	assert_eq!(all_names(&log), ["new.test", "t5000.test"]);
}

#[test]
fn removes_expired_entries_even_if_nothing_is_logged_anymore() {
	let dir = tempfile::tempdir().unwrap();
	let log = open(dir.path());
	log.push(entry("a.test"));
	log.flush().unwrap();
	let far = crate::now_ms() + 1000;
	assert_eq!(log.remove_older_than(far).unwrap(), 0, "started recently");
	let newest = read(&log, &LogFilter::default(), ALL).newest;
	log.tail.lock().segment_started_ms = Some(0);
	assert_eq!(log.remove_older_than(far).unwrap(), 1);
	assert!(all_names(&log).is_empty());

	// numbering goes on although no entry is left.
	let log = open(dir.path());
	log.push(entry("b.test"));
	assert!(read(&log, &LogFilter::default(), ALL).newest > newest);
}

#[test]
fn wrong_clocks_do_not_confuse_expiry() {
	let dir = tempfile::tempdir().unwrap();
	let log = open(dir.path());
	let now = crate::now_ms();
	let future = now + 10 * 365 * SEGMENT_PERIOD_MS;
	for time_ms in [
		100,
		now - 5000,
		0,
		future,
		now - 4000,
		future + 1,
		now - 100,
	] {
		log_at(&log, time_ms);
	}
	let times = |log: &QueryLog| -> Vec<i64> {
		let page = read(log, &LogFilter::default(), ALL);
		page.entries.iter().map(|e| e.entry.time_ms).collect()
	};
	log.remove_older_than(now - 4500).unwrap();
	assert_eq!(times(&log), [now - 100, future + 1, now - 4000, future]);
	log.remove_older_than(now - 3000).unwrap();
	assert_eq!(times(&log), [now - 100, future + 1]);
	log.remove_older_than(now).unwrap();
	assert!(times(&log).is_empty());
}

#[test]
fn ids_are_not_reused_after_an_unclean_stop() {
	let dir = tempfile::tempdir().unwrap();
	let log = open(dir.path());
	log.push(entry("stored.test"));
	log.flush().unwrap();
	log.push(entry("lost.test"));
	let lost = read(&log, &LogFilter::default(), ALL).newest.unwrap();
	drop(log);

	let log = open(dir.path());
	log.push(entry("new.test"));
	let page = read(&log, &LogFilter::default(), ALL);
	assert_eq!(names(&page), ["new.test", "stored.test"]);
	assert!(page.newest > Some(lost));

	// starting over and over leaves no empty segments behind.
	for _ in 0..5 {
		open(dir.path());
	}
	let segments = open(dir.path()).segments.list().unwrap();
	assert_eq!(segments.len(), 2);
}

#[test]
fn every_segment_is_repaired() {
	let dir = tempfile::tempdir().unwrap();
	let log = open(dir.path());
	log.push(entry("kept.test"));
	divide(&log);
	log.push(entry("last.test"));
	log.flush().unwrap();
	let len = log.segments.len(1).unwrap();
	log.segments.truncate(1, len - 5).unwrap();
	drop(log);

	let log = open(dir.path());
	assert_eq!(all_names(&log), ["last.test", "kept.test"]);
	assert_eq!(log.remove_older_than(0).unwrap(), 0);
}

#[test]
fn memory_is_bounded() {
	let log = QueryLog::in_memory(QueryLogSettings::default());
	for i in 0..200_000 {
		log.push(entry(&format!("host{i}.test")));
		if i % 1000 == 0 {
			log.flush().unwrap();
		}
	}
	log.flush().unwrap();
	let segments = log.segments.list().unwrap();
	assert_eq!(segments.len(), MAX_MEMORY_SEGMENTS);
	assert_eq!(all_names(&log)[0], "host199999.test");
}

#[test]
fn recovers_from_a_partial_write() {
	for tail in [&b"\x40\x00partial"[..], &[0; 100], &[0xFF; 9000]] {
		let dir = tempfile::tempdir().unwrap();
		let log = open(dir.path());
		log.push(entry("a.test"));
		log.push(entry("b.test"));
		log.flush().unwrap();
		let len = log.segments.len(1).unwrap();
		log.segments.write(1, len, tail).unwrap();

		let log = open(dir.path());
		assert_eq!(log.segments.len(1).unwrap(), len);
		log.push(entry("c.test"));
		log.flush().unwrap();
		assert_eq!(all_names(&log), ["c.test", "b.test", "a.test"]);
	}
}

#[test]
fn damage_only_hides_older_entries_of_its_segment() {
	let dir = tempfile::tempdir().unwrap();
	let log = open(dir.path());
	log.push(entry("first.test"));
	divide(&log);
	log.push(entry("hidden.test"));
	divide(&log);
	log.segments.write(2, 0, &[0; 40]).unwrap();
	log.push(entry("last.test"));
	let expected = ["last.test", "divider.test", "divider.test", "first.test"];
	assert_eq!(all_names(&log), expected);
}

#[test]
fn failed_writes_are_retried_in_order() {
	let dir = tempfile::tempdir().unwrap();
	let logs = dir.path().join("logs");
	std::fs::create_dir(&logs).unwrap();
	let log = open(&logs);
	std::fs::remove_dir_all(&logs).unwrap();
	log.push(entry("a.test"));
	assert!(log.flush().is_err());
	log.push(entry("b.test"));
	std::fs::create_dir(&logs).unwrap();
	assert_eq!(unwritten_batches(&log), 2);
	log.flush().unwrap();
	assert_eq!(unwritten_batches(&log), 0);
	assert_eq!(all_names(&open(&logs)), ["b.test", "a.test"]);
}

/// number of batches that are not written yet.
fn unwritten_batches(log: &QueryLog) -> usize {
	let tail = log.tail.lock();
	usize::from(tail.writing.is_some()) + usize::from(!tail.pending.data.is_empty())
}

#[test]
fn entries_are_dropped_rather_than_piling_up() {
	let log = QueryLog::in_memory(QueryLogSettings::default());
	for _ in 0..20_000 {
		log.push(entry("a.test"));
	}
	let tail = log.tail.lock();
	assert!(tail.pending.data.len() <= MAX_PENDING);
	assert!(tail.dropped > 0);
}

#[tokio::test]
async fn waits_for_a_full_batch_or_until_patience_ends() {
	let log = QueryLog::in_memory(QueryLogSettings::default());
	let short = Duration::from_millis(20);
	let idle = tokio::time::timeout(short, log.wait_for_batch(Duration::ZERO));
	assert!(idle.await.is_err(), "nothing to write");
	log.push(entry("a.test"));
	log.wait_for_batch(short).await;
	log.flush().unwrap();
	for _ in 0..2000 {
		log.push(entry("a.test"));
	}
	let long = Duration::from_secs(3600);
	let full = tokio::time::timeout(Duration::from_secs(5), log.wait_for_batch(long));
	assert!(full.await.is_ok());
}
