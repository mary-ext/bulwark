//! the query log: an append-only sequence of entries, read newest first.
//!
//! entries are encoded as soon as they are logged and written in batches. an entry's id is its position,
//! so continuing from one is a seek and nothing needs an index.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::ops::ControlFlow;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bulwark_wire::consts::HEADER_LEN;
use bulwark_wire::name;
use bulwark_wire::response::Response;
use parking_lot::Mutex;
use tokio::sync::Notify;

use crate::clients::ClientMatcher;
use crate::querylog::record::{encode, split_first, split_last, RecordView, MAX_LEN};
use crate::querylog::segments::{Segments, MAX_SEGMENT_LEN};

mod record;
mod segments;

// #region entries

/// query outcome and associated data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryAction {
	/// resolved via an upstream.
	Forwarded {
		/// display name of the answering upstream.
		upstream: Arc<str>,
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryLogEntry {
	/// Unix epoch milliseconds.
	pub time_ms: i64,
	/// source address, unless anonymized.
	pub client_ip: Option<IpAddr>,
	/// outcome.
	pub action: QueryAction,
	/// whether an `@@` exception matched.
	pub allowlisted: bool,
	/// the question and its answers. stored entries may lack some answers of a very long response.
	pub response: Response,
	/// whole-query processing time. stored entries have it in microseconds, rounded up.
	pub elapsed: Duration,
}

/// an entry read from the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredEntry {
	/// id of the entry. newer entries have greater ones.
	pub id: u64,
	/// the entry.
	pub entry: QueryLogEntry,
}

// #endregion

// #region queries

/// which entries to read.
#[derive(Debug, Default, Clone)]
pub struct LogFilter {
	/// case-insensitive substring of the queried name.
	pub search: Option<String>,
	/// case-insensitive substring of the client's address or current name.
	pub client: Option<String>,
	/// only blocked queries.
	pub blocked_only: bool,
}

/// the part of the log to read.
#[derive(Debug, Clone, Copy)]
pub struct PageRange {
	/// only entries older than the one with this id.
	pub before: Option<u64>,
	/// only entries newer than the one with this id.
	pub after: Option<u64>,
	/// maximum entries to return, starting with the newest. must not be zero.
	pub limit: usize,
}

/// a page of log results.
#[derive(Debug)]
pub struct LogPage {
	/// matching entries, newest first.
	pub entries: Vec<StoredEntry>,
	/// the newest entry in the range, matching or not, for continuing with [`PageRange::after`].
	pub newest: Option<u64>,
	/// where to continue with [`PageRange::before`], if there may be more. set even if there are fewer
	/// entries than asked for when looking for them takes long.
	pub next: Option<u64>,
}

/// a [`LogFilter`] prepared for checking many entries.
struct Matcher<'a> {
	search: Option<String>,
	client: Option<String>,
	blocked_only: bool,
	clients: &'a ClientMatcher,
	/// whether each client seen so far matches.
	seen_clients: HashMap<Option<IpAddr>, bool>,
}

impl<'a> Matcher<'a> {
	fn new(filter: &LogFilter, clients: &'a ClientMatcher) -> Self {
		let needle = |text: &Option<String>| {
			let text = text.as_deref().filter(|text| !text.is_empty());
			text.map(str::to_ascii_lowercase)
		};
		Self {
			search: needle(&filter.search),
			client: needle(&filter.client),
			blocked_only: filter.blocked_only,
			clients,
			seen_clients: HashMap::new(),
		}
	}

	fn matches(&mut self, record: &RecordView<'_>) -> bool {
		if self.blocked_only && !record.is_blocked() {
			return false;
		}
		if let Some(needle) = &self.client {
			let clients = self.clients;
			let is_match = self
				.seen_clients
				.entry(record.client_ip)
				.or_insert_with(|| {
					record.client_ip.is_some_and(|ip| {
						let name = clients.name_for(ip).unwrap_or_default();
						ip.to_string().contains(needle)
							|| name.to_ascii_lowercase().contains(needle)
					})
				});
			if !*is_match {
				return false;
			}
		}
		match &self.search {
			Some(needle) => name::to_text(record.message, HEADER_LEN)
				.is_some_and(|name| name.to_ascii_lowercase().contains(needle)),
			None => true,
		}
	}
}

// #endregion

// #region positions

/// segments are divided this long after they started, so that expired entries can be removed.
const SEGMENT_PERIOD_MS: i64 = 86_400_000;

/// low bits of an id that hold the offset, leaving the segment number within the integers that
/// JavaScript can represent.
const OFFSET_BITS: u32 = 24;

/// where an entry starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Position {
	segment: u32,
	offset: u64,
}

impl Position {
	fn from_id(id: u64) -> Self {
		Self {
			segment: u32::try_from(id >> OFFSET_BITS).unwrap_or(u32::MAX),
			offset: id & ((1 << OFFSET_BITS) - 1),
		}
	}

	fn id(self) -> u64 {
		u64::from(self.segment) << OFFSET_BITS | self.offset
	}
}

/// encoded entries that are not written yet.
#[derive(Debug, Clone)]
struct Batch {
	start: Position,
	data: Vec<u8>,
}

impl Batch {
	/// an empty batch at the start of a segment.
	fn first(segment: u32) -> Self {
		Self {
			start: Position { segment, offset: 0 },
			data: Vec::new(),
		}
	}

	fn end(&self) -> Position {
		Position {
			offset: self.start.offset + self.data.len() as u64,
			..self.start
		}
	}
}

// #endregion

// #region log

/// most bytes of entries waiting to be written. more only pile up if writing fails.
const MAX_PENDING: usize = 1 << 20;

/// bytes of entries that are written without waiting for more.
const FULL_BATCH: usize = 64 << 10;

/// how much of a segment is read at once.
const CHUNK: u64 = 256 << 10;

const _: () = assert!(MAX_LEN < CHUNK as usize);
const _: () = assert!(MAX_SEGMENT_LEN + 2 * (MAX_PENDING as u64) < 1 << OFFSET_BITS);

/// most bytes looked through for one page, which keeps requests short on slow disks.
const MAX_SCAN: u64 = 32 << 20;

struct Tail {
	/// the batch being written, which failed before if it is still here when the next one is due.
	writing: Option<Arc<Batch>>,
	/// the batch that new entries are added to.
	pending: Batch,
	/// when the segment of `pending` was started, in Unix epoch milliseconds.
	segment_started_ms: Option<i64>,
	/// entries dropped since the last successful write.
	dropped: u64,
}

impl Tail {
	/// makes new entries go to another segment. drops pending ones.
	fn start_segment(&mut self, segment: u32) {
		self.pending = Batch::first(segment);
		self.segment_started_ms = None;
	}

	/// whether the current segment was started so long ago, or at such a wrong time, that it should end.
	fn is_segment_old(&self) -> bool {
		self.segment_started_ms
			.is_some_and(|at| crate::now_ms().abs_diff(at) >= SEGMENT_PERIOD_MS.unsigned_abs())
	}
}

/// the query log. methods that return a [`Result`](io::Result) wait for the disk.
pub struct QueryLog {
	enabled: AtomicBool,
	anonymize: AtomicBool,
	segments: Segments,
	tail: Mutex<Tail>,
	/// serializes changes to the segments.
	write_lock: Mutex<()>,
	/// signals the first entry of a batch.
	batch_started: Notify,
	/// signals a batch that should be written soon.
	batch_full: Notify,
}

/// collection settings for a [`QueryLog`].
#[derive(Debug, Clone, Copy)]
pub struct QueryLogSettings {
	/// whether entries are logged.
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

impl QueryLog {
	/// opens a log in an existing directory, removing entries that were only partly written.
	///
	/// # Errors
	///
	/// returns an error if the directory cannot be used.
	pub fn open(dir: PathBuf, settings: QueryLogSettings) -> io::Result<Self> {
		let segments = Segments::Files(dir);
		let existing = segments.list()?;
		// ids of entries that were never written may have been handed out, so the latest segment is not
		// continued.
		let segment = existing.last().map_or(1, |latest| latest + 1);
		segments.write(segment, 0, &[])?;
		for segment in existing {
			match repair(&segments, segment) {
				Ok(0) => segments.remove(segment)?,
				Ok(_) => {}
				Err(e) => {
					tracing::warn!(segment, error = %e, "part of the query log is unreadable")
				}
			}
		}
		Ok(Self::new(segments, segment, settings))
	}

	/// creates a log that is kept in memory, where only the latest entries fit.
	pub fn in_memory(settings: QueryLogSettings) -> Self {
		Self::new(Segments::Memory(Mutex::default()), 1, settings)
	}

	/// creates a log that continues with a new segment.
	fn new(segments: Segments, segment: u32, settings: QueryLogSettings) -> Self {
		Self {
			enabled: AtomicBool::new(settings.enabled),
			anonymize: AtomicBool::new(settings.anonymize),
			segments,
			tail: Mutex::new(Tail {
				writing: None,
				pending: Batch::first(segment),
				segment_started_ms: None,
				dropped: 0,
			}),
			write_lock: Mutex::new(()),
			batch_started: Notify::new(),
			batch_full: Notify::new(),
		}
	}

	/// applies new settings at runtime.
	pub fn reconfigure(&self, settings: QueryLogSettings) {
		self.enabled.store(settings.enabled, Ordering::Relaxed);
		self.anonymize.store(settings.anonymize, Ordering::Relaxed);
	}

	/// whether entries are logged.
	pub fn is_enabled(&self) -> bool {
		self.enabled.load(Ordering::Relaxed)
	}

	/// logs an entry without waiting for the disk.
	pub fn push(&self, mut entry: QueryLogEntry) {
		if !self.is_enabled() {
			return;
		}
		if self.anonymize.load(Ordering::Relaxed) {
			entry.client_ip = None;
		}
		let record = encode(&entry);
		let len = {
			let mut tail = self.tail.lock();
			if tail.pending.data.len() + record.len() > MAX_PENDING {
				tail.dropped += 1;
				return;
			}
			tail.segment_started_ms.get_or_insert(entry.time_ms);
			tail.pending.data.extend_from_slice(&record);
			tail.pending.data.len()
		};
		if len == record.len() {
			self.batch_started.notify_one();
		}
		if len >= FULL_BATCH {
			self.batch_full.notify_one();
		}
	}

	/// waits until there are entries to write, and then for more to write along with them, but no longer
	/// than `patience`.
	pub async fn wait_for_batch(&self, patience: Duration) {
		self.batch_started.notified().await;
		let _ = tokio::time::timeout(patience, self.batch_full.notified()).await;
	}

	/// writes everything logged so far.
	///
	/// # Errors
	///
	/// returns an error if writing fails. the entries are kept for the next attempt.
	pub fn flush(&self) -> io::Result<()> {
		let _lock = self.write_lock.lock();
		// a batch that failed before precedes the pending one.
		for _ in 0..2 {
			let Some(batch) = self.next_batch()? else {
				break;
			};
			let Position { segment, offset } = batch.start;
			self.segments.write(segment, offset, &batch.data)?;
			if self.tail.lock().pending.start.segment != segment {
				self.segments.sync(segment)?;
			}
			let mut tail = self.tail.lock();
			tail.writing = None;
			let dropped = std::mem::take(&mut tail.dropped);
			if dropped > 0 {
				tracing::warn!(dropped, "query log entries were dropped");
			}
		}
		self.segments.remove_excess();
		Ok(())
	}

	/// creates the segment after the current one and returns its number. it exists before anything refers
	/// to it, so that its number is not used again after a restart. must be called with the write lock
	/// held, but without the lock that new entries need.
	fn create_next_segment(&self) -> io::Result<u32> {
		let segment = self.tail.lock().pending.start.segment + 1;
		self.segments.write(segment, 0, &[])?;
		Ok(segment)
	}

	/// the batch to write next. once it is no longer pending, new entries may go to another segment.
	/// must be called with the write lock held.
	fn next_batch(&self) -> io::Result<Option<Arc<Batch>>> {
		let is_segment_done = {
			let tail = self.tail.lock();
			let is_full = tail.pending.end().offset >= self.segments.max_len();
			let has_next = tail.writing.is_none() && !tail.pending.data.is_empty();
			has_next && (is_full || tail.is_segment_old())
		};
		let next_segment = is_segment_done
			.then(|| self.create_next_segment())
			.transpose()?;
		let mut tail = self.tail.lock();
		if tail.writing.is_none() && !tail.pending.data.is_empty() {
			let next = Batch {
				start: tail.pending.end(),
				data: Vec::new(),
			};
			let batch = std::mem::replace(&mut tail.pending, next);
			tail.writing = Some(Arc::new(batch));
			if let Some(segment) = next_segment {
				tail.start_segment(segment);
			}
		}
		Ok(tail.writing.clone())
	}

	/// removes expired entries, which are dropped a segment at a time and so may stay for another day.
	/// returns the number of segments removed.
	///
	/// # Errors
	///
	/// returns an error if a segment cannot be created or removed.
	pub fn remove_older_than(&self, cutoff_ms: i64) -> io::Result<usize> {
		let _lock = self.write_lock.lock();
		// without new entries, nothing else ends the segment.
		let is_idle = |tail: &Tail| tail.writing.is_none() && tail.pending.data.is_empty();
		let is_segment_done = {
			let tail = self.tail.lock();
			is_idle(&tail) && tail.is_segment_old()
		};
		if is_segment_done {
			let segment = self.create_next_segment()?;
			let mut tail = self.tail.lock();
			if is_idle(&tail) {
				tail.start_segment(segment);
			}
		}
		let current = {
			let tail = self.tail.lock();
			let writing = tail.writing.as_ref().map(|batch| batch.start.segment);
			writing.unwrap_or(tail.pending.start.segment)
		};
		// the clock may have been wrong for some entries. ones from the future can't be judged by their
		// own time, but are older than what follows them.
		let latest_plausible = crate::now_ms() + SEGMENT_PERIOD_MS;
		let mut is_expired = false;
		let mut removed = 0;
		let segments = self.segments.list()?;
		for &segment in segments.iter().rev().filter(|segment| **segment < current) {
			let newest = self.newest_time_ms(segment);
			if let Some(time_ms) = newest.filter(|time_ms| *time_ms <= latest_plausible) {
				is_expired = time_ms < cutoff_ms;
			}
			if is_expired {
				self.segments.remove(segment)?;
				removed += 1;
			}
		}
		Ok(removed)
	}

	/// when the newest entry of a segment was logged. returns `None` if it is unreadable.
	fn newest_time_ms(&self, segment: u32) -> Option<i64> {
		let end = read_end(&self.segments, segment).ok()?;
		let (_, contents) = split_last(&end)?;
		Some(RecordView::parse(contents)?.time_ms)
	}

	/// removes all entries.
	///
	/// # Errors
	///
	/// returns an error if a segment cannot be removed.
	pub fn clear(&self) -> io::Result<()> {
		let _lock = self.write_lock.lock();
		let segment = self.create_next_segment()?;
		{
			let mut tail = self.tail.lock();
			tail.writing = None;
			tail.start_segment(segment);
		}
		for old in self.segments.list()? {
			if old < segment {
				self.segments.remove(old)?;
			}
		}
		Ok(())
	}

	/// reads a page of entries, including ones that are not written yet.
	///
	/// # Errors
	///
	/// returns an error if a segment cannot be read.
	pub fn page(
		&self,
		filter: &LogFilter,
		range: PageRange,
		clients: &ClientMatcher,
	) -> io::Result<LogPage> {
		let mut matcher = Matcher::new(filter, clients);
		let mut entries: Vec<StoredEntry> = Vec::new();
		let mut has_more = false;
		let mut newest = None;
		let end = self.scan(range.before, range.after, |position, record| {
			newest.get_or_insert(position.id());
			if !matcher.matches(record) {
				return ControlFlow::Continue(());
			}
			if entries.len() == range.limit {
				has_more = true;
				return ControlFlow::Break(());
			}
			let stored = record.to_entry().map(|entry| StoredEntry {
				id: position.id(),
				entry,
			});
			entries.extend(stored);
			ControlFlow::Continue(())
		})?;
		let last = entries.last().map(|stored| stored.id);
		let next = match end {
			_ if has_more => last,
			ScanEnd::Paused(position) => Some(position.id()),
			ScanEnd::Done => None,
		};
		Ok(LogPage {
			entries,
			newest,
			next,
		})
	}

	/// visits entries from the newest to the oldest, until `visit` breaks or [`MAX_SCAN`] is reached.
	fn scan(
		&self,
		before: Option<u64>,
		after: Option<u64>,
		mut visit: impl FnMut(Position, &RecordView<'_>) -> ControlFlow<()>,
	) -> io::Result<ScanEnd> {
		let (writing, pending) = {
			let tail = self.tail.lock();
			(tail.writing.clone(), tail.pending.clone())
		};
		let before = before.map(Position::from_id);
		let after = after.map(Position::from_id);

		// visits the entries in `data`, which starts at `start`. returns how much of the front is not a
		// whole entry, which is all of it if it is damaged, or `None` when done.
		let mut visit_all = |start: Position, data: &[u8]| {
			let mut rest = data;
			while let Some((older, contents)) = split_last(rest) {
				let position = Position {
					offset: start.offset + older.len() as u64,
					..start
				};
				let Some(record) = RecordView::parse(contents) else {
					return Some(data.len() as u64);
				};
				let is_wanted = after.is_none_or(|after| position > after);
				if !is_wanted || visit(position, &record).is_break() {
					return None;
				}
				rest = older;
			}
			Some(rest.len() as u64)
		};

		let batches = || [Some(&pending), writing.as_deref()].into_iter().flatten();
		for batch in batches() {
			let end = before.map_or(batch.end(), |before| before.min(batch.end()));
			if end <= batch.start {
				continue;
			}
			let len = usize::try_from(end.offset - batch.start.offset).unwrap_or_default();
			if visit_all(batch.start, &batch.data[..len]).is_none() {
				return Ok(ScanEnd::Done);
			}
		}

		let mut scanned = 0;
		let newest = before.map_or(pending.start.segment, |before| {
			before.segment.min(pending.start.segment)
		});
		let oldest = after.map_or(0, |after| after.segment);
		let segments = self.segments.list()?;
		let wanted = segments.iter().rev().copied();
		for segment in wanted.filter(|segment| (oldest..=newest).contains(segment)) {
			// a batch may have been written since, but was already visited.
			let limits = batches().map(|batch| batch.start).chain(before);
			let mut end = limits
				.filter(|limit| limit.segment == segment)
				.map(|limit| limit.offset)
				.fold(self.segments.len(segment)?, u64::min);
			let floor = after
				.filter(|after| after.segment == segment)
				.map_or(0, |after| after.offset);
			while end > floor {
				if scanned >= MAX_SCAN {
					let position = Position {
						segment,
						offset: end,
					};
					return Ok(ScanEnd::Paused(position));
				}
				let start = Position {
					segment,
					offset: end.saturating_sub(CHUNK).max(floor),
				};
				let data = self
					.segments
					.read(segment, start.offset, end - start.offset)?;
				let Some(rest) = visit_all(start, &data) else {
					return Ok(ScanEnd::Done);
				};
				if rest == data.len() as u64 {
					break; // damaged, or removed in the meantime.
				}
				scanned += end - start.offset - rest;
				end = start.offset + rest;
			}
		}
		Ok(ScanEnd::Done)
	}
}

/// why [`QueryLog::scan`] stopped.
enum ScanEnd {
	/// there was nothing left, or nothing left to look for.
	Done,
	/// it had looked through enough, down to this position.
	Paused(Position),
}

/// reads enough of a segment's end to contain its last entry.
fn read_end(segments: &Segments, segment: u32) -> io::Result<Vec<u8>> {
	let len = segments.len(segment)?;
	let start = len.saturating_sub(MAX_LEN as u64);
	segments.read(segment, start, len - start)
}

/// removes a damaged end from a segment, as a power cut may leave. returns the length that remains.
fn repair(segments: &Segments, segment: u32) -> io::Result<u64> {
	let len = segments.len(segment)?;
	let is_intact = |contents: &[u8]| RecordView::parse(contents).is_some();
	let end = read_end(segments, segment)?;
	if len == 0 || split_last(&end).is_some_and(|(_, contents)| is_intact(contents)) {
		return Ok(len);
	}
	let data = segments.read(segment, 0, len)?;
	let mut rest = data.as_slice();
	while let Some((after, _)) = split_first(rest).filter(|(_, contents)| is_intact(contents)) {
		rest = after;
	}
	let intact = len - rest.len() as u64;
	tracing::warn!(
		segment,
		removed = rest.len(),
		"part of the query log was damaged"
	);
	segments.truncate(segment, intact)?;
	Ok(intact)
}

// #endregion

#[cfg(test)]
mod tests;
