//! TTL-aware DNS response cache with optional serve-stale.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bulwark_wire::query::{KeyFlags, QueryKey};
use bulwark_wire::response::{cache_ttl, Response};
use parking_lot::Mutex;

/// TTL (seconds) applied to records when serving a stale answer.
const STALE_SERVE_TTL: u32 = 1;

// #region entries

struct Entry {
	/// hash of the key, which `flags` and the question in `response` make up.
	hash: u64,
	flags: KeyFlags,
	response: Response,
	stored_at: Instant,
	/// effective (clamped) TTL in seconds.
	ttl: u32,
	/// whether the entry was used since it was last considered for eviction.
	is_used: bool,
}

impl Entry {
	fn age_secs(&self) -> u32 {
		u32::try_from(self.stored_at.elapsed().as_secs()).unwrap_or(u32::MAX)
	}
}

/// a bounded set of entries. when it is full, a new entry replaces the next one in line that was not
/// used since its last turn, which approximates evicting the least recently used one.
struct Entries {
	slots: Vec<Entry>,
	/// index into `slots` by hash.
	index: HashMap<u64, usize>,
	/// slot to consider next for eviction.
	hand: usize,
	/// maximum entries, which is at least one.
	capacity: usize,
	hasher: RandomState,
}

impl Entries {
	fn new(capacity: usize) -> Self {
		Self {
			slots: Vec::new(),
			index: HashMap::new(),
			hand: 0,
			capacity: capacity.max(1),
			hasher: RandomState::new(),
		}
	}

	fn get(&mut self, key: &QueryKey) -> Option<&mut Entry> {
		let index = *self.index.get(&self.hasher.hash_one(key))?;
		let entry = &mut self.slots[index];
		let is_same = entry.flags == key.flags() && key.is_for(entry.response.message().question());
		is_same.then_some(entry)
	}

	fn put(&mut self, key: &QueryKey, response: Response, stored_at: Instant, ttl: u32) {
		let hash = self.hasher.hash_one(key);
		let entry = Entry {
			hash,
			flags: key.flags(),
			response,
			stored_at,
			ttl,
			is_used: false,
		};
		if let Some(&index) = self.index.get(&hash) {
			self.slots[index] = entry;
		} else if self.slots.len() < self.capacity {
			self.index.insert(hash, self.slots.len());
			self.slots.push(entry);
		} else {
			let index = self.next_evicted();
			self.index.remove(&self.slots[index].hash);
			self.index.insert(hash, index);
			self.slots[index] = entry;
		}
	}

	/// the slot whose entry should make room for another one.
	fn next_evicted(&mut self) -> usize {
		loop {
			let index = self.hand % self.slots.len();
			self.hand = index + 1;
			if !std::mem::take(&mut self.slots[index].is_used) {
				return index;
			}
		}
	}

	/// changes the capacity, dropping entries that exceed it.
	fn resize(&mut self, capacity: usize) {
		self.capacity = capacity.max(1);
		if self.slots.len() > self.capacity {
			self.slots.truncate(self.capacity);
			self.slots.shrink_to_fit();
			self.index = self.slots.iter().map(|entry| entry.hash).zip(0..).collect();
		}
	}

	fn clear(&mut self) {
		self.slots = Vec::new();
		self.index = HashMap::new();
	}
}

/// freshness of a cache hit.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HitFreshness {
	/// within its TTL.
	Fresh,
	/// past TTL but within the serve-stale window: serve now, but the caller
	/// must kick off a background refresh to re-populate the entry.
	Stale,
}

/// result of a cache lookup.
#[derive(Debug, Clone)]
pub struct CacheHit {
	/// the response as it was inserted.
	pub response: Response,
	/// remaining TTL in seconds, to be applied to every record.
	pub ttl: u32,
	/// whether the entry is within its TTL.
	pub freshness: HitFreshness,
}

// #endregion

// #region settings

/// tuning for a [`DnsCache`].
#[derive(Debug, Clone, Copy)]
pub struct CacheSettings {
	/// whether the cache stores and serves anything.
	pub enabled: bool,
	/// maximum entries; treated as at least one.
	pub capacity: usize,
	/// lower TTL clamp in seconds.
	pub min_ttl: u32,
	/// upper TTL clamp in seconds; 0 means "no upper clamp".
	pub max_ttl: u32,
	/// serve-stale window in seconds; 0 disables it.
	pub stale_max_age: u32,
}

impl CacheSettings {
	/// clamps a TTL, returning `None` if nothing is left of it.
	fn clamp_ttl(&self, ttl: u32) -> Option<u32> {
		let max = if self.max_ttl == 0 {
			u32::MAX
		} else {
			self.max_ttl
		};
		Some(ttl.max(self.min_ttl).min(max)).filter(|&ttl| ttl > 0)
	}
}

impl Default for CacheSettings {
	fn default() -> Self {
		Self {
			enabled: true,
			capacity: 10_000,
			min_ttl: 0,
			max_ttl: 0,
			stale_max_age: 0,
		}
	}
}

// #endregion

// #region cache

/// lifetime cache counters.
#[derive(Clone, Copy, Debug, Default)]
pub struct CacheCounters {
	/// lookups served from cache, including stale ones.
	pub hits: u64,
	/// lookups that found nothing servable.
	pub misses: u64,
	/// hits served past their TTL.
	pub stale_hits: u64,
	/// background refreshes dispatched for stale hits.
	pub refreshes: u64,
	/// background refreshes that failed.
	pub refresh_failures: u64,
}

struct State {
	entries: Entries,
	settings: CacheSettings,
	counters: CacheCounters,
}

/// TTL-aware DNS cache.
pub struct DnsCache {
	// one lock serves millions of lookups per second, far beyond any home network.
	state: Mutex<State>,
}

impl DnsCache {
	/// creates an empty cache.
	pub fn new(settings: CacheSettings) -> Self {
		Self {
			state: Mutex::new(State {
				entries: Entries::new(settings.capacity),
				settings,
				counters: CacheCounters::default(),
			}),
		}
	}

	/// applies new tuning at runtime, evicting entries if the capacity shrinks and clearing the
	/// cache if it is disabled.
	pub fn reconfigure(&self, settings: CacheSettings) {
		let mut state = self.state.lock();
		state.entries.resize(settings.capacity);
		if !settings.enabled {
			state.entries.clear();
		}
		state.settings = settings;
	}

	/// whether the cache stores and serves anything.
	pub fn is_enabled(&self) -> bool {
		self.state.lock().settings.enabled
	}

	/// number of entries.
	pub fn len(&self) -> usize {
		self.state.lock().entries.slots.len()
	}

	/// whether the cache holds no entries.
	pub fn is_empty(&self) -> bool {
		self.len() == 0
	}

	/// returns all lifetime counters.
	pub fn counters(&self) -> CacheCounters {
		self.state.lock().counters
	}

	/// records a dispatched background refresh.
	pub fn note_refresh_started(&self) {
		self.state.lock().counters.refreshes += 1;
	}

	/// records a failed background refresh.
	pub fn note_refresh_failed(&self) {
		self.state.lock().counters.refresh_failures += 1;
	}

	/// restores lifetime counters.
	pub fn seed_counters(&self, counters: CacheCounters) {
		self.state.lock().counters = counters;
	}

	/// resets lifetime counters.
	pub fn reset_counters(&self) {
		self.seed_counters(CacheCounters::default());
	}

	/// looks up a response that is not too old to serve.
	pub fn get(&self, key: &QueryKey) -> Option<CacheHit> {
		let mut state = self.state.lock();
		let state = &mut *state;
		if !state.settings.enabled {
			return None;
		}
		let Some(entry) = state.entries.get(key) else {
			state.counters.misses += 1;
			return None;
		};
		let age = entry.age_secs();
		let (ttl, freshness) = if age < entry.ttl {
			(entry.ttl - age, HitFreshness::Fresh)
		} else if age - entry.ttl < state.settings.stale_max_age {
			state.counters.stale_hits += 1;
			(STALE_SERVE_TTL, HitFreshness::Stale)
		} else {
			state.counters.misses += 1;
			return None;
		};
		entry.is_used = true;
		state.counters.hits += 1;
		Some(CacheHit {
			response: entry.response.clone(),
			ttl,
			freshness,
		})
	}

	/// stores a response, unless it must not be cached.
	pub fn insert(&self, key: &QueryKey, response: Response) {
		let Some(ttl) = cache_ttl(&response.message()) else {
			return;
		};
		let mut state = self.state.lock();
		if !state.settings.enabled {
			return;
		}
		let Some(ttl) = state.settings.clamp_ttl(ttl) else {
			return;
		};
		state.entries.put(key, response, Instant::now(), ttl);
	}
}

// #endregion

// #region snapshots

/// snapshot format marker. change the suffix on format changes.
const SNAPSHOT_MAGIC: &[u8; 8] = b"BLWKCSN3";

fn unix_secs() -> u64 {
	SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.map(|d| d.as_secs())
		.unwrap_or(0)
}

/// a stored entry as read from a snapshot.
struct SnapshotRecord<'a> {
	flags: KeyFlags,
	age: u32,
	ttl: u32,
	response: &'a [u8],
}

/// reads one record, also returning the data after it.
fn read_record(data: &[u8]) -> Option<(SnapshotRecord<'_>, &[u8])> {
	let ([flags], data) = data.split_first_chunk()?;
	let (age, data) = data.split_first_chunk()?;
	let (ttl, data) = data.split_first_chunk()?;
	let (len, data) = data.split_first_chunk()?;
	let (response, data) = data.split_at_checked(usize::from(u16::from_le_bytes(*len)))?;
	let record = SnapshotRecord {
		flags: KeyFlags::from_bits(*flags),
		age: u32::from_le_bytes(*age),
		ttl: u32::from_le_bytes(*ttl),
		response,
	};
	Some((record, data))
}

impl DnsCache {
	/// serializes live entries for restart persistence.
	pub fn export_snapshot(&self) -> Vec<u8> {
		let mut out = SNAPSHOT_MAGIC.to_vec();
		out.extend(unix_secs().to_le_bytes());
		let state = self.state.lock();
		for entry in &state.entries.slots {
			let age = entry.age_secs();
			let is_dead = age >= entry.ttl.saturating_add(state.settings.stale_max_age);
			let Some(len) = u16::try_from(entry.response.bytes().len())
				.ok()
				.filter(|_| !is_dead)
			else {
				continue;
			};
			out.push(entry.flags.bits());
			out.extend(age.to_le_bytes());
			out.extend(entry.ttl.to_le_bytes());
			out.extend(len.to_le_bytes());
			out.extend_from_slice(entry.response.bytes());
		}
		out
	}

	/// restores live entries from an exported snapshot, up to the first corrupt one. returns how many
	/// were restored.
	pub fn import_snapshot(&self, data: &[u8]) -> usize {
		let Some(data) = data.strip_prefix(SNAPSHOT_MAGIC) else {
			return 0;
		};
		let Some((taken_at, mut data)) = data.split_first_chunk() else {
			return 0;
		};
		let elapsed = unix_secs().saturating_sub(u64::from_le_bytes(*taken_at));
		let mut state = self.state.lock();
		if !state.settings.enabled {
			return 0;
		}
		let stale_max_age = u64::from(state.settings.stale_max_age);
		let mut restored = 0;
		while let Some((record, rest)) = read_record(data) {
			data = rest;
			let Some(response) = Response::from_bytes(record.response) else {
				break;
			};
			let age = u64::from(record.age) + elapsed;
			let stored_at = Instant::now().checked_sub(Duration::from_secs(age));
			let is_live = age < u64::from(record.ttl) + stale_max_age;
			let Some(stored_at) = stored_at.filter(|_| is_live) else {
				continue;
			};
			let key = QueryKey::new(response.message().question(), record.flags);
			state.entries.put(&key, response, stored_at, record.ttl);
			restored += 1;
		}
		restored
	}
}

// #endregion

#[cfg(test)]
mod tests {
	use bulwark_wire::consts::{RCODE_NOERROR, RCODE_NXDOMAIN, RCODE_SERVFAIL, TYPE_A};
	use bulwark_wire::response::Synthesized;

	use super::*;

	fn key(name: &str) -> QueryKey {
		QueryKey::for_name(name, TYPE_A).unwrap()
	}

	fn answer(name: &str, ttl: u32) -> Response {
		Synthesized::new(&key(name), RCODE_NOERROR)
			.answer(TYPE_A, ttl, &[1, 2, 3, 4])
			.finish()
	}

	fn cache_with(settings: CacheSettings) -> DnsCache {
		DnsCache::new(CacheSettings {
			capacity: 100,
			..settings
		})
	}

	fn stale_cache(stale_max_age: u32) -> DnsCache {
		cache_with(CacheSettings {
			stale_max_age,
			..Default::default()
		})
	}

	fn age_by(cache: &DnsCache, name: &str, secs: u64) {
		let mut state = cache.state.lock();
		let entry = state.entries.get(&key(name)).unwrap();
		entry.stored_at = Instant::now() - Duration::from_secs(secs);
	}

	#[test]
	fn remaining_ttl_decreases() {
		let cache = cache_with(CacheSettings::default());
		cache.insert(&key("a.com"), answer("a.com", 100));
		age_by(&cache, "a.com", 40);
		let hit = cache.get(&key("a.com")).unwrap();
		assert_eq!(hit.freshness, HitFreshness::Fresh);
		assert_eq!(hit.ttl, 60);
		assert_eq!(hit.response, answer("a.com", 100));
		age_by(&cache, "a.com", 100);
		assert!(cache.get(&key("a.com")).is_none());
	}

	#[test]
	fn ttl_clamps() {
		let cache = cache_with(CacheSettings {
			min_ttl: 60,
			max_ttl: 100,
			..Default::default()
		});
		for (name, ttl, expected) in [("low.com", 0, 60), ("high.com", 100_000, 100)] {
			cache.insert(&key(name), answer(name, ttl));
			assert_eq!(cache.get(&key(name)).unwrap().ttl, expected);
		}
	}

	#[test]
	fn caches_only_what_it_may() {
		let cache = cache_with(CacheSettings::default());
		let empty = |rcode| Synthesized::new(&key("a.com"), rcode).finish();
		cache.insert(&key("a.com"), empty(RCODE_SERVFAIL));
		cache.insert(&key("a.com"), answer("a.com", 0));
		assert!(cache.get(&key("a.com")).is_none());
		cache.insert(&key("a.com"), empty(RCODE_NXDOMAIN));
		assert!(cache.get(&key("a.com")).is_some());
	}

	#[test]
	fn reconfigure_disables_and_clears() {
		let cache = cache_with(CacheSettings::default());
		cache.insert(&key("a.com"), answer("a.com", 100));
		assert_eq!(cache.len(), 1);
		cache.reconfigure(CacheSettings {
			enabled: false,
			..Default::default()
		});
		assert!(cache.is_empty());
		cache.insert(&key("a.com"), answer("a.com", 100));
		assert!(cache.get(&key("a.com")).is_none());
	}

	#[test]
	fn evicts_unused_entries_first() {
		let cache = DnsCache::new(CacheSettings {
			capacity: 2,
			..Default::default()
		});
		cache.insert(&key("a.com"), answer("a.com", 100));
		cache.insert(&key("b.com"), answer("b.com", 100));
		cache.get(&key("a.com")).unwrap();
		cache.insert(&key("c.com"), answer("c.com", 100));
		assert!(cache.get(&key("a.com")).is_some());
		assert!(cache.get(&key("b.com")).is_none());
	}

	#[test]
	fn keeps_its_bounds_when_entries_come_and_go() {
		let settings = |capacity| CacheSettings {
			capacity,
			..Default::default()
		};
		let cache = DnsCache::new(settings(50));
		for i in 0..1000 {
			let name = format!("n{i}.com");
			cache.insert(&key(&name), answer(&name, 100));
			assert!(cache.get(&key(&name)).is_some(), "the newest is kept");
			cache.insert(&key("n0.com"), answer("n0.com", 100));
		}
		assert_eq!(cache.len(), 50);
		cache.reconfigure(settings(10));
		assert_eq!(cache.len(), 10);
		let entries = &cache.state.lock().entries;
		assert_eq!(entries.index.len(), 10);
		for (hash, index) in &entries.index {
			assert_eq!(entries.slots[*index].hash, *hash);
		}
	}

	#[test]
	fn keys_differing_only_in_flags_are_kept_apart() {
		let cache = cache_with(CacheSettings::default());
		cache.insert(&key("a.com"), answer("a.com", 100));
		let flags = KeyFlags {
			dnssec_ok: true,
			..Default::default()
		};
		let flagged = QueryKey::new(key("a.com").question(), flags);
		assert!(cache.get(&flagged).is_none());
	}

	#[test]
	fn serves_stale_within_the_window() {
		let cache = stale_cache(3600);
		cache.insert(&key("a.com"), answer("a.com", 1));
		age_by(&cache, "a.com", 10);
		let hit = cache.get(&key("a.com")).unwrap();
		assert_eq!(hit.freshness, HitFreshness::Stale);
		assert_eq!(hit.ttl, STALE_SERVE_TTL);
		age_by(&cache, "a.com", 7200);
		assert!(cache.get(&key("a.com")).is_none());

		let c = cache.counters();
		assert_eq!((c.hits, c.stale_hits, c.misses), (1, 1, 1));
	}

	#[test]
	fn snapshot_round_trips() {
		let cache = stale_cache(3600);
		let flagged = QueryKey::new(
			key("flags.com").question(),
			KeyFlags {
				dnssec_ok: true,
				checking_disabled: true,
			},
		);
		cache.insert(&flagged, answer("flags.com", 100));
		for name in ["fresh.com", "stale.com", "dead.com"] {
			cache.insert(&key(name), answer(name, 100));
		}
		age_by(&cache, "stale.com", 200);
		age_by(&cache, "dead.com", 7200);
		let blob = cache.export_snapshot();

		let restored = stale_cache(3600);
		assert_eq!(restored.import_snapshot(&blob), 3);
		let hit = restored.get(&key("fresh.com")).unwrap();
		assert_eq!(hit.response, answer("fresh.com", 100));
		assert!((95..=100).contains(&hit.ttl));
		let stale = restored.get(&key("stale.com")).unwrap();
		assert_eq!(stale.freshness, HitFreshness::Stale);
		assert!(restored.get(&flagged).is_some());
		assert!(restored.get(&key("flags.com")).is_none());
	}

	#[test]
	fn snapshot_import_survives_corruption() {
		let cache = cache_with(CacheSettings::default());
		for name in ["a.com", "b.com"] {
			cache.insert(&key(name), answer(name, 100));
		}
		let blob = cache.export_snapshot();
		let import = |data: &[u8]| cache_with(CacheSettings::default()).import_snapshot(data);
		let disabled = cache_with(CacheSettings {
			enabled: false,
			..Default::default()
		});
		assert_eq!(disabled.import_snapshot(&blob), 0);
		assert_eq!(import(&blob[..blob.len() - 1]), 1, "keeps what is intact");
		assert_eq!(import(b""), 0);
		assert_eq!(import(b"not a snapshot at all"), 0);
	}
}
