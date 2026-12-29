//! numbered, append-only byte sequences that a query log is divided into.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use parking_lot::Mutex;

/// length at which files are divided, and so the longest that a segment gets before its last batch.
pub const MAX_SEGMENT_LEN: u64 = 8 << 20;

/// segments kept in memory are shorter, and only the latest ones are kept.
const MAX_MEMORY_SEGMENT_LEN: u64 = 1 << 20;
pub const MAX_MEMORY_SEGMENTS: usize = 8;

/// where segments are kept.
pub enum Segments {
	/// one file per segment, in a directory of their own.
	Files(PathBuf),
	/// only in memory.
	Memory(Mutex<BTreeMap<u32, Vec<u8>>>),
}

const EXTENSION: &str = "log";

fn file_path(dir: &Path, segment: u32) -> PathBuf {
	dir.join(format!("{segment:010}.{EXTENSION}"))
}

fn segment_of(path: &Path) -> Option<u32> {
	let is_segment = path.extension().is_some_and(|e| e == EXTENSION);
	let number = path.file_stem()?.to_str()?;
	number.parse().ok().filter(|_| is_segment)
}

/// treats a missing file as an empty one, since segments may be removed at any time.
fn or_missing<T: Default>(result: io::Result<T>) -> io::Result<T> {
	match result {
		Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(T::default()),
		other => other,
	}
}

impl Segments {
	/// length at which another segment should be started.
	pub fn max_len(&self) -> u64 {
		match self {
			Self::Files(_) => MAX_SEGMENT_LEN,
			Self::Memory(_) => MAX_MEMORY_SEGMENT_LEN,
		}
	}

	/// removes the oldest segments if there are more than may be kept in memory.
	pub fn remove_excess(&self) {
		if let Self::Memory(segments) = self {
			let mut segments = segments.lock();
			while segments.len() > MAX_MEMORY_SEGMENTS {
				segments.pop_first();
			}
		}
	}

	/// numbers of the existing segments, in ascending order.
	pub fn list(&self) -> io::Result<Vec<u32>> {
		match self {
			Self::Files(dir) => {
				let mut segments = Vec::new();
				for entry in fs::read_dir(dir)? {
					segments.extend(segment_of(&entry?.path()));
				}
				segments.sort_unstable();
				Ok(segments)
			}
			Self::Memory(segments) => Ok(segments.lock().keys().copied().collect()),
		}
	}

	/// length of a segment, or 0 if it does not exist.
	pub fn len(&self, segment: u32) -> io::Result<u64> {
		match self {
			Self::Files(dir) => {
				or_missing(fs::metadata(file_path(dir, segment)).map(|metadata| metadata.len()))
			}
			Self::Memory(segments) => {
				let segments = segments.lock();
				Ok(segments.get(&segment).map_or(0, |data| data.len() as u64))
			}
		}
	}

	/// reads up to `len` bytes at an offset. returns fewer if the segment ends before.
	pub fn read(&self, segment: u32, offset: u64, len: u64) -> io::Result<Vec<u8>> {
		match self {
			Self::Files(dir) => or_missing((|| {
				let mut file = File::open(file_path(dir, segment))?;
				file.seek(SeekFrom::Start(offset))?;
				let mut data = Vec::with_capacity(usize::try_from(len).unwrap_or_default());
				file.take(len).read_to_end(&mut data)?;
				Ok(data)
			})()),
			Self::Memory(segments) => {
				let segments = segments.lock();
				let data = segments.get(&segment).map_or(&[][..], Vec::as_slice);
				let clamp =
					|at: u64| usize::try_from(at).map_or(data.len(), |at| at.min(data.len()));
				Ok(data[clamp(offset)..clamp(offset.saturating_add(len))].to_vec())
			}
		}
	}

	/// writes at an offset, which must not be past the end. creates the segment if it does not exist.
	pub fn write(&self, segment: u32, offset: u64, data: &[u8]) -> io::Result<()> {
		match self {
			Self::Files(dir) => {
				let mut file = OpenOptions::new()
					.write(true)
					.create(true)
					.truncate(false)
					.open(file_path(dir, segment))?;
				file.seek(SeekFrom::Start(offset))?;
				file.write_all(data)
			}
			Self::Memory(segments) => {
				let mut segments = segments.lock();
				let stored = segments.entry(segment).or_default();
				stored.truncate(usize::try_from(offset).unwrap_or(usize::MAX));
				stored.extend_from_slice(data);
				Ok(())
			}
		}
	}

	/// waits until a segment is safe from a power cut.
	pub fn sync(&self, segment: u32) -> io::Result<()> {
		match self {
			Self::Files(dir) => {
				or_missing(File::open(file_path(dir, segment)).and_then(|file| file.sync_data()))
			}
			Self::Memory(_) => Ok(()),
		}
	}

	/// cuts a segment to `len` bytes.
	pub fn truncate(&self, segment: u32, len: u64) -> io::Result<()> {
		match self {
			Self::Files(dir) => {
				let file = OpenOptions::new()
					.write(true)
					.open(file_path(dir, segment))?;
				file.set_len(len)
			}
			Self::Memory(_) => self.write(segment, len, &[]),
		}
	}

	/// removes a segment, if it exists.
	pub fn remove(&self, segment: u32) -> io::Result<()> {
		match self {
			Self::Files(dir) => or_missing(fs::remove_file(file_path(dir, segment))),
			Self::Memory(segments) => {
				segments.lock().remove(&segment);
				Ok(())
			}
		}
	}
}
