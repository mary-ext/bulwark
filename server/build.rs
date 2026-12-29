//! lists the files of the separately built web bundle, for embedding them.

use std::fmt::Write;
use std::path::{Path, PathBuf};
use std::{env, fs, io};

fn main() -> io::Result<()> {
	let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("set by Cargo"));
	let dist = manifest.join("../web/dist");
	// Cargo watches for changes only below a directory that exists.
	fs::create_dir_all(&dist)?;
	println!("cargo:rerun-if-changed={}", dist.display());

	let mut table = String::from("&[\n");
	for path in files(&dist)? {
		let name = path.strip_prefix(&dist).expect("found below it");
		let name = name.to_string_lossy().replace('\\', "/");
		let path = path.canonicalize()?;
		writeln!(table, "\t({name:?}, include_bytes!({path:?})),").expect("writing to a string");
	}
	table.push(']');

	if !dist.join("index.html").exists() {
		println!(
            "cargo:warning=web/dist has no UI bundle — embedding the \"UI not built\" placeholder. \
             Build the front-end first (`mise run web` or `cd web && pnpm install && pnpm build`)."
        );
	}
	let out = PathBuf::from(env::var_os("OUT_DIR").expect("set by Cargo"));
	fs::write(out.join("assets.rs"), table)
}

/// finds all files below a directory, except hidden ones.
fn files(dir: &Path) -> io::Result<Vec<PathBuf>> {
	let mut found = Vec::new();
	for entry in fs::read_dir(dir)? {
		let entry = entry?;
		if entry.file_name().to_string_lossy().starts_with('.') {
			continue;
		}
		if entry.file_type()?.is_dir() {
			found.extend(files(&entry.path())?);
		} else {
			found.push(entry.path());
		}
	}
	found.sort();
	Ok(found)
}
