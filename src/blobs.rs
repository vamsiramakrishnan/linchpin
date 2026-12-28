//! Fact files kept next to the SQLite database, each named by its SHA-256.

use crate::facts::{EncodedFacts, FactFile};
use crate::model::{sha256_hex, LinchpinError, Result};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

/// Compressed bytes of the files kept decoded. In memory a file takes about nine times as much.
const MAX_OPEN_BYTES: usize = 32 << 20;

fn storage(why: impl std::fmt::Display) -> LinchpinError {
    LinchpinError::Storage(why.to_string())
}

#[derive(Default)]
struct Open {
    /// Decoded file, compressed size, and when it was last used.
    files: HashMap<String, (Arc<FactFile>, usize, u64)>,
    clock: u64,
}

impl Open {
    fn get(&mut self, sha256: &str) -> Option<Arc<FactFile>> {
        self.clock += 1;
        let (file, _, used) = self.files.get_mut(sha256)?;
        *used = self.clock;
        Some(file.clone())
    }

    /// Keep a file, and drop the least recently used ones that no longer fit.
    fn keep(&mut self, sha256: &str, file: Arc<FactFile>, size: usize, max: usize) {
        self.clock += 1;
        self.files
            .insert(sha256.to_string(), (file, size, self.clock));
        while self.files.len() > 1 && self.files.values().map(|f| f.1).sum::<usize>() > max {
            let oldest = self.files.iter().min_by_key(|(_, f)| f.2);
            let Some(oldest) = oldest.map(|(sha, _)| sha.clone()) else {
                break;
            };
            self.files.remove(&oldest);
        }
    }
}

pub struct FactFiles {
    /// `None` for an in-memory database, whose files live in `memory`.
    dir: Option<PathBuf>,
    memory: Mutex<HashMap<String, Vec<u8>>>,
    open: Mutex<Open>,
}

fn lock<T>(m: &Mutex<T>) -> Result<MutexGuard<'_, T>> {
    m.lock().map_err(|_| storage("fact file lock poisoned"))
}

impl FactFiles {
    /// Files for the database at `path`, or in memory without one.
    pub fn new(database: Option<&Path>) -> Self {
        Self {
            dir: database.map(|path| {
                let mut dir = path.as_os_str().to_owned();
                dir.push(".blobs");
                PathBuf::from(dir).join("sha256")
            }),
            memory: Mutex::default(),
            open: Mutex::default(),
        }
    }

    /// Store a file so that it survives a crash. Call this before committing a row that names it.
    pub fn put(&self, facts: &EncodedFacts) -> Result<()> {
        let Some(dir) = &self.dir else {
            lock(&self.memory)?.insert(facts.sha256.clone(), facts.bytes.clone());
            return Ok(());
        };
        let path = dir.join(format!("{}.lpf", facts.sha256));
        // Reuse a file only if it is intact.
        if fs::read(&path).is_ok_and(|old| sha256_hex(&old) == facts.sha256) {
            return Ok(());
        }
        fs::create_dir_all(dir)?;
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        file.write_all(&facts.bytes)?;
        file.as_file().sync_all()?;
        file.persist(&path).map_err(|e| storage(e.error))?;
        // The rename itself is durable only once the directory is.
        #[cfg(unix)]
        File::open(dir)?.sync_all()?;
        Ok(())
    }

    /// Open a file. A missing or damaged one is an error, because treating it as empty would hide
    /// facts.
    pub fn get(&self, sha256: &str) -> Result<Arc<FactFile>> {
        if let Some(file) = lock(&self.open)?.get(sha256) {
            return Ok(file);
        }
        let bytes = match &self.dir {
            Some(dir) => {
                let path = dir.join(format!("{sha256}.lpf"));
                fs::read(&path).map_err(|e| {
                    storage(format!(
                        "cannot read fact file {}: {e}. It must stay next to its database",
                        path.display()
                    ))
                })?
            }
            None => lock(&self.memory)?
                .get(sha256)
                .cloned()
                .ok_or_else(|| storage(format!("no fact file {sha256}")))?,
        };
        let file = Arc::new(FactFile::decode(&bytes, sha256)?);
        lock(&self.open)?.keep(sha256, file.clone(), bytes.len(), MAX_OPEN_BYTES);
        Ok(file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_least_recently_used_files_are_dropped_first() {
        let mut open = Open::default();
        for name in ["a", "b", "c"] {
            open.keep(name, Arc::default(), 10, 30);
        }
        assert!(open.get("a").is_some());
        open.keep("d", Arc::default(), 10, 30);
        let kept = |open: &Open| {
            let mut names: Vec<String> = open.files.keys().cloned().collect();
            names.sort();
            names.concat()
        };
        assert_eq!(kept(&open), "acd");
        // A file that is too large on its own is still kept, alone.
        open.keep("e", Arc::default(), 99, 30);
        assert_eq!(kept(&open), "e");
    }

    #[test]
    fn a_damaged_or_missing_file_is_an_error_until_it_is_stored_again() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("db.sqlite");
        let facts = FactFile::default().encode().unwrap();
        let path = dir
            .path()
            .join("db.sqlite.blobs/sha256")
            .join(format!("{}.lpf", facts.sha256));
        let read = || FactFiles::new(Some(&db)).get(&facts.sha256);
        assert!(read().unwrap_err().to_string().contains("next to"));
        for damage in [&facts.bytes[..facts.bytes.len() - 1], b""] {
            FactFiles::new(Some(&db)).put(&facts).unwrap();
            assert!(read().is_ok());
            fs::write(&path, damage).unwrap();
            assert!(read().is_err());
        }
        assert!(FactFiles::new(None).get(&facts.sha256).is_err());
    }
}
