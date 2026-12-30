//! Fact files kept next to the SQLite database, each named by its SHA-256.

use crate::facts::{EncodedFacts, FactFile};
use crate::model::{sha256_hex, LinchpinError, Result, SkippedFileRecord};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

/// Compressed bytes of the files kept decoded. In memory a file takes about nine times as much.
const MAX_OPEN_BYTES: usize = 64 << 20;
/// The same for the lists of files that maps leave out, each kept without the rest of its file.
const MAX_LIST_BYTES: usize = 8 << 20;

fn storage(why: impl std::fmt::Display) -> LinchpinError {
    LinchpinError::Storage(why.to_string())
}

/// Name, contents and compressed size of what was decoded, the least recently used first.
struct Open<T>(Vec<(String, Arc<T>, usize)>);

impl<T> Default for Open<T> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T> Open<T> {
    fn get(&mut self, sha256: &str) -> Option<Arc<T>> {
        let at = self.0.iter().position(|f| f.0 == sha256)?;
        let entry = self.0.remove(at);
        let file = entry.1.clone();
        self.0.push(entry);
        Some(file)
    }

    /// Keep a file, and drop the least recently used ones that no longer fit.
    fn keep(&mut self, sha256: &str, file: Arc<T>, size: usize, max: usize) {
        self.0.retain(|f| f.0 != sha256);
        self.0.push((sha256.to_string(), file, size));
        while self.0.len() > 1 && self.0.iter().map(|f| f.2).sum::<usize>() > max {
            self.0.remove(0);
        }
    }
}

pub struct FactFiles {
    /// The database and the folder for its files. `None` for an in-memory database, whose files
    /// live in `memory`.
    disk: Option<(PathBuf, PathBuf)>,
    memory: Mutex<HashMap<String, Vec<u8>>>,
    open: Mutex<Open<FactFile>>,
    lists: Mutex<Open<Vec<SkippedFileRecord>>>,
}

fn lock<T>(m: &Mutex<T>) -> Result<MutexGuard<'_, T>> {
    m.lock().map_err(|_| storage("fact file lock poisoned"))
}

/// Let the users who may read the database read `file`, and nobody else.
fn share_like(database: &Path, file: &File) -> Result<()> {
    let like = fs::metadata(database)?;
    #[cfg(not(unix))]
    let permissions = like.permissions();
    #[cfg(unix)]
    let permissions = {
        use std::os::unix::fs::{fchown, MetadataExt, PermissionsExt};
        // Only root may change the owner. Others may still pick a group they belong to.
        if fchown(file, Some(like.uid()), Some(like.gid())).is_err() {
            // If this fails too, the mode below allows for it.
            let _ = fchown(file, None, Some(like.gid()));
        }
        let same_group = file.metadata()?.gid() == like.gid();
        fs::Permissions::from_mode(shared_mode(like.mode(), same_group))
    };
    file.set_permissions(permissions)?;
    Ok(())
}

/// The mode for a file that copies a database's access. In another group, a user in either group
/// could gain access, so group and others get only what the database gives to both.
#[cfg(unix)]
fn shared_mode(database: u32, same_group: bool) -> u32 {
    if same_group {
        return database & 0o777;
    }
    let both = database & (database >> 3) & 0o7;
    (database & 0o700) + both * 0o11
}

impl FactFiles {
    /// Files for the database at `path`, or in memory without one.
    pub fn new(database: Option<&Path>) -> Self {
        Self {
            disk: database.map(|path| {
                let mut dir = path.as_os_str().to_owned();
                dir.push(".blobs");
                (path.to_path_buf(), PathBuf::from(dir).join("sha256"))
            }),
            memory: Mutex::default(),
            open: Mutex::default(),
            lists: Mutex::default(),
        }
    }

    /// Store a file so that it survives a crash. Call this before committing a row that names it.
    pub fn put(&self, facts: &EncodedFacts) -> Result<()> {
        self.write(
            &format!("{}.lpf", facts.sha256),
            &facts.sha256,
            &facts.bytes,
        )
    }

    /// Store a piece of text, as `put` does.
    pub fn put_text(&self, sha256: &str, bytes: &[u8]) -> Result<()> {
        self.write(&format!("{sha256}.text"), sha256, bytes)
    }

    fn write(&self, name: &str, sha256: &str, bytes: &[u8]) -> Result<()> {
        let Some((database, dir)) = &self.disk else {
            lock(&self.memory)?.insert(name.to_string(), bytes.to_vec());
            return Ok(());
        };
        let path = dir.join(name);
        // Reuse a file only if it is intact.
        if fs::read(&path).is_ok_and(|old| sha256_hex(&old) == sha256) {
            return Ok(());
        }
        fs::create_dir_all(dir)?;
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        file.write_all(bytes)?;
        // A temporary file is private, but whoever may read the database needs its facts too.
        share_like(database, file.as_file())?;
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
        let bytes = self.read(&format!("{sha256}.lpf"))?;
        let file = Arc::new(FactFile::decode(&bytes, sha256)?);
        lock(&self.open)?.keep(sha256, file.clone(), bytes.len(), MAX_OPEN_BYTES);
        Ok(file)
    }

    /// The files that a map leaves out. This reads a small part of the map's file, because every
    /// question needs these lists, and from every map. Errors are as in `get`.
    pub fn skipped(&self, sha256: &str) -> Result<Arc<Vec<SkippedFileRecord>>> {
        if let Some(list) = lock(&self.lists)?.get(sha256) {
            return Ok(list);
        }
        let bytes = self.read(&format!("{sha256}.lpf"))?;
        let (list, size) = FactFile::decode_skipped(&bytes, sha256)?;
        let list = Arc::new(list);
        lock(&self.lists)?.keep(sha256, list.clone(), size, MAX_LIST_BYTES);
        Ok(list)
    }

    /// Read a piece of text. A missing or damaged one is an error, as in `get`.
    pub fn get_text(&self, sha256: &str) -> Result<Vec<u8>> {
        let bytes = self.read(&format!("{sha256}.text"))?;
        if sha256_hex(&bytes) != sha256 {
            return Err(storage(format!("text file {sha256} is damaged")));
        }
        Ok(bytes)
    }

    fn read(&self, name: &str) -> Result<Vec<u8>> {
        match &self.disk {
            Some((_, dir)) => {
                let path = dir.join(name);
                fs::read(&path).map_err(|e| {
                    storage(format!(
                        "cannot read {}: {e}. It must stay next to its database",
                        path.display()
                    ))
                })
            }
            None => lock(&self.memory)?
                .get(name)
                .cloned()
                .ok_or_else(|| storage(format!("no file {name}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facts::FactSource;
    use crate::model::Batch;
    use std::collections::BTreeSet;

    #[cfg(unix)]
    #[test]
    fn a_file_in_another_group_gives_nobody_more_access_than_the_database() {
        for (database, same, other) in [
            (0o100600, 0o600, 0o600),
            (0o100640, 0o640, 0o600),
            (0o100644, 0o644, 0o644),
            (0o100604, 0o604, 0o600),
            (0o100664, 0o664, 0o644),
        ] {
            assert_eq!(shared_mode(database, true), same);
            assert_eq!(shared_mode(database, false), other);
        }
    }

    #[test]
    fn the_least_recently_used_files_are_dropped_first() {
        let mut open = Open::default();
        for name in ["a", "b", "c"] {
            open.keep(name, Arc::default(), 10, 30);
        }
        assert!(open.get("a").is_some());
        open.keep("d", Arc::default(), 10, 30);
        let kept = |open: &Open<FactFile>| {
            let names: Vec<&str> = open.0.iter().map(|f| f.0.as_str()).collect();
            names.concat()
        };
        assert_eq!(kept(&open), "cad");
        open.keep("c", Arc::default(), 10, 30);
        assert_eq!(kept(&open), "adc");
        // A file that is too large on its own is still kept, alone.
        open.keep("e", Arc::default(), 99, 30);
        assert_eq!(kept(&open), "e");
    }

    #[test]
    fn files_stay_open_between_reads() {
        let files = FactFiles::new(None);
        let row =
            |target: &str| serde_json::json!({"repo": "o/r", "target": target, "commit": "c"});
        let left_out = SkippedFileRecord {
            path: "a_windows.go".into(),
            ..SkippedFileRecord::default()
        };
        let batch = Batch {
            skipped_files: vec![left_out],
            ..Batch::default()
        };
        let names = ["a", "b"].map(|target| {
            let row = row(target);
            let source = FactSource::from_row(&row, &batch).unwrap();
            let facts = FactFile::build(&source).unwrap().encode().unwrap();
            files.put(&facts).unwrap();
            facts.sha256
        });
        assert_eq!(names.iter().collect::<BTreeSet<_>>().len(), 2);
        let open = || names.each_ref().map(|name| files.get(name).unwrap());
        let (first, second) = (open(), open());
        assert!(first.iter().zip(&second).all(|(a, b)| Arc::ptr_eq(a, b)));
        let lists = || names.each_ref().map(|name| files.skipped(name).unwrap());
        let (first, second) = (lists(), lists());
        assert!(first.iter().zip(&second).all(|(a, b)| Arc::ptr_eq(a, b)));
        assert_eq!(*first[0], batch.skipped_files);
    }

    #[test]
    fn a_damaged_or_missing_file_is_an_error_until_it_is_stored_again() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("db.sqlite");
        fs::write(&db, "").unwrap();
        let facts = FactFile::default().encode().unwrap();
        let path = dir
            .path()
            .join("db.sqlite.blobs/sha256")
            .join(format!("{}.lpf", facts.sha256));
        let read = || {
            let files = FactFiles::new(Some(&db));
            let (all, list) = (files.get(&facts.sha256), files.skipped(&facts.sha256));
            assert_eq!(all.is_ok(), list.is_ok());
            all
        };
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
