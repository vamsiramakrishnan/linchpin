//! Search the text of loaded repositories.
//!
//! The text of a commit is kept in compressed pieces of about 1 MiB. Next to each piece, the
//! database has a small index of the three-letter groups in it, so a search opens only pieces that
//! can match. A piece ends at a file whose path decides it, so most pieces stay the same from one
//! commit to the next and are kept once.

use crate::auth::AuthorizedScope;
use crate::engine::scoped_commits;
use crate::model::{sha256_hex, Gap, LinchpinError, Result};
use crate::parallel::{cores, in_parallel};
use crate::search::{SearchMode, SearchRequest};
use crate::store::Store;
use regex::bytes::{Regex, RegexBuilder};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Component, Path};
use std::time::{Duration, Instant};

/// Larger files are left out, and counted.
const MAX_FILE_BYTES: u64 = 10 << 20;
const PIECE_BYTES: usize = 1 << 20;
/// No honest piece is larger than this once decompressed. A file grows up to three times when bytes
/// that aren't UTF-8 are replaced.
const MAX_PIECE_BYTES: usize = 64 << 20;
const INDEX_BITS: u32 = 18;
const INDEX_BYTES: usize = 1 << (INDEX_BITS - 3);
const MAX_SNIPPET: usize = 200;
/// How many pieces are searched before looking at the clock and the number of results again.
const PIECES_AT_ONCE: usize = 16;
const MAX_TIME: Duration = Duration::from_secs(10);

pub(crate) struct Piece {
    pub sha256: String,
    pub bytes: Vec<u8>,
    /// One bit for each group of three letters, which may share it with others.
    pub slots: Vec<u8>,
}

fn broken(why: impl std::fmt::Display) -> LinchpinError {
    LinchpinError::Storage(format!("damaged text piece: {why}"))
}

/// Which bit of an index stands for a group of three bytes. Letters count the same in both cases.
fn slot(group: &[u8]) -> usize {
    let mut number = [0; 4];
    for (to, from) in number.iter_mut().zip(group) {
        *to = from.to_ascii_lowercase();
    }
    (u32::from_le_bytes(number).wrapping_mul(0x9E37_79B1) >> (32 - INDEX_BITS)) as usize
}

fn index_of(raw: &[u8]) -> Vec<u8> {
    let mut index = vec![0; INDEX_BYTES];
    for group in raw.windows(3) {
        let slot = slot(group);
        index[slot / 8] |= 1 << (slot % 8);
    }
    index
}

/// Whether a piece with this index can hold all the groups. An index of the wrong size rules
/// nothing out.
pub(crate) fn may_hold(index: &[u8], slots: &[usize]) -> bool {
    index.len() != INDEX_BYTES || slots.iter().all(|s| index[s / 8] & (1 << (s % 8)) != 0)
}

fn push_field(raw: &mut Vec<u8>, field: &[u8]) -> Result<()> {
    let length = u32::try_from(field.len()).map_err(broken)?;
    raw.extend(length.to_le_bytes());
    raw.extend(field);
    Ok(())
}

fn cut_short() -> LinchpinError {
    broken("it ends too early")
}

/// Everything that `push_field` wrote: a path, its text, the next path, and so on.
fn fields(mut raw: &[u8]) -> Result<Vec<&str>> {
    let mut fields = Vec::new();
    while let Some((length, rest)) = raw.split_first_chunk::<4>() {
        let length = u32::from_le_bytes(*length) as usize;
        let (field, rest) = rest.split_at_checked(length).ok_or_else(cut_short)?;
        fields.push(std::str::from_utf8(field).map_err(broken)?);
        raw = rest;
    }
    if raw.is_empty() {
        Ok(fields)
    } else {
        Err(cut_short())
    }
}

fn seal(raw: &[u8]) -> Result<Piece> {
    let bytes = zstd::bulk::compress(raw, 3).map_err(broken)?;
    Ok(Piece {
        sha256: sha256_hex(&bytes),
        slots: index_of(raw),
        bytes,
    })
}

/// Every file under `dir`, by path. Links are not followed.
fn list_files(dir: &Path) -> Result<(BTreeSet<String>, u32)> {
    let mut files = BTreeSet::new();
    let mut unnamed = 0;
    let mut stack = vec![String::new()];
    while let Some(folder) = stack.pop() {
        for entry in fs::read_dir(dir.join(&folder))? {
            let entry = entry?;
            let kind = entry.file_type()?;
            let Ok(name) = entry.file_name().into_string() else {
                unnamed += 1;
                continue;
            };
            let path = match folder.as_str() {
                "" => name,
                _ => format!("{folder}/{name}"),
            };
            if kind.is_file() {
                files.insert(path);
            } else if kind.is_dir() && path != ".git" {
                stack.push(path);
            }
        }
    }
    Ok((files, unnamed))
}

/// The text of a file. None if it isn't text, and an error if it is but is too large.
fn read_text(path: &Path) -> Result<Option<std::result::Result<String, ()>>> {
    let mut file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.contains(&0) {
        return Ok(None);
    }
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Ok(Some(Err(())));
    }
    Ok(Some(Ok(String::from_utf8_lossy(&bytes).into_owned())))
}

/// Cut the text of every file under `dir` into pieces, and hand each to `keep`. Returns how many
/// files are left out, because they are too large or their path isn't UTF-8.
pub(crate) fn cut(dir: &Path, mut keep: impl FnMut(Piece) -> Result<()>) -> Result<u32> {
    let (files, mut left_out) = list_files(dir)?;
    let mut raw = Vec::new();
    for path in files {
        let text = match read_text(&dir.join(&path))? {
            None => continue,
            Some(Err(())) => {
                left_out += 1;
                continue;
            }
            Some(Ok(text)) => text,
        };
        push_field(&mut raw, path.as_bytes())?;
        push_field(&mut raw, text.as_bytes())?;
        let natural_end = sha256_hex(path.as_bytes()).starts_with(['0', '1']);
        if raw.len() >= PIECE_BYTES || (natural_end && raw.len() >= PIECE_BYTES / 4) {
            keep(seal(&raw)?)?;
            raw.clear();
        }
    }
    if !raw.is_empty() {
        keep(seal(&raw)?)?;
    }
    Ok(left_out)
}

/// What to look for, and the groups of three letters that every match has.
#[derive(Debug)]
struct Wanted {
    pattern: Regex,
    slots: Vec<usize>,
}

impl Wanted {
    /// Plain text without a capital letter also finds text with capitals.
    fn new(text: &str, is_regex: bool) -> Result<Self> {
        let usage = |why: String| LinchpinError::Usage(why);
        if text.trim().is_empty() || text.len() > 1024 {
            return Err(usage(
                "search needs 1..1024 nonblank characters".to_string(),
            ));
        }
        if text.contains(['\n', '\r']) {
            return Err(usage("search looks for text on one line".to_string()));
        }
        let pattern = if is_regex {
            RegexBuilder::new(text).multi_line(true).build()
        } else {
            // `unicode(false)` makes only the letters A to Z match in both cases, as in the index.
            RegexBuilder::new(&regex::escape(text))
                .unicode(false)
                .case_insensitive(!text.contains(|c: char| c.is_ascii_uppercase()))
                .build()
        };
        let slots = if is_regex {
            Vec::new()
        } else {
            text.as_bytes().windows(3).map(slot).collect()
        };
        Ok(Self {
            pattern: pattern.map_err(|e| usage(format!("not a regular expression: {e}")))?,
            slots,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Hit {
    file: String,
    line: usize,
    column: usize,
    text: String,
}

/// The line, cut to a readable length around the match.
fn snippet(line: &str, at: usize) -> String {
    let line = line.trim_end();
    if line.chars().count() <= MAX_SNIPPET {
        return line.to_string();
    }
    let before = line.char_indices().take_while(|(i, _)| *i < at).count();
    let skip = before.saturating_sub(MAX_SNIPPET / 4);
    line.chars().skip(skip).take(MAX_SNIPPET).collect()
}

/// The first `max` lines of a piece that match, in files whose path contains `path`.
fn hits_in(bytes: &[u8], wanted: &Wanted, path: &str, max: usize) -> Result<Vec<Hit>> {
    let raw = zstd::bulk::decompress(bytes, MAX_PIECE_BYTES).map_err(broken)?;
    let mut hits = Vec::new();
    for pair in fields(&raw)?.chunks(2) {
        let [file, text] = pair else {
            return Err(cut_short());
        };
        if text.is_empty() || !file.contains(path) {
            continue;
        }
        // The last line break ends a line. It doesn't start another one.
        let text = text.strip_suffix('\n').unwrap_or(text);
        let (mut from, mut line, mut counted) = (0, 1, 0);
        while let Some(found) = wanted.pattern.find_at(text.as_bytes(), from) {
            if hits.len() == max {
                return Ok(hits);
            }
            let at = found.start();
            line += text.as_bytes()[counted..at]
                .iter()
                .filter(|b| **b == b'\n')
                .count();
            counted = at;
            let start = text.as_bytes()[..at].iter().rposition(|b| *b == b'\n');
            let start = start.map_or(0, |i| i + 1);
            let end = text.as_bytes()[at..].iter().position(|b| *b == b'\n');
            let end = end.map_or(text.len(), |i| at + i);
            hits.push(Hit {
                file: file.to_string(),
                line,
                column: at - start + 1,
                text: snippet(&text[start..end], at - start),
            });
            from = end + 1;
            if from > text.len() {
                break;
            }
        }
    }
    Ok(hits)
}

/// The text of these files of a commit. A file without stored text is left out.
pub(crate) fn read_files(
    store: &dyn Store,
    repo: &str,
    commit: &str,
    paths: &BTreeSet<String>,
) -> Result<BTreeMap<String, String>> {
    if store.text(repo, commit)?.is_none() {
        return Ok(BTreeMap::new());
    }
    let mut pieces = BTreeSet::new();
    for path in paths {
        // A piece also holds the paths of its files.
        let slots: Vec<usize> = path.as_bytes().windows(3).map(slot).collect();
        pieces.extend(store.text_candidates(repo, commit, &slots)?);
    }
    let pieces: Vec<String> = pieces.into_iter().collect();
    let found = in_parallel(&pieces, cores(), |sha256| -> Result<Vec<_>> {
        let bytes = store.text_piece(sha256)?;
        let raw = zstd::bulk::decompress(&bytes, MAX_PIECE_BYTES).map_err(broken)?;
        let fields = fields(&raw)?;
        let files = fields
            .as_chunks()
            .0
            .iter()
            .map(|[path, text]| (*path, *text));
        let wanted = files.filter(|(path, _)| paths.contains(*path));
        Ok(wanted
            .map(|(path, text)| (path.to_string(), text.to_string()))
            .collect())
    });
    let found: Result<Vec<_>> = found.into_iter().collect();
    Ok(found?.into_iter().flatten().collect())
}

/// Write the text files of a commit under `to`. False if no text was loaded for it.
pub(crate) fn write_files(store: &dyn Store, repo: &str, commit: &str, to: &Path) -> Result<bool> {
    if store.text(repo, commit)?.is_none() {
        return Ok(false);
    }
    let pieces = store.text_candidates(repo, commit, &[])?;
    let done = in_parallel(&pieces, cores(), |sha256| -> Result<()> {
        let raw = zstd::bulk::decompress(&store.text_piece(sha256)?, MAX_PIECE_BYTES);
        for [path, text] in fields(&raw.map_err(broken)?)?.as_chunks().0 {
            let parts = Path::new(path).components();
            if !parts.into_iter().all(|p| matches!(p, Component::Normal(_))) {
                return Err(broken(format!("{path} is not inside the repository")));
            }
            let file = to.join(path);
            if let Some(folder) = file.parent() {
                fs::create_dir_all(folder)?;
            }
            fs::write(file, text)?;
        }
        Ok(())
    });
    done.into_iter().collect::<Result<()>>()?;
    Ok(true)
}

/// Find lines of text in the repositories of a view. This finds places to look at. It proves
/// nothing about who uses what, so the answer never counts as complete evidence.
pub fn run_text_search(
    store: &dyn Store,
    request: &SearchRequest<'_>,
    scope: &AuthorizedScope,
) -> Result<Value> {
    search_until(store, request, scope, Instant::now() + MAX_TIME)
}

fn search_until(
    store: &dyn Store,
    request: &SearchRequest<'_>,
    scope: &AuthorizedScope,
    deadline: Instant,
) -> Result<Value> {
    if !(1..=200).contains(&request.limit) {
        return Err(LinchpinError::Usage("limit must be 1..200".to_string()));
    }
    let regex = request.mode == SearchMode::Regex;
    let wanted = Wanted::new(request.text, regex)?;
    let commits = scoped_commits(store, request.view, request.repo, scope)?;
    let mut gaps: BTreeSet<Gap> = BTreeSet::new();
    if commits.is_empty() {
        let target = request.repo.unwrap_or(request.view);
        gaps.insert(Gap::new("UNINDEXED", target, "no selected repositories"));
    }
    let mut with_text = Vec::new();
    for (name, repo, commit) in &commits {
        let left_out = store.text(repo, commit)?;
        if left_out.is_some() {
            with_text.push((name, repo, commit));
        }
        let detail = match left_out {
            Some(0) => continue,
            Some(left_out) => format!("files too large to search (over 10 MiB): {left_out}"),
            None => "the text of this repository was not loaded".to_string(),
        };
        gaps.insert(Gap::new("INCOMPLETE_TEXT", name, detail));
    }

    let threads = cores();
    let path = request.path.unwrap_or_default();
    // One more than asked for shows whether there are more.
    let max = request.limit + 1;
    let mut results = Vec::new();
    'search: for (name, repo, commit) in with_text {
        let pieces = store.text_candidates(repo, commit, &wanted.slots)?;
        for some in pieces.chunks(PIECES_AT_ONCE) {
            if Instant::now() >= deadline {
                let detail = "the search took too long and stopped. Name a repository or a path";
                gaps.insert(Gap::new("INCOMPLETE_TEXT", request.view, detail));
                break 'search;
            }
            let found = in_parallel(some, threads, |sha256| {
                hits_in(&store.text_piece(sha256)?, &wanted, path, max)
            });
            for hits in found {
                results.extend(hits?.into_iter().map(|hit| {
                    json!({
                        "repo": name,
                        "commit": commit,
                        "file": hit.file,
                        "line": hit.line,
                        "column": hit.column,
                        "encoding": "utf-8",
                        "text": hit.text,
                    })
                }));
            }
            if results.len() >= max {
                break 'search;
            }
        }
    }
    let truncated = results.len() > request.limit;
    results.truncate(request.limit);
    let whole = gaps.is_empty() && !truncated;
    Ok(json!({
        "view": request.view,
        "mode": if regex { "regex" } else { "text" },
        "coverage": if whole { "discovery_only" } else { "partial" },
        "results": results,
        "truncated": truncated,
        "gaps": gaps,
        "scope_restricted": !scope.is_unrestricted(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::SQLiteStore;

    fn piece(files: &[(&str, &str)]) -> Piece {
        let mut raw = Vec::new();
        for (path, text) in files {
            push_field(&mut raw, path.as_bytes()).unwrap();
            push_field(&mut raw, text.as_bytes()).unwrap();
        }
        seal(&raw).unwrap()
    }

    fn find(text: &str, wanted: &str, regex: bool) -> Vec<(usize, usize, String)> {
        let wanted = Wanted::new(wanted, regex).unwrap();
        let piece = piece(&[("a", text)]);
        assert!(may_hold(&piece.slots, &wanted.slots));
        let hits = hits_in(&piece.bytes, &wanted, "", 100).unwrap();
        hits.into_iter()
            .map(|h| (h.line, h.column, h.text))
            .collect()
    }

    #[test]
    fn each_matching_line_is_found_once() {
        let text = "one two one\n\n  One\ntwo\none";
        let lines = |found: Vec<(usize, usize, String)>| -> Vec<(usize, usize)> {
            found.iter().map(|f| (f.0, f.1)).collect()
        };
        assert_eq!(lines(find(text, "one", false)), [(1, 1), (3, 3), (5, 1)]);
        assert_eq!(lines(find(text, "One", false)), [(3, 3)]);
        assert_eq!(lines(find(text, "wo o", false)), [(1, 6)]);
        assert_eq!(lines(find(text, "^one$", true)), [(5, 1)]);
        assert_eq!(
            lines(find(text, "^", true)),
            [(1, 1), (2, 1), (3, 1), (4, 1), (5, 1)]
        );
        assert_eq!(lines(find("", "^", true)), []);
        assert_eq!(lines(find("a\n", "^$", true)), []);
        assert_eq!(lines(find("\n", "^$", true)), [(1, 1)]);
        assert_eq!(lines(find("a\n\n", "^.*$", true)), [(1, 1), (2, 1)]);
        assert_eq!(find("  a = é*b  \r\n", "é*B", false), []);
        assert_eq!(
            find("  a = é*b  \r\n", "é*b", false),
            [(1, 7, "  a = é*b".into())]
        );
    }

    #[test]
    fn a_long_line_is_cut_around_the_match() {
        let line = format!("{}needle{}", "é".repeat(300), "x".repeat(300));
        let text = format!("{}\n{line}", "first line ".repeat(9));
        let found = find(&text, "needle", false);
        assert_eq!(found[0].1, 601);
        let expected = format!("{}needle{}", "é".repeat(50), "x".repeat(144));
        assert_eq!(found[0].2, expected);
    }

    #[test]
    fn an_index_rules_out_pieces_without_the_text() {
        let index = piece(&[("a.txt", "Hello world")]).slots;
        assert_eq!(index.len(), 32 * 1024);
        let holds = |text: &str| may_hold(&index, &Wanted::new(text, false).unwrap().slots);
        assert!(holds("hello") && holds("lo wo") && holds("zz"));
        assert!(!holds("goodbye"));
        assert!(may_hold(&[], &[1]));
    }

    #[test]
    fn a_damaged_piece_is_an_error() {
        let wanted = Wanted::new("a", false).unwrap();
        assert!(hits_in(b"nonsense", &wanted, "", 1).is_err());
        let whole = zstd::bulk::decompress(&piece(&[("a", "text")]).bytes, 100).unwrap();
        for length in 1..whole.len() {
            let cut = zstd::bulk::compress(&whole[..length], 3).unwrap();
            assert!(hits_in(&cut, &wanted, "", 9).is_err(), "{length}");
        }
    }

    #[test]
    fn bad_searches_are_refused() {
        for (text, regex) in [("", false), (" ", false), ("a\nb", false), ("(", true)] {
            assert!(Wanted::new(text, regex).is_err());
        }
        assert!(Wanted::new(&"x".repeat(1024), false).is_ok());
        assert!(Wanted::new(&"x".repeat(1025), false).is_err());
    }

    #[test]
    fn a_search_that_runs_out_of_time_says_so() {
        let store = SQLiteStore::open_memory().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let commit = "1".repeat(40);
        let target = json!({"repo": "a/b", "commit": commit, "target": "t"});
        let manifest = dir.path().join("m.json");
        fs::write(
            &manifest,
            json!({"view": "v", "targets": [target]}).to_string(),
        )
        .unwrap();
        crate::ingestion::ingest(&store, &manifest, None).unwrap();
        let key = store.repos().unwrap().key("local/a/b");
        store.put_text(&key, &commit, dir.path()).unwrap();
        let request = SearchRequest {
            view: "v",
            text: "targets",
            mode: SearchMode::Text,
            repo: None,
            path: None,
            limit: 1,
        };
        let scope = AuthorizedScope::unrestricted_local();
        let search = |deadline| search_until(&store, &request, &scope, deadline).unwrap();
        let answer = search(Instant::now());
        assert_eq!(answer["results"], json!([]));
        assert_eq!(answer["gaps"][0]["code"], "INCOMPLETE_TEXT");
        assert_eq!(answer["coverage"], "partial");
        let answer = search(Instant::now() + MAX_TIME);
        assert_eq!(answer["results"][0]["file"], "m.json");
        assert_eq!(answer["gaps"], json!([]));
    }

    /// The path and size of each file in a piece.
    fn files_in(piece: &Piece) -> Vec<(String, usize)> {
        let raw = zstd::bulk::decompress(&piece.bytes, MAX_PIECE_BYTES).unwrap();
        let fields = fields(&raw).unwrap();
        let pairs = fields.chunks(2);
        // Each of the two fields has its length, in four bytes, in front of it.
        pairs
            .map(|p| (p[0].to_string(), p[0].len() + p[1].len() + 8))
            .collect()
    }

    #[test]
    fn a_piece_ends_at_the_first_file_that_may_end_it() {
        let dir = tempfile::tempdir().unwrap();
        for n in 0..200 {
            fs::write(dir.path().join(format!("{n:03}")), "x".repeat(90_000)).unwrap();
        }
        let mut pieces = Vec::new();
        cut(dir.path(), |piece| {
            pieces.push(files_in(&piece));
            Ok(())
        })
        .unwrap();
        assert_eq!(pieces.iter().flatten().count(), 200);
        let (mut early, mut full) = (0, 0);
        for (n, piece) in pieces.iter().enumerate() {
            let mut size = 0;
            for (i, (path, bytes)) in piece.iter().enumerate() {
                size += bytes;
                let may_end = sha256_hex(path.as_bytes()).starts_with(['0', '1']);
                let ends = size >= 1_048_576 || (may_end && size >= 262_144);
                let last = i + 1 == piece.len();
                assert!(ends == last || (last && n + 1 == pieces.len()), "{path}");
            }
            if size < 1_048_576 {
                early += 1;
            } else {
                full += 1;
            }
        }
        assert!(early > 1 && full > 1, "{early} {full}");
    }

    #[cfg(unix)]
    #[test]
    fn links_are_not_followed_and_files_without_a_readable_name_are_counted() {
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("src")).unwrap();
        fs::write(dir.path().join("src/a"), "x").unwrap();
        std::os::unix::fs::symlink("src", dir.path().join("folder")).unwrap();
        std::os::unix::fs::symlink("src/a", dir.path().join("file")).unwrap();
        for name in [b"\xff".as_slice(), b"\xfe"] {
            fs::write(dir.path().join(std::ffi::OsStr::from_bytes(name)), "x").unwrap();
        }
        let (files, unnamed) = list_files(dir.path()).unwrap();
        assert_eq!(files, BTreeSet::from(["src/a".to_string()]));
        assert_eq!(unnamed, 2);
    }

    #[test]
    fn text_is_cut_the_same_way_after_a_small_change() {
        let dir = tempfile::tempdir().unwrap();
        let write = |path: &str, bytes: &[u8]| {
            let path = dir.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, bytes).unwrap();
        };
        for n in 0..200 {
            write(
                &format!("src/{n:03}.txt"),
                format!("{n} line\n").repeat(4000).as_bytes(),
            );
        }
        write("picture.png", b"\x89PNG\0\0");
        write(".git/config", b"text");
        write("latin1.txt", b"caf\xe9 au lait");
        write("large.txt", &vec![b'x'; MAX_FILE_BYTES as usize]);
        write("too-large.txt", &vec![b'x'; MAX_FILE_BYTES as usize + 1]);
        let cut_all = || {
            let mut names = Vec::new();
            let left_out = cut(dir.path(), |piece| {
                assert_eq!(piece.sha256, sha256_hex(&piece.bytes));
                names.push(piece.sha256);
                Ok(())
            });
            (names, left_out.unwrap())
        };
        let (before, left_out) = cut_all();
        assert_eq!(left_out, 1);
        assert!(before.len() > 5, "{}", before.len());
        write("src/100a.txt", b"new\n");
        let (after, _) = cut_all();
        let same = after.iter().filter(|name| before.contains(name)).count();
        assert!(same >= before.len() - 2, "{same} of {}", before.len());
    }

    #[test]
    fn a_store_that_keeps_no_text_has_no_files_to_read() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("empty.json");
        std::fs::write(&manifest, r#"{"view": "empty", "targets": []}"#).unwrap();
        let store = crate::artifact_store::ArtifactStore::open(&manifest).unwrap();
        let files = read_files(
            &store,
            "app",
            "abc",
            &BTreeSet::from(["main.go".to_string()]),
        );
        assert_eq!(files.unwrap(), BTreeMap::new());
    }
}
