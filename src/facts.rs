//! `.lpf` v1: one complete, immutable fact file per indexed target (docs/DESIGN.md, "Storage").
//!
//! Layout: 64-byte header, seven zstd sections, a directory of 64-byte entries, a 56-byte trailer.
//! All integers are little-endian. Sections are sorted, so equal facts give equal bytes and the
//! file is named by its SHA-256. Files are read into memory, never mapped.
//!
//! Encoding is lossless by construction: an edge goes into the compact columns only when they
//! reproduce its proof exactly. Any other edge is stored verbatim in `METADATA`.

use crate::model::{
    canonical, directory_key, file_id, parse_scip_symbol, repo_id, sha256_hex, symbol_join_key,
    symbol_package_key, write_join_key, Batch, Between, Edge, LinchpinError, PackageVersionsMap,
    Result, SkippedFileRecord, SymbolMeta,
};
use percent_encoding::percent_decode_str;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;
use std::ops::Range;
use std::sync::Arc;

const MAGIC: &[u8; 8] = b"LPFACT\x00\x01";
const END_MAGIC: &[u8; 8] = b"LPFEND\x01\x00";
const FORMAT_VERSION: u16 = 3;
const HEADER_LEN: usize = 64;
const ENTRY_LEN: usize = 64;
const TRAILER_LEN: usize = 56;
const SECTION_COUNT: usize = 8;
const MAX_COMPRESSED: u64 = 64 << 20;
const MAX_UNCOMPRESSED: u64 = 256 << 20;
const CODEC_ZSTD: u32 = 1;
const ZSTD_LEVEL: i32 = 9;
const NONE: u32 = u32::MAX;

/// Bytes from the end of the file that hold the directory and trailer.
pub const FOOTER_LEN: usize = SECTION_COUNT * ENTRY_LEN + TRAILER_LEN;

const ROLE_DEFINITION: i32 = 0x1;
const ROLE_FORWARD_DEFINITION: i32 = 0x40;

const IMPLEMENTS_SOURCES: [&str; 2] = ["scip", "ts-extends"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Section {
    Metadata = 1,
    Documents = 2,
    SymbolIndex = 3,
    Postings = 4,
    Occurrences = 5,
    MethodIndex = 6,
    PackagesAndSkipped = 7,
    Between = 8,
}

const SECTIONS: [Section; SECTION_COUNT] = [
    Section::Metadata,
    Section::Documents,
    Section::SymbolIndex,
    Section::Postings,
    Section::Occurrences,
    Section::MethodIndex,
    Section::PackagesAndSkipped,
    Section::Between,
];

fn corrupt(why: impl std::fmt::Display) -> LinchpinError {
    LinchpinError::Storage(format!("corrupt fact file: {why}"))
}

fn fits_limits(compressed: u64, uncompressed: u64) -> bool {
    compressed <= MAX_COMPRESSED && uncompressed <= MAX_UNCOMPRESSED
}

fn count(n: usize) -> Result<u32> {
    u32::try_from(n)
        .ok()
        .filter(|v| *v != NONE)
        .ok_or_else(|| LinchpinError::Storage(format!("{n} items do not fit a fact file")))
}

// ---------------------------------------------------------------------------
// Primitive encoding
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Writer(Vec<u8>);

impl Writer {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn len(&mut self, n: usize) -> Result<()> {
        self.u32(count(n)?);
        Ok(())
    }
    fn str(&mut self, s: &str) -> Result<()> {
        self.len(s.len())?;
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
    fn opt_str(&mut self, s: Option<&str>) -> Result<()> {
        self.u8(u8::from(s.is_some()));
        s.map_or(Ok(()), |s| self.str(s))
    }
    fn strs<'a>(&mut self, items: impl ExactSizeIterator<Item = &'a str>) -> Result<()> {
        self.len(items.len())?;
        for s in items {
            self.str(s)?;
        }
        Ok(())
    }
    fn column(&mut self, vals: impl ExactSizeIterator<Item = u32>) -> Result<()> {
        self.len(vals.len())?;
        for v in vals {
            self.u32(v);
        }
        Ok(())
    }
}

/// A length-prefixed list of `u32` values, read in place. Values of one field sit together, which
/// is what lets zstd work, and nothing is copied when a file is opened.
#[derive(Clone, Debug, Default)]
struct Column {
    buf: Arc<Vec<u8>>,
    start: usize,
    len: usize,
}

impl Column {
    fn new(vals: impl IntoIterator<Item = u32>) -> Self {
        let buf: Vec<u8> = vals.into_iter().flat_map(u32::to_le_bytes).collect();
        Self {
            len: buf.len() / 4,
            buf: Arc::new(buf),
            start: 0,
        }
    }
    fn bytes(&self) -> &[u8] {
        &self.buf[self.start..self.start + self.len * 4]
    }
    fn get(&self, i: usize) -> u32 {
        u32::from_le_bytes(self.bytes().as_chunks::<4>().0[i])
    }
    fn iter(&self) -> impl DoubleEndedIterator<Item = u32> + ExactSizeIterator + Clone + '_ {
        let values = self.bytes().as_chunks::<4>().0;
        values.iter().map(|c| u32::from_le_bytes(*c))
    }
    fn max(&self) -> Option<u32> {
        self.iter().max()
    }
}

impl PartialEq for Column {
    fn eq(&self, other: &Self) -> bool {
        self.bytes() == other.bytes()
    }
}
impl Eq for Column {}

/// A list of strings, stored as their lengths plus one run of text.
#[derive(Clone, Debug, Default)]
struct Strings {
    text: Arc<String>,
    start: usize,
    /// Where each string ends in `text`.
    ends: Vec<u32>,
}

impl Strings {
    fn new<'a>(items: impl IntoIterator<Item = &'a str>) -> Result<Self> {
        let mut out = Self::default();
        let mut text = String::new();
        for s in items {
            text.push_str(s);
            out.ends.push(count(text.len())?);
        }
        out.text = Arc::new(text);
        Ok(out)
    }
    fn len(&self) -> usize {
        self.ends.len()
    }
    fn get(&self, i: usize) -> &str {
        let start = if i == 0 {
            self.start
        } else {
            self.ends[i - 1] as usize
        };
        &self.text[start..self.ends[i] as usize]
    }
    fn iter(&self) -> impl ExactSizeIterator<Item = &str> + Clone + '_ {
        (0..self.len()).map(|i| self.get(i))
    }
    /// Append the lengths to `w` and the strings to the section's shared text.
    fn write(&self, w: &mut Writer, text: &mut String) -> Result<()> {
        w.column(self.iter().map(|s| s.len() as u32))?;
        text.extend(self.iter());
        Ok(())
    }
}

impl PartialEq for Strings {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}
impl Eq for Strings {}

/// Reads a section front to back. Columns keep a handle on the section instead of a copy.
struct Reader {
    buf: Arc<Vec<u8>>,
    at: usize,
}

impl Reader {
    fn new(buf: Vec<u8>) -> Self {
        Self {
            buf: Arc::new(buf),
            at: 0,
        }
    }
    fn left(&self) -> usize {
        self.buf.len() - self.at
    }
    fn take(&mut self, n: usize) -> Result<&[u8]> {
        if n > self.left() {
            return Err(corrupt("truncated section"));
        }
        self.at += n;
        Ok(&self.buf[self.at - n..self.at])
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?
            .try_into()
            .map_err(|_| corrupt("truncated field"))
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }
    fn flag(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            v => Err(corrupt(format!("invalid flag {v}"))),
        }
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    /// A count of items that each need at least `min_bytes`, so it can never size an allocation
    /// larger than the section that claims it.
    fn len(&mut self, min_bytes: usize) -> Result<usize> {
        let n = self.u32()? as usize;
        if n.checked_mul(min_bytes)
            .is_none_or(|need| need > self.left())
        {
            return Err(corrupt("item count exceeds section"));
        }
        Ok(n)
    }
    fn str(&mut self) -> Result<String> {
        let n = self.len(1)?;
        String::from_utf8(self.take(n)?.to_vec()).map_err(|_| corrupt("invalid UTF-8"))
    }
    fn opt_str(&mut self) -> Result<Option<String>> {
        self.flag()?.then(|| self.str()).transpose()
    }
    fn strs(&mut self) -> Result<Vec<String>> {
        (0..self.len(4)?).map(|_| self.str()).collect()
    }
    fn column(&mut self) -> Result<Column> {
        let len = self.len(4)?;
        let start = self.at;
        self.take(len * 4)?;
        Ok(Column {
            buf: Arc::clone(&self.buf),
            start,
            len,
        })
    }
    fn column_of(&mut self, n: usize) -> Result<Column> {
        let col = self.column()?;
        if col.len != n {
            return Err(corrupt("column length mismatch"));
        }
        Ok(col)
    }
    fn end(self) -> Result<()> {
        if self.left() == 0 {
            Ok(())
        } else {
            Err(corrupt("trailing bytes in section"))
        }
    }
}

/// Split a section that starts with text and ends with the length of that text. The text keeps
/// its buffer, because it is most of the section and copying it would take most of the time.
fn split_text(mut raw: Vec<u8>) -> Result<(TextReader, Reader)> {
    let len = raw
        .last_chunk::<4>()
        .map(|n| u32::from_le_bytes(*n) as usize)
        .filter(|n| *n <= raw.len() - 4)
        .ok_or_else(|| corrupt("text exceeds its section"))?;
    let mut rest = raw.split_off(len);
    rest.truncate(rest.len() - 4);
    let text = Arc::new(String::from_utf8(raw).map_err(|_| corrupt("invalid UTF-8"))?);
    Ok((TextReader { text, at: 0 }, Reader::new(rest)))
}

/// Hands out a section's shared text, one list of strings at a time.
struct TextReader {
    text: Arc<String>,
    at: usize,
}

impl TextReader {
    fn strings(&mut self, r: &mut Reader, n: Option<usize>) -> Result<Strings> {
        let lengths = match n {
            Some(n) => r.column_of(n)?,
            None => r.column()?,
        };
        let start = self.at;
        let mut ends = Vec::with_capacity(lengths.len);
        for len in lengths.iter() {
            self.at += len as usize;
            if !self.text.is_char_boundary(self.at) {
                return Err(corrupt("string ends outside its text"));
            }
            ends.push(self.at as u32);
        }
        Ok(Strings {
            text: Arc::clone(&self.text),
            start,
            ends,
        })
    }
    fn end(self) -> Result<()> {
        if self.at == self.text.len() {
            Ok(())
        } else {
            Err(corrupt("unused text in section"))
        }
    }
}

// ---------------------------------------------------------------------------
// Contents
// ---------------------------------------------------------------------------

/// What the facts describe. Neither the source SCIP digest nor the trust level is here: `scip-go`
/// writes the same facts in a new order each run, and a file must not vouch for itself. Both
/// belong to the catalog row that points at the file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Metadata {
    pub repo_key: String,
    pub target: String,
    pub indexed_commit: String,
    pub indexer: String,
    pub indexer_version: String,
    pub inputs_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Document {
    path: String,
    language: String,
    position_encoding: i32,
    sha256: Option<String>,
    /// The batch holds the `includes` edge from the repo to this file.
    included: bool,
}

/// Field order is the sort order inside a document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Occurrence {
    doc: u32,
    span: [i32; 4],
    symbol: u32,
    roles: i32,
}

impl Occurrence {
    fn is_definition(&self) -> bool {
        is_definition(self.roles)
    }
}

fn is_definition(roles: i32) -> bool {
    roles & ROLE_DEFINITION != 0 && roles & ROLE_FORWARD_DEFINITION == 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Implements {
    implementer: u32,
    interface: u32,
    source: u8,
    is_reference: bool,
}

/// Lists of `u32` values keyed by a dense id, stored as end offsets plus one flat list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Lists {
    ends: Column,
    items: Column,
}

impl Lists {
    /// `key_of` holds the key of items 0, 1, 2 and so on.
    fn group(keys: usize, key_of: impl Iterator<Item = u32>) -> Self {
        let mut by_key: Vec<Vec<u32>> = vec![Vec::new(); keys];
        for (key, item) in key_of.zip(0u32..) {
            by_key[key as usize].push(item);
        }
        let ends = by_key.iter().scan(0, |end, list| {
            *end += list.len() as u32;
            Some(*end)
        });
        Self {
            ends: Column::new(ends),
            items: Column::new(by_key.iter().flatten().copied()),
        }
    }
    fn get(&self, key: u32) -> impl Iterator<Item = u32> + Clone + '_ {
        let k = key as usize;
        let start = if k == 0 { 0 } else { self.ends.get(k - 1) };
        (start..self.ends.get(k)).map(|i| self.items.get(i as usize))
    }
    fn write(&self, w: &mut Writer) -> Result<()> {
        w.column(self.ends.iter())?;
        w.column(self.items.iter())
    }
    /// Read lists that must hold each item exactly once, under the key `key_of` gives it. A
    /// missing entry would hide a reference and leave the answer looking complete.
    fn read(r: &mut Reader, key_of: &Column) -> Result<Self> {
        let lists = Self {
            ends: r.column()?,
            items: r.column()?,
        };
        if lists.items.len != key_of.len {
            return Err(corrupt("index is incomplete"));
        }
        let mut items = lists.items.iter();
        let mut done = 0;
        for (key, end) in (0u32..).zip(lists.ends.iter()) {
            let len = end
                .checked_sub(done)
                .ok_or_else(|| corrupt("invalid list offsets"))?;
            done = end;
            let mut last = None;
            for _ in 0..len {
                let item = items
                    .next()
                    .ok_or_else(|| corrupt("invalid list offsets"))?;
                let known = (item as usize) < key_of.len && key_of.get(item as usize) == key;
                if !known || last >= Some(item) {
                    return Err(corrupt("index disagrees with the facts"));
                }
                last = Some(item);
            }
        }
        let unused = items.next().is_some();
        drop(items);
        if unused {
            return Err(corrupt("invalid list offsets"));
        }
        Ok(lists)
    }
}

/// Occurrences sorted by document, position, symbol and roles, one column per field.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Occurrences {
    doc: Column,
    span: [Column; 4],
    symbol: Column,
    roles: Column,
}

impl Occurrences {
    fn new(rows: &[Occurrence]) -> Self {
        let column = |f: fn(&Occurrence) -> u32| Column::new(rows.iter().map(f));
        Self {
            doc: column(|o| o.doc),
            span: [
                column(|o| o.span[0] as u32),
                column(|o| o.span[1] as u32),
                column(|o| o.span[2] as u32),
                column(|o| o.span[3] as u32),
            ],
            symbol: column(|o| o.symbol),
            roles: column(|o| o.roles as u32),
        }
    }
    fn len(&self) -> usize {
        self.doc.len
    }
    fn get(&self, i: usize) -> Occurrence {
        Occurrence {
            doc: self.doc.get(i),
            span: [0, 1, 2, 3].map(|c: usize| self.span[c].get(i) as i32),
            symbol: self.symbol.get(i),
            roles: self.roles.get(i) as i32,
        }
    }
    fn iter(&self) -> impl Iterator<Item = Occurrence> + '_ {
        (0..self.len()).map(|i| self.get(i))
    }
    /// The occurrences in one document.
    fn in_doc(&self, doc: u32) -> impl Iterator<Item = Occurrence> + '_ {
        let start = partition(self.len(), |i| self.doc.get(i) < doc);
        (start..self.len())
            .take_while(move |i| self.doc.get(*i) == doc)
            .map(|i| self.get(i))
    }
    fn write(&self, w: &mut Writer) -> Result<()> {
        w.column(self.doc.iter())?;
        for c in &self.span {
            w.column(c.iter())?;
        }
        w.column(self.symbol.iter())?;
        w.column(self.roles.iter())
    }
    fn read(mut r: Reader) -> Result<Self> {
        let doc = r.column()?;
        let n = doc.len;
        let out = Self {
            doc,
            span: [
                r.column_of(n)?,
                r.column_of(n)?,
                r.column_of(n)?,
                r.column_of(n)?,
            ],
            symbol: r.column_of(n)?,
            roles: r.column_of(n)?,
        };
        r.end()?;
        if !out.iter().is_sorted_by(|a, b| a < b) {
            return Err(corrupt("occurrences are not sorted"));
        }
        Ok(out)
    }
}

/// The first of `n` positions for which `before` is false. It must be true up to there only.
fn partition(n: usize, before: impl Fn(usize) -> bool) -> usize {
    // Take the largest steps first. Each power of two is tried once, so this always ends.
    let mut start = 0;
    for bit in (0..=n.checked_ilog2().unwrap_or(0)).rev() {
        let next = start + (1 << bit);
        if next <= n && before(next - 1) {
            start = next;
        }
    }
    start
}

/// Symbol metadata, one column per field and one row per symbol that has any.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Metas {
    /// The symbol each row describes, ascending.
    symbol: Column,
    kind: Column,
    truncated: Column,
    /// Document id of the definition, or `NONE`.
    def_doc: Column,
    /// See `META_TEXT`.
    text: [Strings; META_TEXT.len()],
    /// Where each row's embedded types end in `embedded`.
    embedded_ends: Column,
    embedded: Strings,
}

const ENCLOSING_TYPE: usize = 2;
const METHOD_NAME: usize = 3;

/// Text fields of `SymbolMeta`, one column each. `symbol`, `join_key` and `def_file` are ids.
const META_TEXT: [fn(&SymbolMeta) -> &String; 6] = [
    |s| &s.signature,
    |s| &s.doc_sig,
    |s| &s.enclosing_type,
    |s| &s.method_name,
    |s| &s.ast_hash,
    |s| &s.access_modifier,
];

impl Metas {
    /// Rows must be sorted by symbol id. Each comes with the id of its definition's document.
    fn new(rows: &[(u32, u32, &SymbolMeta)]) -> Result<Self> {
        let mut text: [Strings; META_TEXT.len()] = Default::default();
        for (column, field) in text.iter_mut().zip(META_TEXT) {
            *column = Strings::new(rows.iter().map(|(_, _, s)| field(s).as_str()))?;
        }
        let embedded = rows.iter().flat_map(|(_, _, s)| &s.embedded_types);
        Ok(Self {
            symbol: Column::new(rows.iter().map(|r| r.0)),
            kind: Column::new(rows.iter().map(|r| r.2.kind as u32)),
            truncated: Column::new(rows.iter().map(|r| u32::from(r.2.sig_truncated))),
            def_doc: Column::new(rows.iter().map(|r| r.1)),
            text,
            embedded_ends: Column::new(rows.iter().scan(0, |end, (_, _, s)| {
                *end += s.embedded_types.len() as u32;
                Some(*end)
            })),
            embedded: Strings::new(embedded.map(String::as_str))?,
        })
    }
    fn len(&self) -> usize {
        self.symbol.len
    }
    fn embedded(&self, row: usize) -> Range<usize> {
        let start = if row == 0 {
            0
        } else {
            self.embedded_ends.get(row - 1)
        };
        start as usize..self.embedded_ends.get(row) as usize
    }
    fn method_name(&self, row: u32) -> &str {
        self.text[METHOD_NAME].get(row as usize)
    }
    fn write(&self, w: &mut Writer, text: &mut String) -> Result<()> {
        for c in [&self.symbol, &self.kind, &self.truncated, &self.def_doc] {
            w.column(c.iter())?;
        }
        for t in &self.text {
            t.write(w, text)?;
        }
        w.column(self.embedded_ends.iter())?;
        self.embedded.write(w, text)
    }
    fn read(r: &mut Reader, t: &mut TextReader, symbols: usize) -> Result<Self> {
        let symbol = r.column()?;
        let n = symbol.len;
        let kind = r.column_of(n)?;
        let truncated = r.column_of(n)?;
        let def_doc = r.column_of(n)?;
        let mut text: [Strings; META_TEXT.len()] = Default::default();
        for column in &mut text {
            *column = t.strings(r, Some(n))?;
        }
        let out = Self {
            symbol,
            kind,
            truncated,
            def_doc,
            text,
            embedded_ends: r.column_of(n)?,
            embedded: t.strings(r, None)?,
        };
        let sorted = out.symbol.iter().is_sorted_by(|a, b| a < b)
            && out.symbol.max().is_none_or(|id| (id as usize) < symbols)
            && out.truncated.iter().all(|v| v <= 1);
        let last = out.embedded_ends.iter().next_back().unwrap_or(0);
        if !sorted || !out.embedded_ends.iter().is_sorted() || last as usize != out.embedded.len() {
            return Err(corrupt("invalid symbol metadata"));
        }
        Ok(out)
    }
}

/// One target's facts, ready to encode.
pub struct FactSource<'a> {
    pub metadata: Metadata,
    /// Repo-relative path to source SHA-256.
    pub files: BTreeMap<String, String>,
    pub batch: &'a Batch,
}

impl<'a> FactSource<'a> {
    /// Build from a manifest row and its batch, as `ingestion` produces them.
    pub fn from_row(row: &Value, batch: &'a Batch) -> Result<Self> {
        let text = |key: &str| {
            row[key]
                .as_str()
                .map(String::from)
                .ok_or_else(|| LinchpinError::Usage(format!("target row has no {key}")))
        };
        let repo_key = text("repo")?;
        // Supply and runtime evidence belongs to no commit.
        let indexed_commit = match row["status"].as_str() {
            Some("evidence") => String::new(),
            _ => text("commit")?,
        };
        let mut files = BTreeMap::new();
        for (node, sha) in row["files"].as_object().into_iter().flatten() {
            let (Some(path), Some(sha)) = (path_in_repo(&repo_key, node), sha.as_str()) else {
                return Err(LinchpinError::Usage(format!(
                    "file outside its target's repo: {node}"
                )));
            };
            files.insert(path, sha.to_string());
        }
        let (indexer, version) = batch
            .edges
            .iter()
            .filter(|e| e.kind == "defined_in" || e.kind == "references")
            .map(|e| {
                (
                    e.proof["indexer"].as_str().unwrap_or(""),
                    e.proof["version"].as_str().unwrap_or(""),
                )
            })
            .min()
            .unwrap_or_default();
        Ok(Self {
            metadata: Metadata {
                target: text("target")?,
                indexed_commit,
                indexer: indexer.to_string(),
                indexer_version: version.to_string(),
                inputs_sha256: row["inputs"].as_str().map(String::from),
                repo_key,
            },
            files,
            batch,
        })
    }
}

/// An encoded file and the two digests the catalog records for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedFacts {
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub footer_sha256: String,
}

/// A decoded, fully verified fact file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FactFile {
    metadata: Metadata,
    other_edges: Vec<(String, String, String, String)>,
    documents: Vec<Document>,
    /// Raw versioned symbols, sorted by `(join key, symbol)`: versions of one symbol are adjacent.
    symbols: Strings,
    metas: Metas,
    /// Occurrence ids by symbol.
    occurrences_of: Lists,
    /// Sorted by implementer; `implemented_by` holds ids into it by interface.
    implements: Vec<Implements>,
    implemented_by: Lists,
    occurrences: Occurrences,
    /// Rows of `metas` that have a method name, sorted by `(method name, row)`.
    methods: Column,
    packages: PackageVersionsMap,
    skipped: Vec<SkippedFileRecord>,
    /// As JSON, because few questions need it.
    between: Option<String>,
}

// ---------------------------------------------------------------------------
// Batch -> FactFile
// ---------------------------------------------------------------------------

struct OccurrenceProof<'a> {
    path: &'a str,
    language: &'a str,
    position_encoding: i32,
    span: [i32; 4],
    roles: i32,
}

fn int(v: &Value) -> Option<i32> {
    v.as_i64().and_then(|n| i32::try_from(n).ok())
}

/// The compact form of an occurrence proof, or `None` if the columns cannot reproduce it.
fn occurrence_proof<'a>(proof: &'a Value, m: &Metadata) -> Option<OccurrenceProof<'a>> {
    let p = proof.as_object()?;
    let range = p.get("range")?.as_array()?;
    if p.len() != 7
        || range.len() != 4
        || p.get("indexer")?.as_str()? != m.indexer
        || p.get("version")?.as_str()? != m.indexer_version
    {
        return None;
    }
    let mut span = [0; 4];
    for (slot, v) in span.iter_mut().zip(range) {
        *slot = int(v)?;
    }
    Some(OccurrenceProof {
        path: p.get("path")?.as_str()?,
        language: p.get("language")?.as_str()?,
        position_encoding: int(p.get("position_encoding")?)?,
        span,
        roles: int(p.get("roles")?)?,
    })
}

/// As `occurrence_proof`, and the edge's own ends must follow from the proof too.
fn occurrence_edge_proof<'a>(e: &'a Edge, m: &Metadata) -> Option<OccurrenceProof<'a>> {
    let (sym, file) = match e.kind.as_str() {
        "defined_in" => (&e.src, &e.dst),
        "references" => (&e.dst, &e.src),
        _ => return None,
    };
    let p = occurrence_proof(&e.proof, m)?;
    let fits = sym.starts_with("scip:")
        && is_definition(p.roles) == (e.kind == "defined_in")
        && file_id(&m.repo_key, p.path).is_ok_and(|f| f == *file);
    fits.then_some(p)
}

fn implements_proof(proof: &Value, m: &Metadata) -> Option<(u8, bool)> {
    let p = proof.as_object()?;
    if p.len() != 4
        || p.get("indexer")?.as_str()? != m.indexer
        || p.get("version")?.as_str()? != m.indexer_version
    {
        return None;
    }
    let source = p.get("source")?.as_str()?;
    let source = IMPLEMENTS_SOURCES.iter().position(|s| *s == source)?;
    Some((
        u8::try_from(source).ok()?,
        p.get("is_reference")?.as_bool()?,
    ))
}

impl FactFile {
    /// Arrange a target's facts in canonical order. Fails rather than dropping anything.
    pub fn build(src: &FactSource<'_>) -> Result<Self> {
        let m = &src.metadata;
        let repo = repo_id(&m.repo_key)?;
        let mut documents: BTreeMap<String, Document> = BTreeMap::new();
        for (path, sha) in &src.files {
            crate::model::validate_sha(sha, false)?;
            documents.insert(
                path.clone(),
                Document {
                    path: path.clone(),
                    language: String::new(),
                    position_encoding: 0,
                    sha256: Some(sha.clone()),
                    included: false,
                },
            );
        }

        // Pick by value, not by edge order, so equal facts always give equal bytes.
        let mut attributes: BTreeMap<&str, (&str, i32)> = BTreeMap::new();
        for e in &src.batch.edges {
            if let Some(p) = occurrence_edge_proof(e, m) {
                let found = (p.language, p.position_encoding);
                let least = attributes.entry(p.path).or_insert(found);
                *least = (*least).min(found);
            }
        }
        for (path, (language, position_encoding)) in &attributes {
            let doc = documents
                .entry(path.to_string())
                .or_insert_with(|| Document {
                    path: path.to_string(),
                    language: String::new(),
                    position_encoding: 0,
                    sha256: None,
                    included: false,
                });
            doc.language = language.to_string();
            doc.position_encoding = *position_encoding;
        }

        let mut other: BTreeSet<(String, String, String, String)> = BTreeSet::new();
        let mut placed: Vec<(&str, &str, OccurrenceProof<'_>)> = Vec::new();
        let mut links: Vec<(&str, &str, u8, bool)> = Vec::new();
        let mut names: BTreeSet<&str> = BTreeSet::new();
        for e in &src.batch.edges {
            let kept = match e.kind.as_str() {
                "defined_in" | "references" => occurrence_edge_proof(e, m)
                    .filter(|p| attributes[p.path] == (p.language, p.position_encoding))
                    .map(|p| {
                        let sym = if e.kind == "defined_in" {
                            &e.src
                        } else {
                            &e.dst
                        };
                        names.insert(sym);
                        placed.push((p.path, sym, p));
                    }),
                "implements" if e.src.starts_with("scip:") && e.dst.starts_with("scip:") => {
                    implements_proof(&e.proof, m).map(|(source, is_reference)| {
                        names.extend([e.src.as_str(), e.dst.as_str()]);
                        links.push((&e.src, &e.dst, source, is_reference));
                    })
                }
                "includes" if e.src == repo => e
                    .proof
                    .as_object()
                    .filter(|p| p.len() == 1)
                    .and_then(|p| p.get("path")?.as_str())
                    .filter(|p| file_id(&m.repo_key, p).is_ok_and(|f| f == e.dst))
                    .and_then(|p| documents.get_mut(p))
                    .map(|d| d.included = true),
                _ => None,
            };
            if kept.is_none() {
                let ends = [e.src.as_str(), e.dst.as_str()];
                names.extend(ends.into_iter().filter(|n| n.starts_with("scip:")));
                other.insert((
                    e.src.clone(),
                    e.kind.clone(),
                    e.dst.clone(),
                    canonical(&e.proof),
                ));
            }
        }
        names.extend(src.batch.symbol_meta.iter().map(|s| s.symbol.as_str()));

        let mut keyed: Vec<(String, &str)> =
            names.into_iter().map(|s| (symbol_join_key(s), s)).collect();
        keyed.sort_unstable();
        count(keyed.len())?;
        let ids: HashMap<&str, u32> = keyed.iter().map(|(_, s)| *s).zip(0u32..).collect();
        let symbols = Strings::new(keyed.iter().map(|(_, s)| *s))?;
        count(documents.len())?;
        let doc_ids: HashMap<&str, u32> =
            documents.keys().map(String::as_str).zip(0u32..).collect();

        let mut occurrences: Vec<Occurrence> = placed
            .iter()
            .map(|(path, sym, p)| Occurrence {
                doc: doc_ids[path],
                span: p.span,
                symbol: ids[sym],
                roles: p.roles,
            })
            .collect();
        occurrences.sort_unstable();
        occurrences.dedup();
        count(occurrences.len())?;
        let mut implements: Vec<Implements> = links
            .iter()
            .map(|(s, d, source, is_reference)| Implements {
                implementer: ids[s],
                interface: ids[d],
                source: *source,
                is_reference: *is_reference,
            })
            .collect();
        implements.sort_unstable();
        implements.dedup();
        count(implements.len())?;

        let mut metas: Vec<(u32, u32, &SymbolMeta)> = Vec::new();
        let mut meta_keys: BTreeSet<&str> = BTreeSet::new();
        for s in &src.batch.symbol_meta {
            if s.join_key != symbol_join_key(&s.symbol) || !meta_keys.insert(&s.join_key) {
                return Err(LinchpinError::Usage(format!(
                    "inconsistent symbol metadata for {}",
                    s.symbol
                )));
            }
            let def = def_doc(&m.repo_key, s, &doc_ids);
            if !s.def_file.is_empty() && def.is_none() {
                return Err(LinchpinError::Usage(format!(
                    "{} is defined in an unlisted file",
                    s.symbol
                )));
            }
            metas.push((ids[s.symbol.as_str()], def.unwrap_or(NONE), s));
        }
        metas.sort_unstable_by_key(|(id, _, _)| *id);
        let metas = Metas::new(&metas)?;
        let mut packages = PackageVersionsMap::new();
        // Take these from the edges, because `occurrences` lacks the references in `other`.
        let edges = src.batch.edges.iter();
        let references = edges.filter(|e| e.kind == "references");
        for sym in references.map(|e| &e.dst).collect::<BTreeSet<_>>() {
            if let (Some(key), Some(parsed)) = (symbol_package_key(sym), parse_scip_symbol(sym)) {
                packages
                    .entry(key)
                    .or_default()
                    .insert(parsed.version.to_string());
            }
        }
        let mut skipped = src.batch.skipped_files.clone();
        skipped.sort_by(|a, b| a.path.cmp(&b.path));
        let between = src.batch.between.as_ref();

        Ok(Self {
            methods: method_index(&metas),
            metadata: m.clone(),
            other_edges: other.into_iter().collect(),
            occurrences_of: Lists::group(symbols.len(), occurrences.iter().map(|o| o.symbol)),
            implemented_by: Lists::group(symbols.len(), implements.iter().map(|l| l.interface)),
            documents: documents.into_values().collect(),
            symbols,
            metas,
            implements,
            occurrences: Occurrences::new(&occurrences),
            packages,
            skipped,
            between: between.map(serde_json::to_string).transpose()?,
        })
    }
}

fn def_doc(repo: &str, s: &SymbolMeta, doc_ids: &HashMap<&str, u32>) -> Option<u32> {
    doc_ids
        .get(path_in_repo(repo, &s.def_file)?.as_str())
        .copied()
}

/// The path of a file node, if the node belongs to `repo`.
fn path_in_repo(repo: &str, node: &str) -> Option<String> {
    let (_, path) = node.split_once("//")?;
    let path = percent_decode_str(path).decode_utf8().ok()?;
    file_id(repo, &path)
        .is_ok_and(|id| id == node)
        .then(|| path.into_owned())
}

fn method_index(metas: &Metas) -> Column {
    let names = metas.text[METHOD_NAME].iter().zip(0u32..);
    let mut named: Vec<(&str, u32)> = names.filter(|(name, _)| !name.is_empty()).collect();
    named.sort_unstable();
    Column::new(named.into_iter().map(|(_, row)| row))
}

// ---------------------------------------------------------------------------
// Queries
// ---------------------------------------------------------------------------

impl FactFile {
    pub fn metadata(&self) -> &Metadata {
        &self.metadata
    }

    pub fn package_versions(&self) -> &PackageVersionsMap {
        &self.packages
    }

    pub fn skipped_files(&self) -> &[SkippedFileRecord] {
        &self.skipped
    }

    /// The libraries between this code and the loaded repositories. None if nobody looked.
    pub fn between(&self) -> Result<Option<Vec<Between>>> {
        let read = |json: &String| serde_json::from_str(json).map_err(corrupt);
        self.between.as_ref().map(read).transpose()
    }

    /// Every raw symbol in the file, in join-key order.
    pub fn symbols(&self) -> impl ExactSizeIterator<Item = &str> + '_ {
        self.symbols.iter()
    }

    fn meta(&self, row: usize) -> Result<SymbolMeta> {
        let m = &self.metas;
        let symbol = self.symbols.get(m.symbol.get(row) as usize);
        let text = |field: usize| m.text[field].get(row).to_string();
        Ok(SymbolMeta {
            symbol: symbol.to_string(),
            join_key: symbol_join_key(symbol),
            kind: m.kind.get(row) as i32,
            signature: text(0),
            doc_sig: text(1),
            enclosing_type: text(ENCLOSING_TYPE),
            method_name: text(METHOD_NAME),
            embedded_types: m
                .embedded(row)
                .map(|i| m.embedded.get(i).to_string())
                .collect(),
            def_file: match m.def_doc.get(row) {
                NONE => String::new(),
                id => file_id(&self.metadata.repo_key, &self.documents[id as usize].path)?,
            },
            ast_hash: text(4),
            access_modifier: text(5),
            sig_truncated: m.truncated.get(row) == 1,
        })
    }

    pub fn symbol_metas(&self) -> Result<Vec<SymbolMeta>> {
        (0..self.metas.len()).map(|row| self.meta(row)).collect()
    }

    /// Ids of every version of the symbol that `node` names.
    fn versions(&self, node: &str) -> Range<u32> {
        let key = symbol_join_key(node);
        let ids = self.symbols.len();
        let key_of = |id: usize| symbol_join_key(self.symbols.get(id));
        let start = partition(ids, |id| key_of(id) < key);
        let end = (start..ids).find(|id| key_of(*id) != key).unwrap_or(ids);
        start as u32..end as u32
    }

    pub fn symbol_meta(&self, node: &str) -> Result<Option<SymbolMeta>> {
        let ids = self.versions(node);
        let row = partition(self.metas.len(), |row| {
            self.metas.symbol.get(row) < ids.start
        });
        let found = (row..self.metas.len()).next();
        found
            .filter(|row| ids.contains(&self.metas.symbol.get(*row)))
            .map(|row| self.meta(row))
            .transpose()
    }

    pub fn symbol_metas_by_method(&self, name: &str) -> Result<Vec<SymbolMeta>> {
        let name_at = |i: usize| self.metas.method_name(self.methods.get(i));
        let start = partition(self.methods.len, |i| name_at(i) < name);
        (start..self.methods.len)
            .take_while(|i| name_at(*i) == name)
            .map(|i| self.meta(self.methods.get(i) as usize))
            .collect()
    }

    fn metas_where(&self, wanted: impl Fn(usize) -> bool) -> Result<Vec<SymbolMeta>> {
        let rows = 0..self.metas.len();
        rows.filter(|row| wanted(*row))
            .map(|row| self.meta(row))
            .collect()
    }

    /// Metadata of the members of the given types, which are named by join key.
    pub fn symbol_metas_by_enclosing(&self, types: &BTreeSet<&str>) -> Result<Vec<SymbolMeta>> {
        self.metas_where(|row| types.contains(self.metas.text[ENCLOSING_TYPE].get(row)))
    }

    pub fn symbol_metas_with_embeds(&self) -> Result<Vec<SymbolMeta>> {
        self.metas_where(|row| !self.metas.embedded(row).is_empty())
    }

    /// Metadata of the symbols defined in the given files.
    pub fn symbol_metas_by_file(&self, files: &BTreeSet<&str>) -> Result<Vec<SymbolMeta>> {
        let docs: BTreeSet<u32> = files.iter().filter_map(|f| self.document(f)).collect();
        self.metas_where(|row| docs.contains(&self.metas.def_doc.get(row)))
    }

    /// The id of the document that a file node names.
    fn document(&self, node: &str) -> Option<u32> {
        let path = path_in_repo(&self.metadata.repo_key, node)?;
        let at = self.documents.binary_search_by(|d| d.path.cmp(&path));
        at.ok().map(|doc| doc as u32)
    }

    /// Edges leaving any of `nodes`, or arriving at one when `reverse`, limited to `kinds` if
    /// given. A SCIP node matches every version of its symbol. The order is not defined.
    pub fn lookup(
        &self,
        nodes: &[String],
        reverse: bool,
        kinds: Option<&[&str]>,
    ) -> Result<Vec<Edge>> {
        let wants = |kind: &str| kinds.is_none_or(|k| k.contains(&kind));
        let symbol_end = if reverse { "references" } else { "defined_in" };
        let file_end = if reverse { "defined_in" } else { "references" };
        let keys: BTreeSet<String> = nodes.iter().map(|n| symbol_join_key(n)).collect();
        let mut out = Vec::new();
        for key in keys.iter().filter(|k| k.starts_with("scip")) {
            for id in self.versions(key) {
                if wants(symbol_end) {
                    for i in self.occurrences_of.get(id) {
                        let o = self.occurrences.get(i as usize);
                        if o.is_definition() != reverse {
                            out.push(self.occurrence_edge(&o)?);
                        }
                    }
                }
                if !wants("implements") {
                    continue;
                }
                if reverse {
                    for i in self.implemented_by.get(id) {
                        out.push(self.implements_edge(&self.implements[i as usize]));
                    }
                } else {
                    let start = self.implements.partition_point(|l| l.implementer < id);
                    let own = self.implements[start..]
                        .iter()
                        .take_while(|l| l.implementer == id);
                    out.extend(own.map(|l| self.implements_edge(l)));
                }
            }
        }
        for doc in keys.iter().filter_map(|k| self.document(k)) {
            if wants(file_end) {
                for o in self.occurrences.in_doc(doc) {
                    if o.is_definition() == reverse {
                        out.push(self.occurrence_edge(&o)?);
                    }
                }
            }
            let d = &self.documents[doc as usize];
            if reverse && d.included && wants("includes") {
                out.push(self.includes_edge(d)?);
            }
        }
        if !reverse && wants("includes") && keys.contains(&repo_id(&self.metadata.repo_key)?) {
            for d in self.documents.iter().filter(|d| d.included) {
                out.push(self.includes_edge(d)?);
            }
        }
        for (src, kind, dst, proof) in self.other_edges.iter().filter(|e| wants(&e.1)) {
            // Outside `scip:` ids, a join key is the id itself.
            if keys.contains(&symbol_join_key(if reverse { dst } else { src })) {
                out.push(Edge::new(src, kind, dst, serde_json::from_str(proof)?));
            }
        }
        Ok(out)
    }

    /// The directory entries under which a store must list this file, with the direction of
    /// `lookup` each is for. A missing entry would hide facts, so when in doubt this adds one.
    pub fn directory_keys(&self) -> Result<BTreeSet<(String, bool)>> {
        let repo = repo_id(&self.metadata.repo_key)?;
        let mut keys = BTreeSet::from([(repo.clone(), false), (repo, true)]);
        let mut add = |node: &str, reverse: bool| {
            keys.insert((directory_key(node), reverse));
        };
        for (id, symbol) in (0u32..).zip(self.symbols.iter()) {
            let mut roles = self
                .occurrences_of
                .get(id)
                .map(|i| self.occurrences.get(i as usize).is_definition());
            if roles.clone().any(|definition| definition) {
                add(symbol, false);
            }
            if roles.any(|definition| !definition) {
                add(symbol, true);
            }
        }
        for l in &self.implements {
            add(self.symbols.get(l.implementer as usize), false);
            add(self.symbols.get(l.interface as usize), true);
        }
        for row in 0..self.metas.len() {
            add(self.symbols.get(self.metas.symbol.get(row) as usize), false);
            add(self.metas.text[ENCLOSING_TYPE].get(row), false);
        }
        for (src, _, dst, _) in &self.other_edges {
            add(src, false);
            add(dst, true);
        }
        Ok(keys)
    }

    /// Every edge in the file, in canonical order.
    pub fn edges(&self) -> Result<Vec<Edge>> {
        let mut out = Vec::with_capacity(self.occurrences.len() + self.implements.len());
        for o in self.occurrences.iter() {
            out.push(self.occurrence_edge(&o)?);
        }
        out.extend(self.implements.iter().map(|l| self.implements_edge(l)));
        for d in self.documents.iter().filter(|d| d.included) {
            out.push(self.includes_edge(d)?);
        }
        for (src, kind, dst, proof) in &self.other_edges {
            out.push(Edge::new(src, kind, dst, serde_json::from_str(proof)?));
        }
        out.sort_by_cached_key(canonical);
        Ok(out)
    }

    fn occurrence_edge(&self, o: &Occurrence) -> Result<Edge> {
        let doc = &self.documents[o.doc as usize];
        let sym = self.symbols.get(o.symbol as usize);
        let file = file_id(&self.metadata.repo_key, &doc.path)?;
        let proof = json!({
            "path": doc.path,
            "range": o.span,
            "language": doc.language,
            "position_encoding": doc.position_encoding,
            "roles": o.roles,
            "indexer": self.metadata.indexer,
            "version": self.metadata.indexer_version,
        });
        Ok(if o.is_definition() {
            Edge::new(sym, "defined_in", file, proof)
        } else {
            Edge::new(file, "references", sym, proof)
        })
    }

    fn implements_edge(&self, l: &Implements) -> Edge {
        Edge::new(
            self.symbols.get(l.implementer as usize),
            "implements",
            self.symbols.get(l.interface as usize),
            json!({
                "source": IMPLEMENTS_SOURCES[l.source as usize],
                "is_reference": l.is_reference,
                "indexer": self.metadata.indexer,
                "version": self.metadata.indexer_version,
            }),
        )
    }

    fn includes_edge(&self, d: &Document) -> Result<Edge> {
        let repo = &self.metadata.repo_key;
        let proof = Map::from_iter([("path".to_string(), json!(d.path))]);
        Ok(Edge::new(
            repo_id(repo)?,
            "includes",
            file_id(repo, &d.path)?,
            Value::Object(proof),
        ))
    }
}

// ---------------------------------------------------------------------------
// FactFile -> bytes
// ---------------------------------------------------------------------------

impl FactFile {
    pub fn encode(&self) -> Result<EncodedFacts> {
        let encodings: BTreeSet<i32> = self
            .documents
            .iter()
            .filter(|d| !d.language.is_empty())
            .map(|d| d.position_encoding)
            .collect();
        let shared = match encodings.first() {
            Some(e) if encodings.len() == 1 => u32::try_from(*e).unwrap_or(0),
            _ => 0,
        };
        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&shared.to_le_bytes());
        bytes.extend_from_slice(&(SECTION_COUNT as u32).to_le_bytes());
        bytes.resize(HEADER_LEN, 0);

        let mut directory = Vec::with_capacity(SECTION_COUNT * ENTRY_LEN);
        for section in SECTIONS {
            let raw = self.encode_section(section)?;
            let packed = zstd::bulk::compress(&raw, ZSTD_LEVEL)?;
            if !fits_limits(packed.len() as u64, raw.len() as u64) {
                return Err(LinchpinError::Storage(format!(
                    "{section:?} section is too large for a fact file"
                )));
            }
            directory.extend_from_slice(&(section as u32).to_le_bytes());
            directory.extend_from_slice(&CODEC_ZSTD.to_le_bytes());
            directory.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            directory.extend_from_slice(&(packed.len() as u64).to_le_bytes());
            directory.extend_from_slice(&(raw.len() as u64).to_le_bytes());
            directory.extend_from_slice(&digest_bytes(&raw)?);
            bytes.extend_from_slice(&packed);
        }
        let footer = digest_bytes(&directory)?;
        let directory_offset = bytes.len() as u64;
        bytes.extend_from_slice(&directory);
        bytes.extend_from_slice(&directory_offset.to_le_bytes());
        bytes.extend_from_slice(&(directory.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&footer);
        bytes.extend_from_slice(END_MAGIC);
        Ok(EncodedFacts {
            sha256: sha256_hex(&bytes),
            footer_sha256: hex::encode(footer),
            bytes,
        })
    }

    fn encode_section(&self, section: Section) -> Result<Vec<u8>> {
        let mut w = Writer::default();
        match section {
            Section::Metadata => {
                let m = &self.metadata;
                for s in [
                    &m.repo_key,
                    &m.target,
                    &m.indexed_commit,
                    &m.indexer,
                    &m.indexer_version,
                ] {
                    w.str(s)?;
                }
                w.opt_str(m.inputs_sha256.as_deref())?;
                w.len(self.other_edges.len())?;
                for (src, kind, dst, proof) in &self.other_edges {
                    for s in [src, kind, dst, proof] {
                        w.str(s)?;
                    }
                }
            }
            Section::Documents => {
                w.len(self.documents.len())?;
                for d in &self.documents {
                    w.str(&d.path)?;
                    w.str(&d.language)?;
                    w.u32(d.position_encoding as u32);
                    w.u8(u8::from(d.included));
                    w.u8(u8::from(d.sha256.is_some()));
                    if let Some(sha) = &d.sha256 {
                        w.0.extend_from_slice(&unhex(sha)?);
                    }
                }
            }
            Section::SymbolIndex => {
                let mut text = String::new();
                self.symbols.write(&mut w, &mut text)?;
                self.metas.write(&mut w, &mut text)?;
                // Laid out for `split_text`.
                w.len(text.len())?;
                return Ok([text.into_bytes(), w.0].concat());
            }
            Section::Postings => {
                self.occurrences_of.write(&mut w)?;
                let l = &self.implements;
                w.column(l.iter().map(|l| l.implementer))?;
                w.column(l.iter().map(|l| l.interface))?;
                w.column(l.iter().map(|l| u32::from(l.source)))?;
                w.column(l.iter().map(|l| u32::from(l.is_reference)))?;
                self.implemented_by.write(&mut w)?;
            }
            Section::Occurrences => self.occurrences.write(&mut w)?,
            Section::MethodIndex => w.column(self.methods.iter())?,
            Section::PackagesAndSkipped => {
                w.len(self.packages.len())?;
                for ((scheme, manager, name), versions) in &self.packages {
                    for s in [scheme, manager, name] {
                        w.str(s)?;
                    }
                    w.strs(versions.iter().map(String::as_str))?;
                }
                w.len(self.skipped.len())?;
                for f in &self.skipped {
                    for s in [&f.path, &f.language, &f.reason, &f.package_name] {
                        w.str(s)?;
                    }
                    for list in [&f.imports, &f.identifiers, &f.flags] {
                        w.strs(list.iter().map(String::as_str))?;
                    }
                    w.u8(u8::from(f.defines.is_some()));
                    if let Some(names) = &f.defines {
                        w.strs(names.iter().map(String::as_str))?;
                    }
                }
            }
            Section::Between => w.opt_str(self.between.as_deref())?,
        }
        Ok(w.0)
    }
}

fn unhex(sha: &str) -> Result<[u8; 32]> {
    let mut out = [0; 32];
    hex::decode_to_slice(sha, &mut out).map_err(|_| corrupt("invalid SHA-256"))?;
    Ok(out)
}

fn digest_bytes(bytes: &[u8]) -> Result<[u8; 32]> {
    unhex(&sha256_hex(bytes))
}

// ---------------------------------------------------------------------------
// bytes -> FactFile
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectionEntry {
    kind: u32,
    codec: u32,
    pub offset: u64,
    pub compressed_len: u64,
    uncompressed_len: u64,
    sha256: [u8; 32],
}

/// The verified section directory. A reader can fetch it with one range request for the last
/// [`FOOTER_LEN`] bytes, then fetch only the sections it needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directory([SectionEntry; SECTION_COUNT]);

impl Directory {
    /// Parse the last [`FOOTER_LEN`] bytes of a `file_len`-byte file.
    pub fn parse(tail: &[u8], file_len: u64, expected_footer_sha256: &str) -> Result<Self> {
        if tail.len() != FOOTER_LEN {
            return Err(corrupt("wrong footer length"));
        }
        let (directory, trailer) = tail.split_at(SECTION_COUNT * ENTRY_LEN);
        let mut t = Reader::new(trailer.to_vec());
        let offset = t.u64()?;
        let len = t.u64()?;
        let footer: [u8; 32] = t.array()?;
        if t.take(8)? != END_MAGIC {
            return Err(corrupt("missing end marker"));
        }
        if footer != unhex(expected_footer_sha256)? || digest_bytes(directory)? != footer {
            return Err(corrupt("directory digest mismatch"));
        }
        if len != directory.len() as u64 || offset.checked_add(FOOTER_LEN as u64) != Some(file_len)
        {
            return Err(corrupt("directory is not at the end of the file"));
        }
        let mut r = Reader::new(directory.to_vec());
        let mut next = HEADER_LEN as u64;
        let mut entries = Vec::with_capacity(SECTION_COUNT);
        for section in SECTIONS {
            let e = SectionEntry {
                kind: r.u32()?,
                codec: r.u32()?,
                offset: r.u64()?,
                compressed_len: r.u64()?,
                uncompressed_len: r.u64()?,
                sha256: r.array()?,
            };
            if e.kind != section as u32 || e.codec != CODEC_ZSTD || e.offset != next {
                return Err(corrupt(format!("unexpected {section:?} entry")));
            }
            if !fits_limits(e.compressed_len, e.uncompressed_len) {
                return Err(corrupt(format!("{section:?} section is too large")));
            }
            next += e.compressed_len;
            entries.push(e);
        }
        if next != offset {
            return Err(corrupt("sections do not fill the file"));
        }
        let entries = entries.try_into().map_err(|_| corrupt("wrong directory"))?;
        Ok(Self(entries))
    }

    pub fn entry(&self, section: Section) -> &SectionEntry {
        &self.0[section as usize - 1]
    }

    /// The bytes of one section as they are in `file`, whose directory this is.
    fn packed<'a>(&self, section: Section, file: &'a [u8]) -> &'a [u8] {
        let e = self.entry(section);
        let start = e.offset as usize;
        &file[start..start + e.compressed_len as usize]
    }

    /// Decompress one section and check it against the directory.
    pub fn open(&self, section: Section, packed: &[u8]) -> Result<Vec<u8>> {
        let raw = self.inflate(section, packed)?;
        if digest_bytes(&raw)? != self.entry(section).sha256 {
            return Err(corrupt(format!("{section:?} digest mismatch")));
        }
        Ok(raw)
    }

    fn inflate(&self, section: Section, packed: &[u8]) -> Result<Vec<u8>> {
        let e = self.entry(section);
        if packed.len() as u64 != e.compressed_len {
            return Err(corrupt(format!("{section:?} section is truncated")));
        }
        // The cap was checked before this allocation, and `take` stops an oversized stream.
        let mut raw = Vec::with_capacity(e.uncompressed_len as usize + 1);
        zstd::stream::read::Decoder::new(packed)?
            .take(e.uncompressed_len + 1)
            .read_to_end(&mut raw)
            .map_err(|err| corrupt(format!("{section:?}: {err}")))?;
        if raw.len() as u64 != e.uncompressed_len {
            return Err(corrupt(format!("{section:?} has the wrong length")));
        }
        Ok(raw)
    }
}

impl FactFile {
    /// Check and decode a whole file. Any mismatch is an error, never a partial result.
    ///
    /// The file's own digest covers every section, so the section digests are not compared. A file
    /// must pass [`FactFile::verify`] before it enters a store.
    pub fn decode(bytes: &[u8], expected_sha256: &str) -> Result<Self> {
        Self::decode_with(bytes, expected_sha256, Directory::inflate)
    }

    /// As [`FactFile::decode`], and compare each section's digest, which range readers rely on.
    pub fn verify(bytes: &[u8], expected_sha256: &str) -> Result<Self> {
        Self::decode_with(bytes, expected_sha256, Directory::open)
    }

    /// The files that the map leaves out, without decoding the rest, and how many bytes of the file
    /// they take. The whole file is checked, as in [`FactFile::decode`].
    pub fn decode_skipped(
        bytes: &[u8],
        expected_sha256: &str,
    ) -> Result<(Vec<SkippedFileRecord>, usize)> {
        let directory = checked_directory(bytes, expected_sha256)?;
        let section = Section::PackagesAndSkipped;
        let packed = directory.packed(section, bytes);
        let raw = directory.inflate(section, packed)?;
        Ok((read_packages_and_skipped(raw)?.1, packed.len()))
    }

    fn decode_with(
        bytes: &[u8],
        expected_sha256: &str,
        open: fn(&Directory, Section, &[u8]) -> Result<Vec<u8>>,
    ) -> Result<Self> {
        let directory = checked_directory(bytes, expected_sha256)?;
        Self::from_sections(|section| open(&directory, section, directory.packed(section, bytes)))
    }

    /// Symbols and occurrences are read side by side, because they take most of the time.
    fn from_sections(open: impl Fn(Section) -> Result<Vec<u8>> + Sync) -> Result<Self> {
        let read = |section| open(section).map(Reader::new);
        let (symbols, occurrences) = std::thread::scope(|s| {
            let symbols = s.spawn(|| read_symbols(open(Section::SymbolIndex)?));
            let occurrences = Occurrences::read(read(Section::Occurrences)?).and_then(|o| {
                let mut r = read(Section::Postings)?;
                Ok((Lists::read(&mut r, &o.symbol)?, r, o))
            });
            let symbols = symbols
                .join()
                .map_err(|_| LinchpinError::Storage("fact file reader panicked".to_string()))?;
            Ok::<_, LinchpinError>((symbols?, occurrences?))
        })?;
        let (symbols, metas) = symbols;
        let (occurrences_of, mut postings, occurrences) = occurrences;

        let mut r = read(Section::Metadata)?;
        let metadata = Metadata {
            repo_key: r.str()?,
            target: r.str()?,
            indexed_commit: r.str()?,
            indexer: r.str()?,
            indexer_version: r.str()?,
            inputs_sha256: r.opt_str()?,
        };
        let other_edges = (0..r.len(16)?)
            .map(|_| Ok((r.str()?, r.str()?, r.str()?, r.str()?)))
            .collect::<Result<Vec<_>>>()?;
        r.end()?;

        let mut r = read(Section::Documents)?;
        let documents = (0..r.len(14)?)
            .map(|_| {
                Ok(Document {
                    path: r.str()?,
                    language: r.str()?,
                    position_encoding: r.u32()? as i32,
                    included: r.flag()?,
                    sha256: if r.flag()? {
                        Some(hex::encode(r.array::<32>()?))
                    } else {
                        None
                    },
                })
            })
            .collect::<Result<Vec<_>>>()?;
        r.end()?;
        if !documents.is_sorted_by(|a, b| a.path < b.path) {
            return Err(corrupt("documents are not sorted"));
        }
        let known = |id: u32| (id as usize) < documents.len();
        if !occurrences.doc.max().is_none_or(known)
            || !metas.def_doc.iter().all(|id| id == NONE || known(id))
        {
            return Err(corrupt("document out of range"));
        }

        let r = &mut postings;
        let implementer = r.column()?;
        let n = implementer.len;
        let interface = r.column_of(n)?;
        let source = r.column_of(n)?;
        let is_reference = r.column_of(n)?;
        let implemented_by = Lists::read(r, &interface)?;
        postings.end()?;
        // Every symbol and interface id has a list, so this puts those ids in range too.
        if [&occurrences_of, &implemented_by]
            .iter()
            .any(|l| l.ends.len != symbols.len())
        {
            return Err(corrupt("index does not cover every symbol"));
        }
        let mut implements = Vec::with_capacity(n);
        for i in 0..n {
            let known = (implementer.get(i) as usize) < symbols.len()
                && (source.get(i) as usize) < IMPLEMENTS_SOURCES.len()
                && is_reference.get(i) <= 1;
            if !known {
                return Err(corrupt("invalid implements link"));
            }
            implements.push(Implements {
                implementer: implementer.get(i),
                interface: interface.get(i),
                source: source.get(i) as u8,
                is_reference: is_reference.get(i) == 1,
            });
        }
        if !implements.is_sorted_by(|a, b| a < b) {
            return Err(corrupt("implements links are not sorted"));
        }

        let mut r = read(Section::MethodIndex)?;
        let methods = r.column()?;
        r.end()?;
        if methods != method_index(&metas) {
            return Err(corrupt("method index disagrees with the facts"));
        }

        let (packages, skipped) = read_packages_and_skipped(open(Section::PackagesAndSkipped)?)?;
        let mut r = read(Section::Between)?;
        let between = r.opt_str()?;
        r.end()?;

        Ok(Self {
            metadata,
            other_edges,
            documents,
            symbols,
            metas,
            occurrences_of,
            implements,
            implemented_by,
            occurrences,
            methods,
            packages,
            skipped,
            between,
        })
    }
}

/// Check a whole file against its digest, and its header, and return where its sections are.
fn checked_directory(bytes: &[u8], expected_sha256: &str) -> Result<Directory> {
    if sha256_hex(bytes) != expected_sha256 {
        return Err(corrupt("SHA-256 does not match its name"));
    }
    let header = bytes
        .get(..HEADER_LEN)
        .ok_or_else(|| corrupt("too short"))?;
    let mut h = Reader::new(header.to_vec());
    if h.take(8)? != MAGIC {
        return Err(corrupt("not a fact file"));
    }
    let version = u16::from_le_bytes(h.array()?);
    let flags = u16::from_le_bytes(h.array()?);
    if version != FORMAT_VERSION || flags != 0 {
        return Err(LinchpinError::Storage(format!(
            "unsupported fact file version {version}, flags {flags}"
        )));
    }
    let _shared_encoding = h.u32()?;
    let sections = h.u32()? as usize;
    if sections != SECTION_COUNT {
        return Err(corrupt(format!("{sections} sections")));
    }
    if h.take(HEADER_LEN - 20)?.iter().any(|b| *b != 0) {
        return Err(corrupt("reserved header bytes are set"));
    }
    let split = bytes
        .len()
        .checked_sub(FOOTER_LEN)
        .filter(|n| *n >= HEADER_LEN)
        .ok_or_else(|| corrupt("too short"))?;
    let tail = &bytes[split..];
    let footer = hex::encode(&tail[FOOTER_LEN - 40..FOOTER_LEN - 8]);
    Directory::parse(tail, bytes.len() as u64, &footer)
}

fn read_packages_and_skipped(raw: Vec<u8>) -> Result<(PackageVersionsMap, Vec<SkippedFileRecord>)> {
    let mut r = Reader::new(raw);
    let packages = (0..r.len(16)?)
        .map(|_| {
            let key = (r.str()?, r.str()?, r.str()?);
            Ok((key, r.strs()?.into_iter().collect()))
        })
        .collect::<Result<PackageVersionsMap>>()?;
    let skipped = (0..r.len(29)?)
        .map(|_| {
            Ok(SkippedFileRecord {
                path: r.str()?,
                language: r.str()?,
                reason: r.str()?,
                package_name: r.str()?,
                imports: r.strs()?,
                identifiers: r.strs()?,
                flags: r.strs()?,
                defines: r.flag()?.then(|| r.strs()).transpose()?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    r.end()?;
    Ok((packages, skipped))
}

fn read_symbols(raw: Vec<u8>) -> Result<(Strings, Metas)> {
    let (mut t, mut r) = split_text(raw)?;
    let symbols = t.strings(&mut r, None)?;
    let metas = Metas::read(&mut r, &mut t, symbols.len())?;
    r.end()?;
    t.end()?;
    // Lookup is a binary search, so an unsorted list would miss symbols that are present.
    let (mut last, mut next) = (String::new(), String::new());
    for (i, symbol) in symbols.iter().enumerate() {
        write_join_key(symbol, &mut next);
        if i > 0 && (last.as_str(), symbols.get(i - 1)) >= (next.as_str(), symbol) {
            return Err(corrupt("symbols are not sorted"));
        }
        std::mem::swap(&mut last, &mut next);
    }
    Ok((symbols, metas))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> FactFile {
        let proof = |line: i32, roles: i32| {
            json!({
                "path": "a.go", "range": [line, 0, line, 3], "language": "go",
                "position_encoding": 1, "roles": roles, "indexer": "t", "version": "1",
            })
        };
        let (a, b) = ("scip:t go p v1 A#", "scip:t go p v1 A#Run().");
        let no_meta = "scip:t go p v1 B#";
        let link = json!({"source": "scip", "is_reference": false, "indexer": "t", "version": "1"});
        let meta = |symbol: &str, method: &str| SymbolMeta {
            symbol: symbol.into(),
            join_key: symbol_join_key(symbol),
            method_name: method.into(),
            def_file: "file:o/r//a.go".into(),
            embedded_types: vec!["e".into()],
            ..Default::default()
        };
        let batch = Batch {
            edges: vec![
                Edge::new(a, "defined_in", "file:o/r//a.go", proof(1, 1)),
                Edge::new("file:o/r//a.go", "references", a, proof(2, 0)),
                Edge::new("file:o/r//a.go", "references", b, proof(3, 0)),
                Edge::new("file:o/r//a.go", "references", no_meta, proof(4, 0)),
                Edge::new(b, "implements", a, link),
                Edge::new(
                    "repo:o/r",
                    "includes",
                    "file:o/r//a.go",
                    json!({"path": "a.go"}),
                ),
                Edge::new("pkg:x", "built_from", "repo:o/r", json!({})),
            ],
            symbol_meta: vec![meta(a, ""), meta(b, "Run")],
            skipped_files: vec![SkippedFileRecord {
                path: "w.go".into(),
                imports: vec!["os".into()],
                defines: Some(vec!["Open".into()]),
                ..Default::default()
            }],
            ..Default::default()
        };
        let row = json!({
            "repo": "o/r", "target": "go", "commit": "c", "files": {"file:o/r//a.go": "a".repeat(64)},
        });
        FactFile::build(&FactSource::from_row(&row, &batch).unwrap()).unwrap()
    }

    fn reread(f: &FactFile) -> Result<FactFile> {
        let e = f.encode()?;
        FactFile::decode(&e.bytes, &e.sha256)
    }

    fn edit(c: &mut Column, change: impl FnOnce(&mut Vec<u32>)) {
        let mut values: Vec<u32> = c.iter().collect();
        change(&mut values);
        *c = Column::new(values);
    }

    fn edit_text(s: &mut Strings, change: impl FnOnce(&mut Vec<&str>)) {
        let old = s.clone();
        let mut values: Vec<&str> = old.iter().collect();
        change(&mut values);
        *s = Strings::new(values).unwrap();
    }

    fn edit_occurrences(f: &mut FactFile, change: impl FnOnce(&mut Vec<Occurrence>)) {
        let mut rows: Vec<Occurrence> = f.occurrences.iter().collect();
        change(&mut rows);
        f.occurrences = Occurrences::new(&rows);
    }

    /// Digests prove a file is what its writer produced, not that the writer was right.
    #[test]
    fn an_index_that_would_hide_a_fact_is_rejected() {
        let good = facts();
        assert_eq!(reread(&good).unwrap(), good);
        type Damage = fn(&mut FactFile);
        let breaks: [(&str, Damage); 25] = [
            ("embedded types that go backwards", |f| {
                edit(&mut f.metas.embedded_ends, |v| v[0] = 9);
            }),
            ("embedded types left out", |f| {
                edit(&mut f.metas.embedded_ends, |v| v[1] = 1);
            }),
            ("missing reference", |f| {
                edit(&mut f.occurrences_of.items, |v| v.truncate(v.len() - 1));
                edit(&mut f.occurrences_of.ends, |v| *v.last_mut().unwrap() -= 1);
            }),
            ("reference under another symbol", |f| {
                edit(&mut f.occurrences_of.ends, |v| v[0] -= 1);
            }),
            ("references left out of every list", |f| {
                edit(&mut f.occurrences_of.ends, |v| *v.last_mut().unwrap() -= 1);
            }),
            ("lists that go backwards", |f| {
                edit(&mut f.occurrences_of.ends, |v| v[1] = 0);
            }),
            ("lists that run past the end", |f| {
                edit(&mut f.occurrences_of.ends, |v| *v.last_mut().unwrap() += 1);
            }),
            ("a symbol without a list of references", |f| {
                edit_text(&mut f.symbols, |v| v.push("scip:t go p v1 Z#"));
                edit(&mut f.implemented_by.ends, |v| v.push(*v.last().unwrap()));
            }),
            ("a symbol without a list of implementers", |f| {
                edit_text(&mut f.symbols, |v| v.push("scip:t go p v1 Z#"));
                edit(&mut f.occurrences_of.ends, |v| v.push(*v.last().unwrap()));
            }),
            ("missing implementer", |f| {
                edit(&mut f.implemented_by.items, Vec::clear);
                edit(&mut f.implemented_by.ends, |v| v.fill(0));
            }),
            ("missing method", |f| edit(&mut f.methods, Vec::clear)),
            ("unsorted symbols", |f| {
                edit_text(&mut f.symbols, |v| v.reverse())
            }),
            ("unsorted occurrences", |f| {
                edit_occurrences(f, |v| v.reverse())
            }),
            ("implementer out of range", |f| {
                f.implements[0].implementer = f.symbols.len() as u32;
            }),
            ("interface out of range", |f| {
                f.implements[0].interface = f.symbols.len() as u32;
            }),
            ("unknown implements source", |f| {
                f.implements[0].source = IMPLEMENTS_SOURCES.len() as u8;
            }),
            ("occurrence symbol out of range", |f| {
                let id = f.symbols.len() as u32;
                edit(&mut f.occurrences.symbol, |v| *v.last_mut().unwrap() = id);
            }),
            ("occurrence document out of range", |f| {
                let id = f.documents.len() as u32;
                edit(&mut f.occurrences.doc, |v| *v.last_mut().unwrap() = id);
            }),
            ("definition document out of range", |f| {
                let id = f.documents.len() as u32;
                edit(&mut f.metas.def_doc, |v| v[0] = id);
            }),
            ("metadata for a symbol out of range", |f| {
                let id = f.symbols.len() as u32;
                edit(&mut f.metas.symbol, |v| *v.last_mut().unwrap() = id);
            }),
            ("metadata for one symbol twice", |f| {
                edit(&mut f.metas.symbol, |v| v[1] = v[0]);
            }),
            ("repeated document", |f| {
                f.documents.push(f.documents[0].clone());
            }),
            ("repeated symbol", |f| {
                edit_text(&mut f.symbols, |v| v.push(*v.last().unwrap()));
                for lists in [&mut f.occurrences_of, &mut f.implemented_by] {
                    edit(&mut lists.ends, |v| v.push(*v.last().unwrap()));
                }
            }),
            // Both indexes stay consistent, so only the ordering check can notice these two.
            ("repeated occurrence", |f| {
                let id = f.occurrences.len() as u32;
                edit_occurrences(f, |v| v.push(*v.last().unwrap()));
                edit(&mut f.occurrences_of.items, |v| v.push(id));
                edit(&mut f.occurrences_of.ends, |v| *v.last_mut().unwrap() += 1);
            }),
            ("repeated implements link", |f| {
                f.implements.push(f.implements[0]);
                edit(&mut f.implemented_by.items, |v| v.push(1));
                edit(&mut f.implemented_by.ends, |v| {
                    v.iter_mut().for_each(|e| *e += 1)
                });
            }),
        ];
        for (what, damage) in breaks {
            let mut bad = good.clone();
            damage(&mut bad);
            assert!(reread(&bad).is_err(), "{what}");
        }
    }

    #[test]
    fn partition_finds_every_boundary() {
        for n in 0..20 {
            for boundary in 0..=n {
                assert_eq!(
                    partition(n, |i| i < boundary),
                    boundary,
                    "{boundary} of {n}"
                );
            }
        }
    }

    #[test]
    fn text_split_at_another_place_is_not_equal() {
        let strings = |items: [&'static str; 2]| Strings::new(items).unwrap();
        assert_eq!(strings(["ab", "c"]), strings(["ab", "c"]));
        assert_ne!(strings(["ab", "c"]), strings(["a", "bc"]));
    }

    #[test]
    fn metadata_is_found_for_exactly_the_symbols_that_have_it() {
        let f = facts();
        for (symbol, method) in [
            ("scip:t go p v1 A#", ""),
            ("scip:t go p v1 A#Run().", "Run"),
        ] {
            let meta = f.symbol_meta(symbol).unwrap().unwrap();
            assert_eq!(
                (meta.symbol.as_str(), meta.method_name.as_str()),
                (symbol, method)
            );
            assert_eq!(meta.embedded_types, ["e"], "{symbol}");
        }
        // `B#` sorts after every symbol with metadata. Then drop the metadata of the first symbol.
        assert_eq!(f.symbol_meta("scip:t go p v1 B#").unwrap(), None);
        let mut without_first = f.clone();
        without_first.metas.symbol = Column::new([1, 2]);
        assert_eq!(
            without_first.symbol_meta("scip:t go p v1 A#").unwrap(),
            None
        );
    }

    #[test]
    fn ordinary_edges_use_the_columns() {
        let f = facts();
        assert_eq!(f.occurrences.len(), 4);
        assert_eq!(f.implements.len(), 1);
        assert!(f.documents.iter().all(|d| d.included));
        let kinds: Vec<&str> = f.other_edges.iter().map(|e| e.1.as_str()).collect();
        assert_eq!(kinds, ["built_from"]);
    }

    #[test]
    fn a_forward_definition_is_not_a_definition() {
        let roles = [0, 0x1, 0x8, 0x9, 0x40, 0x41];
        assert_eq!(
            roles.map(is_definition),
            [false, true, false, true, false, false]
        );
    }

    #[test]
    fn section_size_limits_are_inclusive() {
        assert!(fits_limits(MAX_COMPRESSED, MAX_UNCOMPRESSED));
        assert!(!fits_limits(MAX_COMPRESSED + 1, 0));
        assert!(!fits_limits(0, MAX_UNCOMPRESSED + 1));
    }

    #[test]
    fn a_list_that_repeats_an_item_is_rejected() {
        let read = |items: [u32; 2]| {
            let mut w = Writer::default();
            let ends = Column::new([2]);
            let items = Column::new(items);
            Lists { ends, items }.write(&mut w).unwrap();
            Lists::read(&mut Reader::new(w.0), &Column::new([0, 0]))
        };
        assert!(read([0, 1]).is_ok());
        assert!(read([0, 0]).is_err());
    }

    #[test]
    fn text_must_be_used_up_and_split_between_characters() {
        let read = |text: &str, lengths: &[u32]| {
            let mut w = Writer::default();
            w.column(lengths.iter().copied()).unwrap();
            w.len(text.len()).unwrap();
            let (mut t, mut r) = split_text([text.as_bytes(), &w.0].concat())?;
            let out = t.strings(&mut r, None)?;
            r.end()?;
            t.end()?;
            Ok::<_, LinchpinError>(out)
        };
        let ok = read("aé", &[1, 0, 2]).unwrap();
        assert_eq!(ok.iter().collect::<Vec<_>>(), ["a", "", "é"]);
        for lengths in [&[1, 1, 1][..], &[1], &[4], &[u32::MAX]] {
            assert!(read("aé", lengths).is_err(), "{lengths:?}");
        }
        assert!(split_text(vec![1, 0, 0, 0]).is_err());
        assert!(split_text(vec![0, 0, 0]).is_err());
        assert!(split_text(vec![0xff, 1, 0, 0, 0]).is_err());
    }

    #[test]
    fn a_section_longer_than_the_directory_says_is_rejected() {
        let mut directory = Directory(
            [SectionEntry {
                kind: 1,
                codec: CODEC_ZSTD,
                offset: 64,
                compressed_len: 0,
                uncompressed_len: 3,
                sha256: digest_bytes(b"abc").unwrap(),
            }; SECTION_COUNT],
        );
        let mut open = |raw: &[u8]| {
            let packed = zstd::bulk::compress(raw, ZSTD_LEVEL).unwrap();
            directory.0[0].compressed_len = packed.len() as u64;
            directory.open(Section::Metadata, &packed)
        };
        assert_eq!(open(b"abc").unwrap(), b"abc");
        assert!(open(b"abcd").is_err());
    }

    #[test]
    fn each_directory_field_is_checked_on_its_own() {
        let e = facts().encode().unwrap();
        let tail = &e.bytes[e.bytes.len() - FOOTER_LEN..];
        // Damage one byte of the second entry, then make both footer digests valid again.
        let parse = |at: usize, by: u8| {
            let mut tail = tail.to_vec();
            tail[ENTRY_LEN + at] ^= by;
            let digest = digest_bytes(&tail[..SECTION_COUNT * ENTRY_LEN]).unwrap();
            tail[FOOTER_LEN - 40..FOOTER_LEN - 8].copy_from_slice(&digest);
            Directory::parse(&tail, e.bytes.len() as u64, &hex::encode(digest))
        };
        assert!(parse(0, 0).is_ok());
        for (field, at) in [("kind", 0), ("codec", 4), ("offset", 8), ("length", 16)] {
            assert!(parse(at, 2).is_err(), "{field}");
        }
    }

    #[test]
    fn the_header_names_an_encoding_only_when_every_document_shares_it() {
        let mut f = facts();
        let header = |f: &FactFile| f.encode().unwrap().bytes[12..16].to_vec();
        assert_eq!(header(&f), [1, 0, 0, 0]);
        f.documents.push(Document {
            path: "b.go".into(),
            position_encoding: 2,
            ..f.documents[0].clone()
        });
        assert_eq!(header(&f), [0, 0, 0, 0]);
    }

    /// Section digests stop random damage early, so feed damaged sections straight to the parser.
    #[test]
    fn damaged_sections_never_panic_and_never_overallocate() {
        let good = facts();
        for target in SECTIONS {
            let raw = good.encode_section(target).unwrap();
            for i in 0..raw.len() {
                for v in [0x00, 0x01, 0x7f, 0xff] {
                    let mut bad = raw.clone();
                    bad[i] = v;
                    let _ = FactFile::from_sections(|s| {
                        if s == target {
                            Ok(bad.clone())
                        } else {
                            good.encode_section(s)
                        }
                    });
                }
                let cut = FactFile::from_sections(|s| {
                    if s == target {
                        Ok(raw[..i].to_vec())
                    } else {
                        good.encode_section(s)
                    }
                });
                assert!(cut.is_err(), "{target:?} cut at {i}");
            }
            let extended = FactFile::from_sections(|s| {
                let mut section = good.encode_section(s)?;
                if s == target {
                    section.push(0);
                }
                Ok(section)
            });
            assert!(extended.is_err(), "{target:?} with a trailing byte");
        }
    }
}
