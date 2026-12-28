//! `.lpf` v1: one complete, immutable fact file per indexed target (docs/DESIGN.md, "Storage").
//!
//! Layout: 64-byte header, seven zstd sections, a directory of 64-byte entries, a 56-byte trailer.
//! All integers are little-endian. Sections are sorted, so equal facts give equal bytes and the
//! file is named by its SHA-256. Files are read into memory, never mapped.
//!
//! Encoding is lossless by construction: an edge goes into the compact columns only when they
//! reproduce its proof exactly. Any other edge is stored verbatim in `METADATA`.

use crate::model::{
    canonical, file_id, parse_scip_symbol, relative, repo_id, sha256_hex, symbol_join_key,
    symbol_package_key, Batch, Edge, LinchpinError, Result, SkippedFileRecord, SymbolMeta,
};
use crate::store::PackageVersionsMap;
use percent_encoding::percent_decode_str;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;

const MAGIC: &[u8; 8] = b"LPFACT\x00\x01";
const END_MAGIC: &[u8; 8] = b"LPFEND\x01\x00";
const FORMAT_VERSION: u16 = 1;
const HEADER_LEN: usize = 64;
const ENTRY_LEN: usize = 64;
const TRAILER_LEN: usize = 56;
const SECTION_COUNT: usize = 7;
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
}

const SECTIONS: [Section; SECTION_COUNT] = [
    Section::Metadata,
    Section::Documents,
    Section::SymbolIndex,
    Section::Postings,
    Section::Occurrences,
    Section::MethodIndex,
    Section::PackagesAndSkipped,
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
    /// A length-prefixed column. Values of one field sit together, which is what lets zstd work.
    fn column(&mut self, vals: impl ExactSizeIterator<Item = u32>) -> Result<()> {
        self.len(vals.len())?;
        for v in vals {
            self.u32(v);
        }
        Ok(())
    }
}

struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, tail) = self
            .buf
            .split_at_checked(n)
            .ok_or_else(|| corrupt("truncated section"))?;
        self.buf = tail;
        Ok(head)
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
            .is_none_or(|need| need > self.buf.len())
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
    fn column(&mut self) -> Result<Vec<u32>> {
        let n = self.len(4)?;
        Ok(self
            .take(n * 4)?
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_le_bytes(*c))
            .collect())
    }
    fn column_of(&mut self, n: usize) -> Result<Vec<u32>> {
        let col = self.column()?;
        if col.len() != n {
            return Err(corrupt("column length mismatch"));
        }
        Ok(col)
    }
    fn end(self) -> Result<()> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(corrupt("trailing bytes in section"))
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
    ends: Vec<u32>,
    items: Vec<u32>,
}

impl Lists {
    fn group(keys: usize, pairs: impl Iterator<Item = (u32, u32)>) -> Result<Self> {
        let mut by_key: Vec<Vec<u32>> = vec![Vec::new(); keys];
        for (k, v) in pairs {
            by_key[k as usize].push(v);
        }
        let mut out = Self::default();
        for list in by_key {
            out.items.extend(list);
            out.ends.push(count(out.items.len())?);
        }
        Ok(out)
    }
    fn get(&self, key: u32) -> &[u32] {
        let k = key as usize;
        let start = if k == 0 { 0 } else { self.ends[k - 1] };
        &self.items[start as usize..self.ends[k] as usize]
    }
    fn write(&self, w: &mut Writer) -> Result<()> {
        w.column(self.ends.iter().copied())?;
        w.column(self.items.iter().copied())
    }
    /// Read lists that must hold each item exactly once, under the key `key_of` gives it. A
    /// missing entry would hide a reference and leave the answer looking complete.
    fn read(r: &mut Reader<'_>, keys: usize, key_of: &[u32]) -> Result<Self> {
        let ends = r.column_of(keys)?;
        let items = r.column()?;
        let ordered = ends.windows(2).all(|w| w[0] <= w[1]);
        if !ordered || ends.last().map_or(0, |e| *e as usize) != items.len() {
            return Err(corrupt("invalid list offsets"));
        }
        let lists = Self { ends, items };
        for key in 0..count(keys)? {
            let list = lists.get(key);
            let mine = |i: &u32| key_of.get(*i as usize) == Some(&key);
            if !list.iter().all(mine) || !list.windows(2).all(|w| w[0] < w[1]) {
                return Err(corrupt("index disagrees with the facts"));
            }
        }
        if lists.items.len() != key_of.len() {
            return Err(corrupt("index is incomplete"));
        }
        Ok(lists)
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
                indexed_commit: text("commit")?,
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactFile {
    metadata: Metadata,
    other_edges: Vec<(String, String, String, String)>,
    documents: Vec<Document>,
    /// Raw versioned symbols, sorted by `(join key, symbol)`: versions of one symbol are adjacent.
    symbols: Vec<String>,
    /// Indexed by symbol id.
    meta: Vec<Option<SymbolMeta>>,
    /// Occurrence ids by symbol.
    occurrences_of: Lists,
    /// Sorted by implementer; `implemented_by` holds ids into it by interface.
    implements: Vec<Implements>,
    implemented_by: Lists,
    /// Sorted, so each document's occurrences are one run.
    occurrences: Vec<Occurrence>,
    /// See `method_index`.
    methods: Vec<u32>,
    packages: PackageVersionsMap,
    skipped: Vec<SkippedFileRecord>,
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
        let symbols: Vec<String> = keyed.iter().map(|(_, s)| s.to_string()).collect();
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

        let mut meta: Vec<Option<SymbolMeta>> = vec![None; symbols.len()];
        let mut meta_keys: BTreeSet<&str> = BTreeSet::new();
        for s in &src.batch.symbol_meta {
            if s.join_key != symbol_join_key(&s.symbol) || !meta_keys.insert(&s.join_key) {
                return Err(LinchpinError::Usage(format!(
                    "inconsistent symbol metadata for {}",
                    s.symbol
                )));
            }
            if !s.def_file.is_empty() && def_doc(&m.repo_key, s, &doc_ids).is_none() {
                return Err(LinchpinError::Usage(format!(
                    "{} is defined in an unlisted file",
                    s.symbol
                )));
            }
            meta[ids[s.symbol.as_str()] as usize] = Some(s.clone());
        }
        let mut packages = PackageVersionsMap::new();
        for id in occurrences
            .iter()
            .filter(|o| !o.is_definition())
            .map(|o| o.symbol)
            .collect::<BTreeSet<_>>()
        {
            let sym = &symbols[id as usize];
            if let (Some(key), Some(parsed)) = (symbol_package_key(sym), parse_scip_symbol(sym)) {
                packages
                    .entry(key)
                    .or_default()
                    .insert(parsed.version.to_string());
            }
        }
        let mut skipped = src.batch.skipped_files.clone();
        skipped.sort_by(|a, b| a.path.cmp(&b.path));

        Ok(Self {
            methods: method_index(&meta),
            metadata: m.clone(),
            other_edges: other.into_iter().collect(),
            occurrences_of: Lists::group(
                symbols.len(),
                occurrences.iter().zip(0u32..).map(|(o, i)| (o.symbol, i)),
            )?,
            implemented_by: Lists::group(
                symbols.len(),
                implements.iter().zip(0u32..).map(|(l, i)| (l.interface, i)),
            )?,
            documents: documents.into_values().collect(),
            symbols,
            meta,
            implements,
            occurrences,
            packages,
            skipped,
        })
    }
}

fn def_doc(repo: &str, s: &SymbolMeta, doc_ids: &HashMap<&str, u32>) -> Option<u32> {
    doc_ids
        .get(path_in_repo(repo, &s.def_file)?.as_str())
        .copied()
}

/// The plain path of a file node, if the node belongs to `repo`. File IDs escape paths.
fn path_in_repo(repo: &str, node: &str) -> Option<String> {
    let body = node.strip_prefix("file:")?;
    let path = body
        .strip_prefix(&relative(repo).ok()?)?
        .strip_prefix('/')?;
    let path = percent_decode_str(path).decode_utf8().ok()?;
    file_id(repo, &path)
        .is_ok_and(|id| id == node)
        .then(|| path.into_owned())
}

/// Ids of symbols with a method name, sorted by `(method name, id)`.
fn method_index(meta: &[Option<SymbolMeta>]) -> Vec<u32> {
    let mut named: Vec<(&str, u32)> = meta
        .iter()
        .zip(0u32..)
        .filter_map(|(s, id)| Some((s.as_ref()?.method_name.as_str(), id)))
        .filter(|(name, _)| !name.is_empty())
        .collect();
    named.sort_unstable();
    named.into_iter().map(|(_, id)| id).collect()
}

fn method_name(meta: &[Option<SymbolMeta>], id: u32) -> &str {
    meta[id as usize].as_ref().map_or("", |s| &s.method_name)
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

    /// Every raw symbol in the file, in join-key order.
    pub fn symbols(&self) -> &[String] {
        &self.symbols
    }

    pub fn symbol_metas(&self) -> impl Iterator<Item = &SymbolMeta> {
        self.meta.iter().flatten()
    }

    /// Ids of every version of the symbol that `node` names.
    fn versions(&self, node: &str) -> std::ops::Range<u32> {
        let key = symbol_join_key(node);
        let start = self
            .symbols
            .partition_point(|s| symbol_join_key(s).as_str() < key.as_str());
        let len = self.symbols[start..].partition_point(|s| symbol_join_key(s) == key);
        start as u32..(start + len) as u32
    }

    pub fn symbol_meta(&self, node: &str) -> Option<&SymbolMeta> {
        self.versions(node)
            .find_map(|id| self.meta[id as usize].as_ref())
    }

    pub fn symbol_metas_by_method(&self, name: &str) -> impl Iterator<Item = &SymbolMeta> {
        let start = self
            .methods
            .partition_point(|i| method_name(&self.meta, *i) < name);
        let len = self.methods[start..].partition_point(|i| method_name(&self.meta, *i) == name);
        self.methods[start..start + len]
            .iter()
            .filter_map(|i| self.meta[*i as usize].as_ref())
    }

    /// Edges leaving `node`, or arriving at it when `reverse`. A SCIP node matches every version
    /// of its symbol, as `Store::lookup` does.
    pub fn lookup(&self, node: &str, reverse: bool) -> Result<Vec<Edge>> {
        let key = symbol_join_key(node);
        let mut out = Vec::new();
        let versions = if node.starts_with("scip:") {
            self.versions(node)
        } else {
            0..0
        };
        for id in versions {
            for i in self.occurrences_of.get(id) {
                let o = &self.occurrences[*i as usize];
                if o.is_definition() != reverse {
                    out.push(self.occurrence_edge(o)?);
                }
            }
            if reverse {
                for i in self.implemented_by.get(id) {
                    out.push(self.implements_edge(&self.implements[*i as usize]));
                }
            } else {
                let start = self.implements.partition_point(|l| l.implementer < id);
                let own = self.implements[start..]
                    .iter()
                    .take_while(|l| l.implementer == id);
                out.extend(own.map(|l| self.implements_edge(l)));
            }
        }
        if let Some(path) = path_in_repo(&self.metadata.repo_key, node) {
            if let Ok(doc) = self.documents.binary_search_by(|d| d.path.cmp(&path)) {
                let id = doc as u32;
                let start = self.occurrences.partition_point(|o| o.doc < id);
                for o in self.occurrences[start..].iter().take_while(|o| o.doc == id) {
                    if o.is_definition() == reverse {
                        out.push(self.occurrence_edge(o)?);
                    }
                }
                if reverse && self.documents[doc].included {
                    out.push(self.includes_edge(&self.documents[doc])?);
                }
            }
        }
        if !reverse && node == repo_id(&self.metadata.repo_key)? {
            for d in self.documents.iter().filter(|d| d.included) {
                out.push(self.includes_edge(d)?);
            }
        }
        for (src, kind, dst, proof) in &self.other_edges {
            let side = if reverse { dst } else { src };
            // Outside `scip:` ids, a join key is the id itself.
            if symbol_join_key(side) == key {
                out.push(Edge::new(src, kind, dst, serde_json::from_str(proof)?));
            }
        }
        Ok(out)
    }

    /// Every edge in the file, in canonical order.
    pub fn edges(&self) -> Result<Vec<Edge>> {
        let mut out = Vec::with_capacity(self.occurrences.len() + self.implements.len());
        for o in &self.occurrences {
            out.push(self.occurrence_edge(o)?);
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
        let sym = &self.symbols[o.symbol as usize];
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
            &self.symbols[l.implementer as usize],
            "implements",
            &self.symbols[l.interface as usize],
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
                let doc_ids: HashMap<&str, u32> = self
                    .documents
                    .iter()
                    .map(|d| d.path.as_str())
                    .zip(0u32..)
                    .collect();
                w.strs(self.symbols.iter().map(String::as_str))?;
                w.column(self.meta.iter().map(|s| u32::from(s.is_some())))?;
                let metas: Vec<&SymbolMeta> = self.symbol_metas().collect();
                w.column(metas.iter().map(|s| s.kind as u32))?;
                w.column(metas.iter().map(|s| u32::from(s.sig_truncated)))?;
                w.column(
                    metas
                        .iter()
                        .map(|s| def_doc(&self.metadata.repo_key, s, &doc_ids).unwrap_or(NONE)),
                )?;
                for field in META_TEXT {
                    w.strs(metas.iter().map(|s| field(s).as_str()))?;
                }
                for s in &metas {
                    w.strs(s.embedded_types.iter().map(String::as_str))?;
                }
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
            Section::Occurrences => {
                let o = &self.occurrences;
                w.column(o.iter().map(|o| o.doc))?;
                for i in 0..4 {
                    w.column(o.iter().map(|o| o.span[i] as u32))?;
                }
                w.column(o.iter().map(|o| o.symbol))?;
                w.column(o.iter().map(|o| o.roles as u32))?;
            }
            Section::MethodIndex => w.column(self.methods.iter().copied())?,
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
                }
            }
        }
        Ok(w.0)
    }
}

/// Text fields of `SymbolMeta`, one column each. `symbol`, `join_key` and `def_file` are ids.
const META_TEXT: [fn(&SymbolMeta) -> &String; 6] = [
    |s| &s.signature,
    |s| &s.doc_sig,
    |s| &s.enclosing_type,
    |s| &s.method_name,
    |s| &s.ast_hash,
    |s| &s.access_modifier,
];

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
        let mut t = Reader { buf: trailer };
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
        let mut r = Reader { buf: directory };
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

    /// Decompress one section and check it against the directory.
    pub fn open(&self, section: Section, packed: &[u8]) -> Result<Vec<u8>> {
        let e = self.entry(section);
        if packed.len() as u64 != e.compressed_len {
            return Err(corrupt(format!("{section:?} section is truncated")));
        }
        // The cap was checked before this allocation, and `take` stops an oversized stream.
        let mut raw = Vec::with_capacity(e.uncompressed_len as usize);
        zstd::stream::read::Decoder::new(packed)?
            .take(e.uncompressed_len + 1)
            .read_to_end(&mut raw)
            .map_err(|err| corrupt(format!("{section:?}: {err}")))?;
        if raw.len() as u64 != e.uncompressed_len || digest_bytes(&raw)? != e.sha256 {
            return Err(corrupt(format!("{section:?} digest mismatch")));
        }
        Ok(raw)
    }
}

impl FactFile {
    /// Verify and decode a whole file. Any mismatch is an error, never a partial result.
    pub fn decode(bytes: &[u8], expected_sha256: &str) -> Result<Self> {
        if sha256_hex(bytes) != expected_sha256 {
            return Err(corrupt("SHA-256 does not match its name"));
        }
        let mut h = Reader { buf: bytes };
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
        let directory = Directory::parse(tail, bytes.len() as u64, &footer)?;
        let open = |section| {
            let e = directory.entry(section);
            let start = e.offset as usize;
            directory.open(section, &bytes[start..start + e.compressed_len as usize])
        };
        Self::from_sections(open)
    }

    fn from_sections(open: impl Fn(Section) -> Result<Vec<u8>>) -> Result<Self> {
        let raw = open(Section::Metadata)?;
        let mut r = Reader { buf: &raw };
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

        let raw = open(Section::Documents)?;
        let mut r = Reader { buf: &raw };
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
        if !documents.windows(2).all(|w| w[0].path < w[1].path) {
            return Err(corrupt("documents are not sorted"));
        }

        let raw = open(Section::SymbolIndex)?;
        let (symbols, meta) = read_symbols(&raw, &metadata.repo_key, &documents)?;

        let raw = open(Section::Occurrences)?;
        let mut r = Reader { buf: &raw };
        let doc = r.column()?;
        let n = doc.len();
        let mut span = Vec::with_capacity(4);
        for _ in 0..4 {
            span.push(r.column_of(n)?);
        }
        let symbol = r.column_of(n)?;
        let roles = r.column_of(n)?;
        r.end()?;
        let occurrences: Vec<Occurrence> = (0..n)
            .map(|i| Occurrence {
                doc: doc[i],
                span: [0, 1, 2, 3].map(|c: usize| span[c][i] as i32),
                symbol: symbol[i],
                roles: roles[i] as i32,
            })
            .collect();
        // `Lists::read` below rejects a symbol or interface id that is out of range.
        let in_range = |o: &Occurrence| (o.doc as usize) < documents.len();
        if !occurrences.iter().all(in_range) || !occurrences.windows(2).all(|w| w[0] < w[1]) {
            return Err(corrupt("invalid occurrences"));
        }

        let raw = open(Section::Postings)?;
        let mut r = Reader { buf: &raw };
        let occurrences_of = Lists::read(&mut r, symbols.len(), &symbol)?;
        let implementer = r.column()?;
        let n = implementer.len();
        let interface = r.column_of(n)?;
        let source = r.column_of(n)?;
        let is_reference = r.column_of(n)?;
        let implemented_by = Lists::read(&mut r, symbols.len(), &interface)?;
        r.end()?;
        let mut implements = Vec::with_capacity(n);
        for i in 0..n {
            let known = (implementer[i] as usize) < symbols.len()
                && (source[i] as usize) < IMPLEMENTS_SOURCES.len()
                && is_reference[i] <= 1;
            if !known {
                return Err(corrupt("invalid implements link"));
            }
            implements.push(Implements {
                implementer: implementer[i],
                interface: interface[i],
                source: source[i] as u8,
                is_reference: is_reference[i] == 1,
            });
        }
        if !implements.windows(2).all(|w| w[0] < w[1]) {
            return Err(corrupt("implements links are not sorted"));
        }

        let raw = open(Section::MethodIndex)?;
        let mut r = Reader { buf: &raw };
        let methods = r.column()?;
        r.end()?;
        if methods != method_index(&meta) {
            return Err(corrupt("method index disagrees with the facts"));
        }

        let raw = open(Section::PackagesAndSkipped)?;
        let mut r = Reader { buf: &raw };
        let packages = (0..r.len(16)?)
            .map(|_| {
                let key = (r.str()?, r.str()?, r.str()?);
                Ok((key, r.strs()?.into_iter().collect()))
            })
            .collect::<Result<PackageVersionsMap>>()?;
        let skipped = (0..r.len(28)?)
            .map(|_| {
                Ok(SkippedFileRecord {
                    path: r.str()?,
                    language: r.str()?,
                    reason: r.str()?,
                    package_name: r.str()?,
                    imports: r.strs()?,
                    identifiers: r.strs()?,
                    flags: r.strs()?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        r.end()?;

        Ok(Self {
            metadata,
            other_edges,
            documents,
            symbols,
            meta,
            occurrences_of,
            implements,
            implemented_by,
            occurrences,
            methods,
            packages,
            skipped,
        })
    }
}

type Symbols = (Vec<String>, Vec<Option<SymbolMeta>>);

fn read_symbols(raw: &[u8], repo: &str, documents: &[Document]) -> Result<Symbols> {
    let mut r = Reader { buf: raw };
    let symbols = r.strs()?;
    let keys: Vec<String> = symbols.iter().map(|s| symbol_join_key(s)).collect();
    // Lookup is a binary search, so an unsorted list would miss symbols that are present.
    if !(1..symbols.len()).all(|i| (&keys[i - 1], &symbols[i - 1]) < (&keys[i], &symbols[i])) {
        return Err(corrupt("symbols are not sorted"));
    }
    let has_meta = r.column_of(symbols.len())?;
    let kind = r.column()?;
    let n = kind.len();
    if has_meta.iter().any(|f| *f > 1) || has_meta.iter().filter(|f| **f == 1).count() != n {
        return Err(corrupt("symbol metadata count mismatch"));
    }
    let truncated = r.column_of(n)?;
    let def_docs = r.column_of(n)?;
    let mut text = Vec::with_capacity(META_TEXT.len());
    for _ in META_TEXT {
        let col = r.strs()?;
        if col.len() != n {
            return Err(corrupt("column length mismatch"));
        }
        text.push(col.into_iter());
    }
    let mut meta = Vec::with_capacity(symbols.len());
    let mut i = 0;
    for ((symbol, join_key), has) in symbols.iter().zip(keys).zip(has_meta) {
        if has == 0 {
            meta.push(None);
            continue;
        }
        let def_file = match def_docs[i] {
            NONE => String::new(),
            id => {
                let doc = documents
                    .get(id as usize)
                    .ok_or_else(|| corrupt("definition file out of range"))?;
                file_id(repo, &doc.path)?
            }
        };
        let mut next = |c: usize| text[c].next().unwrap_or_default();
        meta.push(Some(SymbolMeta {
            symbol: symbol.clone(),
            join_key,
            kind: kind[i] as i32,
            signature: next(0),
            doc_sig: next(1),
            enclosing_type: next(2),
            method_name: next(3),
            embedded_types: Vec::new(),
            def_file,
            ast_hash: next(4),
            access_modifier: next(5),
            sig_truncated: truncated[i] == 1,
        }));
        i += 1;
    }
    for s in meta.iter_mut().flatten() {
        s.embedded_types = r.strs()?;
    }
    r.end()?;
    Ok((symbols, meta))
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
            def_file: "file:o/r/a.go".into(),
            embedded_types: vec!["e".into()],
            ..Default::default()
        };
        let batch = Batch {
            edges: vec![
                Edge::new(a, "defined_in", "file:o/r/a.go", proof(1, 1)),
                Edge::new("file:o/r/a.go", "references", a, proof(2, 0)),
                Edge::new("file:o/r/a.go", "references", b, proof(3, 0)),
                Edge::new("file:o/r/a.go", "references", no_meta, proof(4, 0)),
                Edge::new(b, "implements", a, link),
                Edge::new(
                    "repo:o/r",
                    "includes",
                    "file:o/r/a.go",
                    json!({"path": "a.go"}),
                ),
                Edge::new("pkg:x", "built_from", "repo:o/r", json!({})),
            ],
            symbol_meta: vec![meta(a, ""), meta(b, "Run")],
            skipped_files: vec![SkippedFileRecord {
                path: "w.go".into(),
                imports: vec!["os".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        let row = json!({
            "repo": "o/r", "target": "go", "commit": "c", "files": {"file:o/r/a.go": "a".repeat(64)},
        });
        FactFile::build(&FactSource::from_row(&row, &batch).unwrap()).unwrap()
    }

    fn reread(f: &FactFile) -> Result<FactFile> {
        let e = f.encode()?;
        FactFile::decode(&e.bytes, &e.sha256)
    }

    /// Digests prove a file is what its writer produced, not that the writer was right.
    #[test]
    fn an_index_that_would_hide_a_fact_is_rejected() {
        let good = facts();
        assert_eq!(reread(&good).unwrap(), good);
        type Damage = fn(&mut FactFile);
        let breaks: [(&str, Damage); 15] = [
            ("missing reference", |f| {
                f.occurrences_of.items.pop();
                *f.occurrences_of.ends.last_mut().unwrap() -= 1;
            }),
            ("reference under another symbol", |f| {
                f.occurrences_of.ends[0] -= 1;
            }),
            ("missing implementer", |f| {
                f.implemented_by.items.clear();
                f.implemented_by.ends.fill(0);
            }),
            ("missing method", |f| f.methods.clear()),
            ("unsorted symbols", |f| f.symbols.reverse()),
            ("unsorted occurrences", |f| f.occurrences.reverse()),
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
                f.occurrences.last_mut().unwrap().symbol = f.symbols.len() as u32;
            }),
            ("occurrence document out of range", |f| {
                f.occurrences.last_mut().unwrap().doc = f.documents.len() as u32;
            }),
            ("repeated document", |f| {
                f.documents.push(f.documents[0].clone());
            }),
            ("repeated symbol", |f| {
                f.symbols.push(f.symbols.last().unwrap().clone());
                f.meta.push(None);
                for lists in [&mut f.occurrences_of, &mut f.implemented_by] {
                    lists.ends.push(*lists.ends.last().unwrap());
                }
            }),
            // Both indexes stay consistent, so only the ordering check can notice these two.
            ("repeated occurrence", |f| {
                let id = f.occurrences.len() as u32;
                f.occurrences.push(*f.occurrences.last().unwrap());
                f.occurrences_of.items.push(id);
                *f.occurrences_of.ends.last_mut().unwrap() += 1;
            }),
            ("repeated implements link", |f| {
                f.implements.push(f.implements[0]);
                f.implemented_by.items.push(1);
                f.implemented_by.ends.iter_mut().for_each(|e| *e += 1);
            }),
        ];
        for (what, damage) in breaks {
            let mut bad = good.clone();
            damage(&mut bad);
            assert!(reread(&bad).is_err(), "{what}");
        }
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
            let ends = vec![2];
            let items = items.to_vec();
            Lists { ends, items }.write(&mut w).unwrap();
            Lists::read(&mut Reader { buf: &w.0 }, 1, &[0, 0])
        };
        assert!(read([0, 1]).is_ok());
        assert!(read([0, 0]).is_err());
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
