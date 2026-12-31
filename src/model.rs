//! Core typed identifier constructors, RFC 8785 canonical JSON (`serde_jcs`),
//! capability-based directory confinement (`cap-std`), exhaustive `NodeId`,
//! and epistemic coverage model (Invariants B1, B2).

use crate::go_use::Call;
use cap_std::fs::Dir as CapDir;
use percent_encoding::{
    percent_decode_str, utf8_percent_encode, AsciiSet, PercentEncode, NON_ALPHANUMERIC,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use thiserror::Error;

const UNRESERVED_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

pub const SIGNATURES: &[(&str, &str, &str)] = &[
    ("references", "file", "scip"),
    ("defined_in", "scip", "file"),
    ("implements", "scip", "scip"),
    ("includes", "repo", "file"),
    ("runs", "service", "pkg"),
    ("built_from", "pkg", "repo"),
    ("build_depends_on", "build", "build"),
    ("contains_package", "sbom", "pkg"),
    ("depends_on", "pkg", "pkg"),
    ("affected_by", "pkg", "advisory"),
    ("implemented_by", "contract", "service"),
    ("consumes", "service", "contract"),
    ("observed_use", "service", "contract"),
    ("observed_rpc", "service", "service"),
    ("observed_event", "service", "service"),
    ("repo_depends_on", "repo", "repo"),
];

#[derive(Debug, Error)]
pub enum LinchpinError {
    #[error("{0}")]
    Usage(String),
    #[error("Unknown view {0}")]
    NotFound(String),
    #[error("{0}")]
    Forbidden(String),
    #[error("rate limit exceeded for lane '{lane}'")]
    RateLimited { lane: String, retry_after: u64 },
    #[error("{0}")]
    Io(String),
    #[error("{0}")]
    Storage(String),
}

impl LinchpinError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Usage(_) | Self::NotFound(_) => 2,
            Self::Forbidden(_) | Self::RateLimited { .. } | Self::Io(_) | Self::Storage(_) => 1,
        }
    }
}

impl From<std::io::Error> for LinchpinError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

impl From<serde_json::Error> for LinchpinError {
    fn from(err: serde_json::Error) -> Self {
        Self::Usage(err.to_string())
    }
}

impl From<rusqlite::Error> for LinchpinError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

pub type Result<T> = std::result::Result<T, LinchpinError>;

/// Exhaustive typed graph node representation for compile-checked B5 authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeId {
    Repo(String),
    File(String),
    Scip(String),
    Package(String),
    Service(String),
    Contract {
        provider_service: String,
        full: String,
    },
    Advisory(String),
    Other(String),
}

impl NodeId {
    pub fn parse(raw: &str) -> Self {
        match raw.split_once(':') {
            Some(("repo", _)) => Self::Repo(raw.to_string()),
            Some(("file", _)) => Self::File(raw.to_string()),
            Some(("scip", _)) => Self::Scip(raw.to_string()),
            Some(("pkg", _)) => Self::Package(raw.to_string()),
            Some(("service", _)) => Self::Service(raw.to_string()),
            Some(("contract", rest)) => {
                let first = rest.split('/').next().unwrap_or(rest);
                Self::Contract {
                    provider_service: percent_decode_str(first).decode_utf8_lossy().into_owned(),
                    full: raw.to_string(),
                }
            }
            Some(("advisory", _)) => Self::Advisory(raw.to_string()),
            _ => Self::Other(raw.to_string()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EpistemicCoverage {
    IndexedScope,
    Partial,
    DiscoveryOnly,
}

impl EpistemicCoverage {
    pub fn from_state(gaps_empty: bool, truncated: bool) -> Self {
        if gaps_empty && !truncated {
            Self::IndexedScope
        } else {
            Self::Partial
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::IndexedScope => "indexed_scope",
            Self::Partial => "partial",
            Self::DiscoveryOnly => "discovery_only",
        }
    }

    pub fn is_complete(self) -> bool {
        self == Self::IndexedScope
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Direct,
    Deps,
    Reverse,
    Rdeps,
    Path,
    Blast,
}

impl Operation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Deps => "deps",
            Self::Reverse => "reverse",
            Self::Rdeps => "rdeps",
            Self::Path => "path",
            Self::Blast => "blast",
        }
    }

    pub fn is_reverse(self) -> bool {
        matches!(self, Self::Reverse | Self::Rdeps | Self::Blast)
    }

    pub fn is_one_hop(self) -> bool {
        matches!(self, Self::Direct | Self::Reverse)
    }
}

impl FromStr for Operation {
    type Err = LinchpinError;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "direct" => Ok(Self::Direct),
            "deps" => Ok(Self::Deps),
            "reverse" => Ok(Self::Reverse),
            "rdeps" => Ok(Self::Rdeps),
            "path" => Ok(Self::Path),
            "blast" => Ok(Self::Blast),
            _ => Err(LinchpinError::Usage(format!("invalid operation: {s:?}"))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edge {
    pub src: String,
    pub kind: String,
    pub dst: String,
    #[serde(default)]
    pub proof: Value,
}

impl Edge {
    pub fn new(
        src: impl Into<String>,
        kind: impl Into<String>,
        dst: impl Into<String>,
        proof: Value,
    ) -> Self {
        Self {
            src: src.into(),
            kind: kind.into(),
            dst: dst.into(),
            proof,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Gap {
    pub code: String,
    pub target: String,
    pub detail: String,
}

impl Gap {
    pub fn new(
        code: impl Into<String>,
        target: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            target: target.into(),
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolMeta {
    pub symbol: String,
    pub join_key: String,
    pub kind: i32,
    #[serde(default)]
    pub signature: String,
    #[serde(default)]
    pub doc_sig: String,
    #[serde(default)]
    pub enclosing_type: String,
    #[serde(default)]
    pub method_name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub embedded_types: Vec<String>,
    #[serde(default)]
    pub def_file: String,
    #[serde(default)]
    pub ast_hash: String,
    #[serde(default)]
    pub access_modifier: String,
    #[serde(default)]
    pub sig_truncated: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedFileRecord {
    pub path: String,
    pub language: String,
    pub reason: String,
    #[serde(default)]
    pub package_name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub imports: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identifiers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<String>,
    /// For a Go file, what it defines for its package: `New`, `Client`, `Client.Do`. The fields
    /// of a type are not listed. None if this isn't known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub defines: Option<Vec<String>>,
}

/// A place in a file, with the line counted from 1.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Place {
    pub file: String,
    pub line: usize,
}

/// A use of `package.name` in Go code, as in `prometheus.NewDesc(...)`. Without a name, the import.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NamedUse {
    pub package: String,
    pub name: String,
    /// False if something else in the code has the package's name too.
    pub sure: bool,
    pub call: Option<Call>,
    pub at: Place,
}

/// A package of a library that a project uses, which itself uses a loaded repository.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Between {
    /// Its Go module, and the version that the project uses.
    pub library: String,
    pub version: String,
    pub package: String,
    /// The packages of loaded repositories that it uses, itself or through others.
    pub reaches: Vec<String>,
    pub named: Vec<NamedUse>,
    /// Names that may be a field or method from a loaded repository, and where one of each is.
    pub members: BTreeMap<String, Place>,
    /// Names in files where there is no telling what they mean, and where one of each is.
    pub loose: BTreeMap<String, Place>,
    /// Files that could not be read. They may use anything.
    pub unread: Vec<String>,
}

/// `(scheme, manager, package name)`.
pub type PackageKey = (String, String, String);
pub type PackageVersionsMap = BTreeMap<PackageKey, BTreeSet<String>>;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Batch {
    pub edges: Vec<Edge>,
    pub gaps: Vec<Gap>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub symbol_meta: Vec<SymbolMeta>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_files: Vec<SkippedFileRecord>,
    /// The libraries between this code and the loaded repositories. None if nobody looked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub between: Option<Vec<Between>>,
}

/// Read `LINCHPIN_<suffix>`, falling back to legacy `DEPWALK_<suffix>` when unset.
pub fn env_get(suffix: &str) -> Option<String> {
    env::var(format!("LINCHPIN_{suffix}"))
        .ok()
        .or_else(|| env::var(format!("DEPWALK_{suffix}")).ok())
}

/// Fallible RFC 8785 JSON Canonicalization Scheme (`serde_jcs`).
pub fn try_canonical<T: Serialize + ?Sized>(value: &T) -> Result<String> {
    serde_jcs::to_string(value)
        .map_err(|e| LinchpinError::Usage(format!("canonical JSON serialization failed: {e}")))
}

/// RFC 8785 JSON Canonicalization Scheme (`serde_jcs`).
#[expect(
    clippy::expect_used,
    reason = "only called on serde_json::Value and finite-field structs where RFC 8785 JCS serialization is infallible; callers with untrusted floats should use try_canonical"
)]
pub fn canonical<T: Serialize + ?Sized>(value: &T) -> String {
    try_canonical(value).expect("RFC 8785 canonical JSON serialization succeeds")
}

/// Lowercase SHA-256 hex digest over `canonical(value)`.
pub fn digest<T: Serialize + ?Sized>(value: &T) -> String {
    sha256_hex(canonical(value).as_bytes())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Validates and percent-encodes one canonical identifier segment.
pub fn part(s: &str) -> Result<String> {
    Ok(encoded_part(s)?.to_string())
}

fn encoded_part(s: &str) -> Result<PercentEncode<'_>> {
    if s.trim().is_empty()
        || s == "."
        || s == ".."
        || s.chars().any(|c| (c as u32) < 32 || c == '\x7f')
    {
        return Err(LinchpinError::Usage(format!(
            "invalid identifier component: {s:?}"
        )));
    }
    Ok(utf8_percent_encode(s, UNRESERVED_ENCODE_SET))
}

/// Validates and percent-encodes a canonical POSIX relative path.
pub fn relative(s: &str) -> Result<String> {
    if s.is_empty() || s.starts_with('/') || s.contains('\\') {
        return Err(LinchpinError::Usage(format!(
            "invalid relative path: {s:?}"
        )));
    }
    let mut out = String::with_capacity(s.len());
    for (i, segment) in s.split('/').enumerate() {
        if i > 0 {
            out.push('/');
        }
        out.extend(encoded_part(segment)?);
    }
    Ok(out)
}

pub fn repo_id(repo: &str) -> Result<String> {
    Ok(format!("repo:{}", relative(repo)?))
}

/// `file:<repo>//<path>`. The double slash marks where the repo ends, so a repo named `acme/api`
/// never shares a prefix with files of `acme/api/secret`.
pub fn file_id(repo: &str, path: &str) -> Result<String> {
    Ok(format!("file:{}//{}", relative(repo)?, relative(path)?))
}

/// The decoded repo and path of a file ID. `None` unless exactly one `//` separates two valid
/// parts, both as written and once every escape is decoded.
pub fn split_file_id(id: &str) -> Option<(String, String)> {
    let split = |s: &str| -> Option<(String, String)> {
        let (repo, path) = s.strip_prefix("file:")?.split_once("//")?;
        relative(repo).ok()?;
        relative(path).ok()?;
        Some((repo.to_string(), path.to_string()))
    };
    split(id)?;
    split(&decode_fixed(id))
}

/// Undo percent-encoding until nothing changes, so that nested escapes cannot hide a name.
pub fn decode_fixed(s: &str) -> String {
    let mut cur = s.to_string();
    for _ in 0..8 {
        let next = percent_decode_str(&cur).decode_utf8_lossy().into_owned();
        if next == cur {
            break;
        }
        cur = next;
    }
    cur
}

/// Validates a SCIP global symbol (with or without leading `scip:`) against the SCIP symbol
/// grammar: backtick-escaped identifiers allow any non-NUL UTF-8 (including `\n`, `\r`, `\t`, `/`)
/// with `` `` `` escaping a literal backtick; outside backticks ASCII control chars and DEL are
/// rejected; unclosed backticks, NUL bytes, empty strings, and `local` symbols are rejected.
pub fn validate_scip_symbol_grammar(raw: &str) -> bool {
    let s = raw.strip_prefix("scip:").unwrap_or(raw);
    if s.trim().is_empty() || s == "local" || s.starts_with("local ") || s.contains('\0') {
        return false;
    }
    let mut in_backtick = false;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if in_backtick {
            if c == '`' {
                if chars.peek() == Some(&'`') {
                    chars.next();
                } else {
                    in_backtick = false;
                }
            }
        } else if (c as u32) < 32 || c == '\x7f' {
            return false;
        } else if c == '`' {
            in_backtick = true;
        }
    }
    !in_backtick
}

pub fn symbol_id(symbol: &str) -> Result<String> {
    if !validate_scip_symbol_grammar(symbol) {
        return Err(LinchpinError::Usage(
            "requires a global SCIP identifier".to_string(),
        ));
    }
    Ok(format!("scip:{symbol}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedScipSymbol<'a> {
    pub scheme: &'a str,
    pub manager: &'a str,
    pub package_name: &'a str,
    pub version: &'a str,
    pub descriptor: &'a str,
}

/// Split a global SCIP symbol (without normalizing `cxx .` or trailing `$`) into its 4
/// space-delimited package fields (honoring SCIP `  ` escaping) plus the descriptor tail.
pub(crate) fn split_scip_raw(symbol_or_node: &str) -> Option<ParsedScipSymbol<'_>> {
    let raw = symbol_or_node
        .strip_prefix("scip:")
        .unwrap_or(symbol_or_node);
    if raw.is_empty() || raw == "local" || raw.starts_with("local ") {
        return None;
    }
    let bytes = raw.as_bytes();
    let mut fields = [""; 4];
    let mut start = 0usize;
    let mut i = 0usize;
    for slot in &mut fields {
        let mut found = None;
        while i < bytes.len() {
            if bytes[i] == b' ' {
                if bytes.get(i + 1) == Some(&b' ') {
                    i += 2;
                    continue;
                }
                found = Some(i);
                break;
            }
            i += 1;
        }
        let end = found?;
        if end == start {
            return None;
        }
        *slot = &raw[start..end];
        start = end + 1;
        i = start;
    }
    let descriptor = &raw[start..];
    if descriptor.is_empty() {
        return None;
    }
    Some(ParsedScipSymbol {
        scheme: fields[0],
        manager: fields[1],
        package_name: fields[2],
        version: fields[3],
        descriptor,
    })
}

/// Parse a global SCIP symbol (with or without leading `scip:`) into its 4 space-delimited
/// package fields (honoring SCIP `  ` escaping) plus the descriptor tail.
pub fn parse_scip_symbol(symbol_or_node: &str) -> Option<ParsedScipSymbol<'_>> {
    let mut parsed = split_scip_raw(symbol_or_node)?;
    if parsed.scheme == "cxx" && parsed.manager == "." {
        parsed.manager = "cxx";
        parsed.version = parsed.version.strip_suffix('$').unwrap_or(parsed.version);
        if parsed.version.is_empty() {
            return None;
        }
    }
    Some(parsed)
}

/// Extract the final `/` segment of a SCIP symbol descriptor while ignoring `/` inside
/// backtick-escaped identifiers (e.g., `` `a``b/c.ts`/fn(). `` -> `"fn()."`).
pub fn scip_descriptor_tail(symbol_or_node: &str) -> &str {
    let desc = parse_scip_symbol(symbol_or_node)
        .map(|p| p.descriptor)
        .unwrap_or_else(|| {
            symbol_or_node
                .strip_prefix("scip:")
                .unwrap_or(symbol_or_node)
        });
    let mut in_backtick = false;
    let mut last_slash_end = 0usize;
    let mut chars = desc.char_indices().peekable();
    while let Some((idx, c)) = chars.next() {
        if in_backtick {
            if c == '`' {
                if chars.peek().is_some_and(|(_, next)| *next == '`') {
                    chars.next();
                } else {
                    in_backtick = false;
                }
            }
        } else if c == '`' {
            in_backtick = true;
        } else if c == '/' {
            last_slash_end = idx + 1;
        }
    }
    &desc[last_slash_end..]
}

/// Return the canonical versionless join key for a global SCIP node while keeping
/// non-SCIP or unparseable synthetic IDs unchanged.
pub fn symbol_join_key(node: &str) -> String {
    let mut out = String::new();
    write_join_key(node, &mut out);
    out
}

/// [`symbol_join_key`] into a buffer the caller can reuse for many symbols.
pub(crate) fn write_join_key(node: &str, out: &mut String) {
    out.clear();
    let parsed = node
        .starts_with("scip:")
        .then(|| parse_scip_symbol(node))
        .flatten();
    let Some(p) = parsed else {
        out.push_str(node);
        return;
    };
    out.push_str("scip-join:");
    for part in [p.scheme, p.manager, p.package_name] {
        out.push_str(part);
        out.push(' ');
    }
    out.push_str(p.descriptor);
}

/// Which entry of a store's directory covers `node`: its package for a symbol, its repo for a
/// file, else the node itself. It depends only on the join key, so every version of a symbol, and
/// the join key itself, share one entry.
pub fn directory_key(node: &str) -> String {
    let mut key = symbol_join_key(node);
    if key.starts_with("scip-join:") {
        // Spaces inside a name are doubled, so an odd run of them ends a field. The third field
        // ends the package.
        let (mut odd, mut fields) = (false, 0);
        for (at, byte) in key.bytes().enumerate() {
            if byte == b' ' {
                odd = !odd;
            } else if std::mem::take(&mut odd) {
                fields += 1;
                if fields == 3 {
                    key.truncate(at);
                    break;
                }
            }
        }
    } else if let Some((repo, _)) = key.strip_prefix("file:").and_then(|k| k.split_once("//")) {
        key = format!("repo:{repo}");
    }
    key
}

pub fn symbol_package_key(node: &str) -> Option<(String, String, String)> {
    let p = parse_scip_symbol(node)?;
    Some((
        p.scheme.to_string(),
        p.manager.to_string(),
        p.package_name.to_string(),
    ))
}

pub fn service_id(namespace: &str, name: &str, environment: &str) -> Result<String> {
    Ok(format!(
        "service:{}/{}/{}",
        part(environment)?,
        part(namespace)?,
        part(name)?
    ))
}

pub fn is_valid_edge_kind(kind: &str) -> bool {
    SIGNATURES.iter().any(|(k, _, _)| *k == kind)
}

pub fn validate_edge_signature(edge: &Edge) -> Result<()> {
    let (src_prefix, src_body) = edge.src.split_once(':').unwrap_or(("", ""));
    let (dst_prefix, dst_body) = edge.dst.split_once(':').unwrap_or(("", ""));
    if edge.kind == "repo_depends_on" || src_body.is_empty() || dst_body.is_empty() {
        return Err(LinchpinError::Usage(format!(
            "invalid observation kind or direction: {}",
            edge.kind
        )));
    }
    for id in [&edge.src, &edge.dst] {
        if id.starts_with("file:") && split_file_id(id).is_none() {
            return Err(LinchpinError::Usage(format!("invalid file node id: {id}")));
        }
    }
    if dst_prefix == "contract" {
        let first = dst_body.split('/').next().unwrap_or("");
        let dec = percent_decode_str(first).decode_utf8_lossy();
        let parts: Vec<&str> = dec
            .strip_prefix("service:")
            .unwrap_or("")
            .split('/')
            .collect();
        if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
            return Err(LinchpinError::Usage(format!(
                "invalid contract node id: {}",
                edge.dst
            )));
        }
    }
    if let Some((_, want_src, want_dst)) = SIGNATURES.iter().find(|(k, _, _)| *k == edge.kind) {
        if src_prefix == *want_src && dst_prefix == *want_dst {
            return Ok(());
        }
    }
    Err(LinchpinError::Usage(format!(
        "invalid observation kind or direction: {}",
        edge.kind
    )))
}

pub fn validate_sha(value: &str, allow_40: bool) -> Result<()> {
    let len_ok = value.len() == 64 || (allow_40 && value.len() == 40);
    if !len_ok
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(LinchpinError::Usage(format!(
            "expected full immutable digest, got {value:?}"
        )));
    }
    Ok(())
}

/// Parsed build-pin dependency specification (Decision A2 / C-4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinSpec {
    ExactCommit { repo: String, sha: String },
    Immediate { kind: String },
    UnpinnedRange { expr: String },
}

/// Parse a manifest `pins[provider_key]` value into an exact commit pin, an immediate
/// dependency (`workspace:*`, local `replace:./...`, `branch:...`), or an unpinned range.
pub fn parse_pin_spec(provider_key: &str, raw_val: &str) -> Result<PinSpec> {
    if raw_val == "workspace:*" {
        return Ok(PinSpec::Immediate {
            kind: "workspace:*".to_string(),
        });
    }
    if let Some(branch) = raw_val.strip_prefix("branch:") {
        if branch.is_empty()
            || branch
                .chars()
                .any(|c| c.is_whitespace() || (c as u32) < 32 || c == '\x7f')
        {
            return Err(LinchpinError::Usage(format!(
                "invalid branch pin spec: {raw_val:?}"
            )));
        }
        return Ok(PinSpec::Immediate {
            kind: format!("branch:{branch}"),
        });
    }
    if let Some(rest) = raw_val.strip_prefix("replace:") {
        if rest.is_empty() || rest.chars().any(|c| (c as u32) < 32 || c == '\x7f') {
            return Err(LinchpinError::Usage(format!(
                "invalid replace pin spec: {raw_val:?}"
            )));
        }
        if rest == "." || rest.starts_with("./") || rest.starts_with("../") {
            return Ok(PinSpec::Immediate {
                kind: format!("replace:{rest}"),
            });
        }
        let Some((target_repo, sha)) = rest.split_once('@') else {
            return Err(LinchpinError::Usage(format!(
                "invalid replace pin spec (expected local path or <repo>@<sha>): {raw_val:?}"
            )));
        };
        repo_id(target_repo)?;
        validate_sha(sha, true)?;
        return Ok(PinSpec::ExactCommit {
            repo: target_repo.to_string(),
            sha: sha.to_string(),
        });
    }
    if let Some(expr) = raw_val.strip_prefix("range:") {
        if expr.trim().is_empty() || expr.chars().any(|c| (c as u32) < 32 || c == '\x7f') {
            return Err(LinchpinError::Usage(format!(
                "invalid range pin spec: {raw_val:?}"
            )));
        }
        return Ok(PinSpec::UnpinnedRange {
            expr: expr.to_string(),
        });
    }
    validate_sha(raw_val, true)?;
    Ok(PinSpec::ExactCommit {
        repo: provider_key.to_string(),
        sha: raw_val.to_string(),
    })
}

/// Capability-confined directory backed by `cap-std` (kernel-enforced openat confinement).
pub struct ConfinedDir {
    dir: CapDir,
    root_canon: PathBuf,
}

impl ConfinedDir {
    pub fn open(root: &Path) -> Result<Self> {
        let root_canon = root
            .canonicalize()
            .map_err(|e| LinchpinError::Usage(format!("invalid root {root:?}: {e}")))?;
        let dir = CapDir::open_ambient_dir(&root_canon, cap_std::ambient_authority())
            .map_err(|e| LinchpinError::Usage(format!("cannot open root {root:?}: {e}")))?;
        Ok(Self { dir, root_canon })
    }

    pub fn root(&self) -> &Path {
        &self.root_canon
    }

    fn path_err(msg: &str, rel: &str) -> LinchpinError {
        LinchpinError::Usage(format!("{msg}: {rel:?}"))
    }

    fn validate_rel(rel: &str) -> Result<()> {
        if rel.is_empty()
            || Path::new(rel).is_absolute()
            || rel.contains('\\')
            || rel.contains('\0')
        {
            return Err(Self::path_err("artifact path must be relative", rel));
        }
        if Path::new(rel)
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::RootDir))
        {
            return Err(Self::path_err("artifact path escapes trusted root", rel));
        }
        Ok(())
    }

    pub fn read(&self, rel: &str) -> Result<Vec<u8>> {
        Self::validate_rel(rel)?;
        self.dir
            .read(rel)
            .map_err(|e| LinchpinError::Usage(format!("cannot read confined path {rel:?}: {e}")))
    }

    pub fn read_to_string(&self, rel: &str) -> Result<String> {
        Self::validate_rel(rel)?;
        self.dir
            .read_to_string(rel)
            .map_err(|e| LinchpinError::Usage(format!("cannot read confined path {rel:?}: {e}")))
    }

    /// Writes bytes directly through the `cap-std` directory handle, refusing symlinks.
    pub fn write(&self, rel: &str, bytes: &[u8]) -> Result<()> {
        Self::validate_rel(rel)?;
        if self.is_symlink(rel) {
            return Err(Self::path_err("refusing to write through symlink", rel));
        }
        self.dir
            .write(rel, bytes)
            .map_err(|e| LinchpinError::Usage(format!("cannot write confined path {rel:?}: {e}")))
    }

    pub fn is_file(&self, rel: &str) -> bool {
        Self::validate_rel(rel).is_ok() && self.dir.metadata(rel).is_ok_and(|m| m.is_file())
    }

    pub fn is_symlink(&self, rel: &str) -> bool {
        Self::validate_rel(rel).is_ok()
            && self
                .dir
                .symlink_metadata(rel)
                .is_ok_and(|m| m.file_type().is_symlink())
    }

    /// Resolves `rel` strictly inside `self.root_canon` using `cap-std` validation.
    pub fn resolve_path(&self, rel: &str) -> Result<PathBuf> {
        Self::validate_rel(rel)?;
        match self.dir.canonicalize(rel) {
            Ok(resolved) => {
                // `cap_std::Dir::canonicalize` returns a relative path confined to `dir`.
                let full = self.root_canon.join(resolved);
                return full
                    .starts_with(&self.root_canon)
                    .then_some(full)
                    .ok_or_else(|| Self::path_err("artifact path escapes trusted root", rel));
            }
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(LinchpinError::Usage(format!(
                    "artifact path escapes trusted root: {rel:?} ({e})"
                )));
            }
            Err(_) => {}
        }
        // Reject dangling symlinks or escaping ancestors explicitly.
        let joined = self.root_canon.join(rel);
        let mut ancestor = joined.as_path();
        while !ancestor.exists() {
            if ancestor.symlink_metadata().is_ok() {
                return Err(Self::path_err(
                    "artifact path traverses dangling symlink",
                    rel,
                ));
            }
            ancestor = ancestor
                .parent()
                .ok_or_else(|| Self::path_err("artifact path escapes trusted root", rel))?;
        }
        let anc_canon = ancestor
            .canonicalize()
            .map_err(|e| LinchpinError::Usage(format!("cannot resolve {rel:?}: {e}")))?;
        anc_canon
            .starts_with(&self.root_canon)
            .then_some(joined)
            .ok_or_else(|| Self::path_err("artifact path escapes trusted root", rel))
    }
}

/// Returns `path.parent()`, normalizing empty (`""`) or absent parents to `"."`.
pub fn parent_or_dot(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Validates and joins a relative artifact path strictly within `root` via `ConfinedDir`.
pub fn safe_join(root: &Path, rel: &str) -> Result<PathBuf> {
    ConfinedDir::open(root)?.resolve_path(rel)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_sorts_nested_keys_and_matches_percent_encoding() {
        let v = serde_json::json!({"b": 1, "a": {"z": 2, "c": 3}});
        assert_eq!(canonical(&v), r#"{"a":{"c":3,"z":2},"b":1}"#);
        assert_eq!(part("@demo/pricing").unwrap(), "%40demo%2Fpricing");
        assert_eq!(repo_id("demo/pricing").unwrap(), "repo:demo/pricing");
        assert!(relative("../etc/passwd").is_err());
        assert!(relative("/abs/path").is_err());
        assert!(symbol_id("local 1").is_err());
        assert_eq!(
            EpistemicCoverage::from_state(true, false),
            EpistemicCoverage::IndexedScope
        );
        assert_eq!(
            EpistemicCoverage::from_state(false, false),
            EpistemicCoverage::Partial
        );
        assert_eq!(
            EpistemicCoverage::from_state(true, true),
            EpistemicCoverage::Partial
        );
    }

    #[test]
    fn try_canonical_rejects_non_finite_floats() {
        assert!(try_canonical(&f64::NAN).is_err());
        assert!(try_canonical(&f64::INFINITY).is_err());
        assert!(try_canonical(&f64::NEG_INFINITY).is_err());
        assert_eq!(try_canonical(&42).unwrap(), "42");
    }
}
