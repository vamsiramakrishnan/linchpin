//! Canonical identities, epistemic coverage states, and error contracts.
//! No fuzzy equality or source parsing lives in this module.

use percent_encoding::{utf8_percent_encode, AsciiSet, CONTROLS};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::str::FromStr;
use thiserror::Error;

/// Matches Python `urllib.parse.quote(s, safe="-._~")` (RFC 3986 unreserved chars).
const UNRESERVED_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'!')
    .add(b'"')
    .add(b'#')
    .add(b'$')
    .add(b'%')
    .add(b'&')
    .add(b'\'')
    .add(b'(')
    .add(b')')
    .add(b'*')
    .add(b'+')
    .add(b',')
    .add(b'/')
    .add(b':')
    .add(b';')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}')
    .add(0x7f);

pub const SIGNATURES: &[(&str, &str, &str)] = &[
    ("references", "file", "scip"),
    ("defined_in", "scip", "file"),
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

pub type Result<T> = std::result::Result<T, LinchpinError>;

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

/// Epistemic coverage state (Invariant B1). Callers cannot confuse an empty set with certified zero.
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Batch {
    pub edges: Vec<Edge>,
    pub gaps: Vec<Gap>,
}

/// Read `LINCHPIN_<suffix>`, falling back to legacy `DEPWALK_<suffix>` when unset.
pub fn env_get(suffix: &str) -> Option<String> {
    env::var(format!("LINCHPIN_{suffix}"))
        .ok()
        .or_else(|| env::var(format!("DEPWALK_{suffix}")).ok())
}

fn sort_json(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> =
                map.into_iter().map(|(k, v)| (k, sort_json(v))).collect();
            let mut out = Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.into_iter().map(sort_json).collect()),
        other => other,
    }
}

/// Deterministic compact JSON with recursively sorted keys.
pub fn canonical<T: Serialize + ?Sized>(value: &T) -> String {
    let val = serde_json::to_value(value).expect("serializable canonical value");
    let sorted = sort_json(val);
    serde_json::to_string(&sorted).expect("JSON serialization succeeds")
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
    if s.trim().is_empty()
        || s == "."
        || s == ".."
        || s.chars().any(|c| (c as u32) < 32 || c == '\x7f')
    {
        return Err(LinchpinError::Usage(format!(
            "invalid identifier component: {s:?}"
        )));
    }
    Ok(utf8_percent_encode(s, UNRESERVED_ENCODE_SET).to_string())
}

/// Validates and percent-encodes a canonical POSIX relative path.
pub fn relative(s: &str) -> Result<String> {
    if s.is_empty() || s.starts_with('/') || s.contains('\\') {
        return Err(LinchpinError::Usage(format!(
            "invalid relative path: {s:?}"
        )));
    }
    s.split('/')
        .map(part)
        .collect::<Result<Vec<_>>>()
        .map(|parts| parts.join("/"))
}

pub fn repo_id(repo: &str) -> Result<String> {
    Ok(format!("repo:{}", relative(repo)?))
}

pub fn file_id(repo: &str, path: &str) -> Result<String> {
    Ok(format!("file:{}/{}", relative(repo)?, relative(path)?))
}

pub fn symbol_id(symbol: &str) -> Result<String> {
    if symbol.trim().is_empty()
        || symbol == "local"
        || symbol.starts_with("local ")
        || symbol.chars().any(|c| (c as u32) < 32 || c == '\x7f')
    {
        return Err(LinchpinError::Usage(
            "requires a global SCIP identifier".to_string(),
        ));
    }
    Ok(format!("scip:{symbol}"))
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
    let src_prefix = edge.src.split(':').next().unwrap_or("");
    let dst_prefix = edge.dst.split(':').next().unwrap_or("");
    if edge.kind == "repo_depends_on" {
        return Err(LinchpinError::Usage(
            "invalid observation kind or direction: repo_depends_on".to_string(),
        ));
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

/// Validates and joins a relative artifact path strictly within `root` (blocks traversal & escaping symlinks).
pub fn safe_join(root: &std::path::Path, rel: &str) -> Result<std::path::PathBuf> {
    if rel.is_empty()
        || std::path::Path::new(rel).is_absolute()
        || rel.contains('\\')
        || rel.contains('\0')
    {
        return Err(LinchpinError::Usage(format!(
            "artifact path must be relative: {rel:?}"
        )));
    }
    let root_canon = root
        .canonicalize()
        .map_err(|e| LinchpinError::Usage(format!("invalid root {root:?}: {e}")))?;
    for comp in std::path::Path::new(rel).components() {
        if matches!(
            comp,
            std::path::Component::ParentDir | std::path::Component::RootDir
        ) {
            return Err(LinchpinError::Usage(format!(
                "artifact path escapes trusted root: {rel:?}"
            )));
        }
    }
    let joined = root_canon.join(rel);
    if joined.exists() {
        let resolved = joined
            .canonicalize()
            .map_err(|e| LinchpinError::Usage(format!("cannot resolve {rel:?}: {e}")))?;
        if !resolved.starts_with(&root_canon) {
            return Err(LinchpinError::Usage(format!(
                "artifact path escapes trusted root: {rel:?}"
            )));
        }
        return Ok(resolved);
    }
    let mut ancestor = joined.as_path();
    while !ancestor.exists() {
        if ancestor.symlink_metadata().is_ok() {
            return Err(LinchpinError::Usage(format!(
                "artifact path traverses dangling symlink: {rel:?}"
            )));
        }
        ancestor = ancestor.parent().ok_or_else(|| {
            LinchpinError::Usage(format!("artifact path escapes trusted root: {rel:?}"))
        })?;
    }
    let anc_canon = ancestor
        .canonicalize()
        .map_err(|e| LinchpinError::Usage(format!("cannot resolve {rel:?}: {e}")))?;
    if !anc_canon.starts_with(&root_canon) {
        return Err(LinchpinError::Usage(format!(
            "artifact path escapes trusted root: {rel:?}"
        )));
    }
    Ok(joined)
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
}
