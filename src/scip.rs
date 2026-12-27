//! Pure-Rust SCIP protobuf decoding (`prost`) and UTF-16 ↔ UTF-8 offset conversion.
//! Requires zero external `protoc` binary.

use crate::model::{
    file_id, relative, repo_id, split_scip_raw, symbol_id, symbol_join_key,
    validate_scip_symbol_grammar, Batch, Edge, Gap, LinchpinError, Result,
};
use prost::Message;
use serde_json::json;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

const ROLE_DEFINITION: i32 = 0x1;
const ROLE_FORWARD_DEFINITION: i32 = 0x40;
const SEVERITY_ERROR: i32 = 1;

#[derive(Clone, PartialEq, Message)]
pub struct Index {
    #[prost(message, optional, tag = "1")]
    pub metadata: Option<Metadata>,
    #[prost(message, repeated, tag = "2")]
    pub documents: Vec<Document>,
    #[prost(message, repeated, tag = "3")]
    pub external_symbols: Vec<SymbolInformation>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Metadata {
    #[prost(int32, tag = "1")]
    pub version: i32,
    #[prost(message, optional, tag = "2")]
    pub tool_info: Option<ToolInfo>,
    #[prost(string, tag = "3")]
    pub project_root: String,
    #[prost(int32, tag = "4")]
    pub text_document_encoding: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct ToolInfo {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(string, tag = "2")]
    pub version: String,
    #[prost(string, repeated, tag = "3")]
    pub arguments: Vec<String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Document {
    #[prost(string, tag = "1")]
    pub relative_path: String,
    #[prost(message, repeated, tag = "2")]
    pub occurrences: Vec<Occurrence>,
    #[prost(message, repeated, tag = "3")]
    pub symbols: Vec<SymbolInformation>,
    #[prost(string, tag = "4")]
    pub language: String,
    #[prost(string, tag = "5")]
    pub text: String,
    #[prost(int32, tag = "6")]
    pub position_encoding: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct Signature {
    #[prost(message, repeated, tag = "2")]
    pub occurrences: Vec<Occurrence>,
    #[prost(string, tag = "4")]
    pub language: String,
    #[prost(string, tag = "5")]
    pub text: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct Relationship {
    #[prost(string, tag = "1")]
    pub symbol: String,
    #[prost(bool, tag = "2")]
    pub is_reference: bool,
    #[prost(bool, tag = "3")]
    pub is_implementation: bool,
    #[prost(bool, tag = "4")]
    pub is_type_definition: bool,
    #[prost(bool, tag = "5")]
    pub is_definition: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct SymbolInformation {
    #[prost(string, tag = "1")]
    pub symbol: String,
    #[prost(string, repeated, tag = "3")]
    pub documentation: Vec<String>,
    #[prost(message, repeated, tag = "4")]
    pub relationships: Vec<Relationship>,
    #[prost(int32, tag = "5")]
    pub kind: i32,
    #[prost(string, tag = "6")]
    pub display_name: String,
    #[prost(message, optional, tag = "7")]
    pub signature_documentation: Option<Signature>,
    #[prost(string, tag = "8")]
    pub enclosing_symbol: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct SingleLineRange {
    #[prost(int32, tag = "1")]
    pub line: i32,
    #[prost(int32, tag = "2")]
    pub start_character: i32,
    #[prost(int32, tag = "3")]
    pub end_character: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct MultiLineRange {
    #[prost(int32, tag = "1")]
    pub start_line: i32,
    #[prost(int32, tag = "2")]
    pub start_character: i32,
    #[prost(int32, tag = "3")]
    pub end_line: i32,
    #[prost(int32, tag = "4")]
    pub end_character: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct Diagnostic {
    #[prost(int32, tag = "1")]
    pub severity: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct Occurrence {
    #[prost(int32, repeated, tag = "1")]
    pub range: Vec<i32>,
    #[prost(string, tag = "2")]
    pub symbol: String,
    #[prost(int32, tag = "3")]
    pub symbol_roles: i32,
    #[prost(message, repeated, tag = "6")]
    pub diagnostics: Vec<Diagnostic>,
    #[prost(message, optional, tag = "8")]
    pub single_line_range: Option<SingleLineRange>,
    #[prost(message, optional, tag = "9")]
    pub multi_line_range: Option<MultiLineRange>,
}

fn load_index_bytes(bytes: &[u8], path: &Path) -> Result<Index> {
    let index = Index::decode(bytes).map_err(|_| {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("index.scip");
        LinchpinError::Usage(format!("Invalid SCIP protobuf: {name}"))
    })?;
    for doc in &index.documents {
        // Never dereference metadata.project_root or file URIs from CI output.
        relative(&doc.relative_path)?;
    }
    Ok(index)
}

fn load_index(path: &Path) -> Result<Index> {
    let bytes = fs::read(path)?;
    load_index_bytes(&bytes, path)
}

pub fn documents(path: &Path) -> Result<Vec<String>> {
    let index = load_index(path)?;
    let unique: BTreeSet<String> = index
        .documents
        .into_iter()
        .map(|d| d.relative_path)
        .collect();
    Ok(unique.into_iter().collect())
}

fn canonical_range(occ: &Occurrence) -> Result<[i32; 4]> {
    let span = if let Some(r) = &occ.single_line_range {
        [r.line, r.start_character, r.line, r.end_character]
    } else if let Some(r) = &occ.multi_line_range {
        [r.start_line, r.start_character, r.end_line, r.end_character]
    } else if occ.range.len() == 3 {
        [occ.range[0], occ.range[1], occ.range[0], occ.range[2]]
    } else if occ.range.len() == 4 {
        [occ.range[0], occ.range[1], occ.range[2], occ.range[3]]
    } else {
        return Err(LinchpinError::Usage(format!(
            "invalid SCIP span {:?}",
            occ.range
        )));
    };
    if span.iter().any(|&v| v < 0) || (span[2], span[3]) < (span[0], span[1]) {
        return Err(LinchpinError::Usage(format!("invalid SCIP span {span:?}")));
    }
    Ok(span)
}

fn identity_problem(symbol: &str) -> Option<&'static str> {
    if !validate_scip_symbol_grammar(symbol) {
        return Some("INVALID_SYMBOL");
    }
    let Some(parsed) = split_scip_raw(symbol) else {
        return Some("INVALID_SYMBOL");
    };
    let scheme = parsed.scheme;
    let mut manager = parsed.manager;
    let name = parsed.package_name;
    let mut version = parsed.version;
    if scheme == "cxx" && manager == "." {
        manager = "cxx";
        version = version.strip_suffix('$').unwrap_or(version);
        if version.is_empty() {
            return Some("UNVERSIONED_SYMBOL");
        }
    }
    let missing = [".", "<unknown>", "unknown", "(unknown)"];
    if [manager, name, version]
        .iter()
        .any(|f| missing.contains(&f.to_ascii_lowercase().as_str()))
    {
        return Some("UNVERSIONED_SYMBOL");
    }
    let v_low = version.to_ascii_lowercase();
    if matches!(
        v_low.as_str(),
        "head" | "(devel)" | "latest" | "workspace:*"
    ) {
        return Some("UNVERSIONED_SYMBOL");
    }
    None
}

fn extract_batch_and_docs(index: &Index, repo: &str) -> Result<(Batch, Vec<String>)> {
    let unique_docs: BTreeSet<String> = index
        .documents
        .iter()
        .map(|d| d.relative_path.clone())
        .collect();
    let docs: Vec<String> = unique_docs.into_iter().collect();
    let tool = index.metadata.as_ref().and_then(|m| m.tool_info.as_ref());
    let (tool_name, tool_version) = match tool {
        Some(t) if !t.name.is_empty() => (t.name.as_str(), t.version.as_str()),
        _ => {
            return Ok((
                Batch {
                    edges: vec![],
                    gaps: vec![Gap::new(
                        "UNINDEXED",
                        repo_id(repo)?,
                        "missing documents or indexer",
                    )],
                },
                docs,
            ));
        }
    };
    if index.documents.is_empty() {
        return Ok((
            Batch {
                edges: vec![],
                gaps: vec![Gap::new(
                    "UNINDEXED",
                    repo_id(repo)?,
                    "missing documents or indexer",
                )],
            },
            docs,
        ));
    }
    let mut batch = Batch::default();
    for doc in &index.documents {
        let source = file_id(repo, &doc.relative_path)?;
        for occ in &doc.occurrences {
            if occ.diagnostics.iter().any(|d| d.severity == SEVERITY_ERROR) {
                batch.gaps.push(Gap::new(
                    "SCIP_DIAGNOSTIC",
                    source.clone(),
                    "compiler error at occurrence",
                ));
                continue;
            }
            let sym = occ.symbol.as_str();
            if sym.is_empty() || sym.starts_with("local ") {
                continue;
            }
            if let Some(problem) = identity_problem(sym) {
                batch.gaps.push(Gap::new(problem, source.clone(), sym));
                continue;
            }
            let span = match canonical_range(occ) {
                Ok(s) => s,
                Err(err) => {
                    batch
                        .gaps
                        .push(Gap::new("INVALID_RANGE", source.clone(), err.to_string()));
                    continue;
                }
            };
            let proof = json!({
                "path": doc.relative_path,
                "range": span,
                "language": doc.language,
                "position_encoding": doc.position_encoding,
                "roles": occ.symbol_roles,
                "indexer": tool_name,
                "version": tool_version,
            });
            let node = symbol_id(sym)?;
            let is_def = (occ.symbol_roles & ROLE_DEFINITION) != 0
                && (occ.symbol_roles & ROLE_FORWARD_DEFINITION) == 0;
            if is_def {
                batch
                    .edges
                    .push(Edge::new(node, "defined_in", source.clone(), proof));
            } else {
                batch
                    .edges
                    .push(Edge::new(source.clone(), "references", node, proof));
            }
        }
        push_implements_edges(&doc.symbols, tool_name, tool_version, &mut batch)?;
    }
    push_implements_edges(&index.external_symbols, tool_name, tool_version, &mut batch)?;
    Ok((batch, docs))
}

fn push_implements_edges(
    infos: &[SymbolInformation],
    tool_name: &str,
    tool_version: &str,
    batch: &mut Batch,
) -> Result<()> {
    for info in infos {
        let impl_sym = info.symbol.as_str();
        if impl_sym.is_empty()
            || impl_sym.starts_with("local ")
            || identity_problem(impl_sym).is_some()
        {
            continue;
        }
        let impl_node = symbol_id(impl_sym)?;
        let impl_key = symbol_join_key(&impl_node);
        for rel in &info.relationships {
            if !rel.is_implementation {
                continue;
            }
            let iface_sym = rel.symbol.as_str();
            if iface_sym.is_empty()
                || iface_sym.starts_with("local ")
                || identity_problem(iface_sym).is_some()
            {
                continue;
            }
            let iface_node = symbol_id(iface_sym)?;
            if impl_key == symbol_join_key(&iface_node) {
                continue;
            }
            batch.edges.push(Edge::new(
                impl_node.clone(),
                "implements",
                iface_node,
                json!({
                    "source": "scip",
                    "is_reference": rel.is_reference,
                    "indexer": tool_name,
                    "version": tool_version,
                }),
            ));
        }
    }
    Ok(())
}

/// Decode raw SCIP protobuf bytes once into both the evidence batch and sorted document list.
pub fn read_scip_bytes_with_docs(
    bytes: &[u8],
    path: &Path,
    repo: &str,
) -> Result<(Batch, Vec<String>)> {
    let index = load_index_bytes(bytes, path)?;
    extract_batch_and_docs(&index, repo)
}

/// Read typed SCIP occurrences from disk, leaving cross-snapshot joins to query time.
pub fn read_scip(path: &Path, repo: &str) -> Result<Batch> {
    if !path.is_file() {
        return Ok(Batch {
            edges: vec![],
            gaps: vec![Gap::new(
                "UNINDEXED",
                repo_id(repo)?,
                "missing SCIP artifact",
            )],
        });
    }
    let bytes = fs::read(path)?;
    Ok(read_scip_bytes_with_docs(&bytes, path, repo)?.0)
}

/// Convert a 0-based UTF-16 code-unit column into a UTF-8 byte offset within `line_bytes`.
/// Strips trailing `\r\n` / `\n` and rejects mid-surrogate offsets and out-of-range columns.
pub fn utf16_to_utf8_offset(line_bytes: &[u8], utf16_col: usize) -> Result<usize> {
    let trimmed = line_bytes
        .strip_suffix(b"\r\n")
        .or_else(|| line_bytes.strip_suffix(b"\n"))
        .or_else(|| line_bytes.strip_suffix(b"\r"))
        .unwrap_or(line_bytes);
    let text = std::str::from_utf8(trimmed)
        .map_err(|e| LinchpinError::Usage(format!("invalid UTF-8 line bytes: {e}")))?;
    let mut seen_u16 = 0usize;
    let mut seen_u8 = 0usize;
    if utf16_col == 0 {
        return Ok(0);
    }
    for ch in text.chars() {
        let ch_u16 = ch.len_utf16();
        let next_u16 = seen_u16 + ch_u16;
        if utf16_col < next_u16 {
            return Err(LinchpinError::Usage(format!(
                "mid-surrogate UTF-16 offset {utf16_col} inside codepoint U+{:04X}",
                ch as u32
            )));
        }
        seen_u16 = next_u16;
        seen_u8 += ch.len_utf8();
        if seen_u16 == utf16_col {
            return Ok(seen_u8);
        }
    }
    Err(LinchpinError::Usage(format!(
        "UTF-16 offset {utf16_col} exceeds line length ({seen_u16} UTF-16 units)"
    )))
}
