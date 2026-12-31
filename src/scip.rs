//! Pure-Rust SCIP protobuf decoding (`prost`) and UTF-16 ↔ UTF-8 offset conversion.
//! Requires zero external `protoc` binary.

use crate::model::{
    file_id, parse_scip_symbol, relative, repo_id, split_scip_raw, symbol_id, symbol_join_key,
    validate_scip_symbol_grammar, Batch, Edge, Gap, LinchpinError, Result, SymbolMeta,
};
use prost::Message;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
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

fn decode_index(bytes: &[u8], path: &Path) -> Result<Index> {
    Index::decode(bytes).map_err(|_| {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("index.scip");
        LinchpinError::Usage(format!("Invalid SCIP protobuf: {name}"))
    })
}

fn load_index_bytes(bytes: &[u8], path: &Path) -> Result<Index> {
    let index = decode_index(bytes, path)?;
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
                    ..Default::default()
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
                ..Default::default()
            },
            docs,
        ));
    }
    let mut meta_map: BTreeMap<String, SymbolMeta> = BTreeMap::new();
    let mut embeds_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut def_files: BTreeMap<String, String> = BTreeMap::new();
    let mut batch = Batch::default();
    for doc in &index.documents {
        let source = file_id(repo, &doc.relative_path)?;
        let mut range_defs: BTreeMap<[i32; 4], Vec<String>> = BTreeMap::new();
        let mut range_refs: BTreeMap<[i32; 4], Vec<String>> = BTreeMap::new();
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
                def_files
                    .entry(symbol_join_key(&node))
                    .or_insert_with(|| source.clone());
                range_defs.entry(span).or_default().push(node.clone());
                batch
                    .edges
                    .push(Edge::new(node, "defined_in", source.clone(), proof));
            } else {
                if node.ends_with('#') {
                    range_refs.entry(span).or_default().push(node.clone());
                }
                batch
                    .edges
                    .push(Edge::new(source.clone(), "references", node, proof));
            }
        }
        // Detect Go embedded fields/interfaces from exact same-range (field def, type ref) pairs.
        for (span, defs) in range_defs {
            let Some(refs) = range_refs.get(&span) else {
                continue;
            };
            for d in defs {
                if let Some((enc_key, _)) = split_enclosing_and_member(&d) {
                    if !d.ends_with('#') {
                        for r in refs {
                            let r_key = symbol_join_key(r);
                            if r_key != enc_key {
                                embeds_map.entry(enc_key.clone()).or_default().insert(r_key);
                            }
                        }
                    }
                }
            }
        }
        push_implements_edges(&doc.symbols, tool_name, tool_version, &mut batch)?;
        collect_symbol_meta(&doc.symbols, &mut meta_map)?;
    }
    push_implements_edges(&index.external_symbols, tool_name, tool_version, &mut batch)?;
    for (enc_key, embedded) in embeds_map {
        let embedded_vec: Vec<String> = embedded.into_iter().collect();
        if let Some(m) = meta_map.get_mut(&enc_key) {
            let mut merged: BTreeSet<String> = m.embedded_types.iter().cloned().collect();
            merged.extend(embedded_vec);
            m.embedded_types = merged.into_iter().collect();
        }
    }
    for (jk, fnode) in def_files {
        if let Some(m) = meta_map.get_mut(&jk) {
            if m.def_file.is_empty() {
                m.def_file = fnode;
            }
        }
    }
    batch.symbol_meta = meta_map.into_values().collect();
    Ok((batch, docs))
}

fn split_enclosing_and_member(node: &str) -> Option<(String, String)> {
    let parsed = parse_scip_symbol(node)?;
    let desc = parsed.descriptor;
    // Find last '#' outside backticks.
    let mut in_bt = false;
    let mut last_hash = None;
    let mut chars = desc.char_indices().peekable();
    while let Some((idx, c)) = chars.next() {
        if in_bt {
            if c == '`' {
                if chars.peek().is_some_and(|(_, next)| *next == '`') {
                    chars.next();
                } else {
                    in_bt = false;
                }
            }
        } else if c == '`' {
            in_bt = true;
        } else if c == '#' {
            last_hash = Some(idx);
        }
    }
    let hash_idx = last_hash?;
    let tail = &desc[hash_idx + 1..];
    if tail.is_empty() {
        return None;
    }
    let enc_node = format!(
        "scip:{} {} {} {} {}#",
        parsed.scheme,
        parsed.manager,
        parsed.package_name,
        parsed.version,
        &desc[..hash_idx]
    );
    let member = tail
        .strip_suffix("().")
        .or_else(|| tail.strip_suffix("()"))
        .or_else(|| tail.strip_suffix('.'))
        .unwrap_or(tail)
        .trim_matches('`');
    if member.is_empty() {
        return None;
    }
    Some((symbol_join_key(&enc_node), member.to_string()))
}

fn collect_symbol_meta(
    infos: &[SymbolInformation],
    out: &mut BTreeMap<String, SymbolMeta>,
) -> Result<()> {
    for info in infos {
        let sym = info.symbol.as_str();
        if sym.is_empty() || sym.starts_with("local ") || identity_problem(sym).is_some() {
            continue;
        }
        let node = symbol_id(sym)?;
        let join_key = symbol_join_key(&node);
        let sig_doc = info
            .signature_documentation
            .as_ref()
            .map(|s| s.text.as_str())
            .filter(|s| !s.is_empty());
        let doc_sig = info.documentation.first().cloned().unwrap_or_default();
        let signature = sig_doc.unwrap_or(doc_sig.as_str()).to_string();
        let (enclosing_type, method_name) = match info.kind {
            26 | 67 | 66 => split_enclosing_and_member(&node).unwrap_or_default(),
            _ => split_enclosing_and_member(&node)
                .map(|(enc, _)| (enc, String::new()))
                .unwrap_or_default(),
        };
        let mut embedded_ifaces: BTreeSet<String> = BTreeSet::new();
        if info.kind == 21 {
            if let Some(sig) = &info.signature_documentation {
                let sig_lines: Vec<&str> = sig.text.lines().collect();
                for occ in &sig.occurrences {
                    let osym = occ.symbol.as_str();
                    if osym.is_empty()
                        || osym.starts_with("local ")
                        || !osym.ends_with('#')
                        || identity_problem(osym).is_some()
                    {
                        continue;
                    }
                    let line_idx = occ
                        .single_line_range
                        .as_ref()
                        .map(|r| r.line)
                        .or_else(|| occ.multi_line_range.as_ref().map(|r| r.start_line))
                        .or_else(|| occ.range.first().copied())
                        .unwrap_or(-1);
                    if line_idx > 0 {
                        if let Some(ltxt) = sig_lines.get(line_idx as usize) {
                            if !ltxt.contains('(') && !ltxt.trim_start().starts_with("type ") {
                                let okey = symbol_join_key(&symbol_id(osym)?);
                                if okey != join_key {
                                    embedded_ifaces.insert(okey);
                                }
                            }
                        }
                    }
                }
            }
        }
        let sig_truncated = is_signature_truncated(&signature);
        // One symbol can name several declarations: every blank identifier (`var _ I = T{}`) in a Go
        // package shares one, and scip-go lists them in a different order on each run. Merge them
        // field by field so the stored row does not depend on that order.
        let entry = out.entry(join_key.clone()).or_insert_with(|| SymbolMeta {
            join_key,
            ..Default::default()
        });
        merge_declared(&mut entry.symbol, node);
        merge_declared(&mut entry.kind, info.kind);
        merge_declared(&mut entry.signature, signature);
        merge_declared(&mut entry.doc_sig, doc_sig);
        merge_declared(&mut entry.enclosing_type, enclosing_type);
        merge_declared(&mut entry.method_name, method_name);
        entry.sig_truncated |= sig_truncated;
        if !embedded_ifaces.is_empty() {
            let mut merged: BTreeSet<String> = entry.embedded_types.iter().cloned().collect();
            merged.extend(embedded_ifaces);
            entry.embedded_types = merged.into_iter().collect();
        }
    }
    Ok(())
}

/// Keeps the smaller of the values that are set, so merging gives the same result in any order.
fn merge_declared<T: Ord + Default>(current: &mut T, other: T) {
    *current = [std::mem::take(current), other]
        .into_iter()
        .filter(|value| *value != T::default())
        .min()
        .unwrap_or_default();
}

fn is_signature_truncated(sig: &str) -> bool {
    if sig.contains("/* ... */") {
        return true;
    }
    let mut rest = sig;
    while let Some(idx) = rest.find("...") {
        let after = &rest[idx + 3..];
        let trimmed = after.trim_start();
        if trimmed
            .strip_prefix(|c: char| c.is_ascii_digit())
            .is_some_and(|t| t.contains("more"))
        {
            return true;
        }
        let next = after.chars().next();
        if !next.is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '*')) {
            return true;
        }
        rest = after;
    }
    false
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

/// The versions of each package that an index names. Go modules have the manager `gomod`.
pub(crate) fn package_versions(
    path: &Path,
    manager: &str,
) -> Result<BTreeMap<String, BTreeSet<String>>> {
    let index = load_index(path)?;
    let mut versions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let names = index.documents.iter().flat_map(|d| &d.occurrences);
    for name in names.map(|o| &o.symbol).collect::<BTreeSet<_>>() {
        let Some(symbol) = crate::model::parse_scip_symbol(name) else {
            continue;
        };
        if symbol.manager == manager {
            let known = versions.entry(symbol.package_name.to_string()).or_default();
            known.insert(symbol.version.to_string());
        }
    }
    Ok(versions)
}

/// Correct two things in a map that `scip-go` has just made.
///
/// Go turns code that calls C into other files, which it keeps in its build cache. The map has
/// those, with paths that lead out of the repository, in place of the file that someone wrote.
/// Without them that file counts as one that the map leaves out, which is what it is.
///
/// `scip-go` also leaves out the version of the modules in a `go.work`. They are at the commit
/// that was mapped, so `workspace_version` goes in its place.
pub(crate) fn correct_go_map(path: &Path, workspace_version: Option<&str>) -> Result<()> {
    let mut index = decode_index(&fs::read(path)?, path)?;
    let all = index.documents.len();
    index
        .documents
        .retain(|doc| !doc.relative_path.starts_with("../"));
    if let Some(version) = workspace_version {
        name_workspace_modules(&mut index, version);
    } else if index.documents.len() == all {
        return Ok(());
    }
    fs::write(path, index.encode_to_vec())?;
    Ok(())
}

fn name_workspace_modules(index: &mut Index, version: &str) {
    rename_symbols(index, |symbol| {
        let mut parts: Vec<&str> = symbol.splitn(5, ' ').collect();
        if let ["scip-go", "gomod", _, unversioned @ ".", _] = parts.as_mut_slice() {
            *unversioned = version;
            *symbol = parts.join(" ");
        }
    });
}

/// Call `name` for every place where a map holds a symbol.
fn rename_symbols(index: &mut Index, name: impl Fn(&mut String)) {
    let name_all = |info: &mut SymbolInformation| {
        name(&mut info.symbol);
        name(&mut info.enclosing_symbol);
        let relationships = info.relationships.iter_mut();
        relationships.for_each(|r| name(&mut r.symbol));
        let signature = info.signature_documentation.iter_mut();
        let used = signature.flat_map(|s| &mut s.occurrences);
        used.for_each(|o| name(&mut o.symbol));
    };
    for doc in &mut index.documents {
        doc.occurrences.iter_mut().for_each(|o| name(&mut o.symbol));
        doc.symbols.iter_mut().for_each(name_all);
    }
    index.external_symbols.iter_mut().for_each(name_all);
}

/// Whether a map uses another version of a package under names that it defines itself. That happens
/// when a repository uses a published version of its own package, which ships its source.
pub(crate) fn names_its_own_source(path: &Path, package: &str, version: &str) -> Result<bool> {
    let index = load_index(path)?;
    let (mut defined, mut published) = (BTreeSet::new(), BTreeSet::new());
    for occurrence in index.documents.iter().flat_map(|d| &d.occurrences) {
        let Some(symbol) = crate::model::parse_scip_symbol(&occurrence.symbol) else {
            continue;
        };
        if symbol.manager != "npm" || symbol.package_name != package {
            continue;
        }
        if symbol.version != version {
            published.insert(symbol.descriptor);
        } else if occurrence.symbol_roles & 1 == 1 {
            defined.insert(symbol.descriptor);
        }
    }
    Ok(!published.is_disjoint(&defined))
}

/// What the source of a TypeScript package defines. It leads from a name in the package's compiled
/// files, which is what other repositories use, to the same name in the source.
#[derive(Debug, Default)]
pub(crate) struct SourceNames {
    /// Each name with its file, or with nothing if several files define it.
    names: BTreeMap<String, Option<String>>,
}

impl SourceNames {
    /// The packages in a map.
    pub(crate) fn read(path: &Path) -> Result<BTreeMap<String, Self>> {
        let mut packages: BTreeMap<String, Self> = BTreeMap::new();
        for doc in &load_index(path)?.documents {
            for occurrence in doc.occurrences.iter().filter(|o| o.symbol_roles & 1 == 1) {
                let Some((package, file, name)) = split_npm_symbol(&occurrence.symbol) else {
                    continue;
                };
                // No package is built from its tests.
                if is_test(file) {
                    continue;
                }
                let names = &mut packages.entry(package.to_string()).or_default().names;
                names
                    .entry(name.to_string())
                    .and_modify(|other| {
                        if other.as_deref() != Some(file) {
                            *other = None;
                        }
                    })
                    .or_insert_with(|| Some(file.to_string()));
            }
        }
        Ok(packages)
    }

    /// The file that defines `name`. A compiler or bundler can put it in any file, so if several
    /// define it, nobody can tell which one this is.
    fn file_of(&self, name: &str) -> Option<&str> {
        // The name of a file is the file, and a `:` stands for a number that compiling changes.
        if name.is_empty() || name.contains(':') {
            return None;
        }
        self.names.get(name)?.as_deref()
    }
}

/// The package of a symbol, its file as it stands there, and the name in that file.
fn split_npm_symbol(symbol: &str) -> Option<(&str, &str, &str)> {
    let parts: Vec<&str> = symbol.splitn(5, ' ').collect();
    let [_, "npm", package, _, path] = parts.as_slice() else {
        return None;
    };
    let mut ends = path.match_indices("`/").map(|(at, _)| at + 2);
    let end = ends.find(|end| is_ts_code(&path[..*end]))?;
    let (file, name) = path.split_at(end);
    Some((package, file, name))
}

/// Whether a file, as it stands in a symbol, holds TypeScript or JavaScript.
pub(crate) fn is_ts_code(file: &str) -> bool {
    let name = file.trim_end_matches("`/");
    [".ts", ".mts", ".cts", ".tsx", ".js", ".mjs", ".cjs", ".jsx"]
        .iter()
        .any(|ext| name.ends_with(ext))
}

fn is_test(file: &str) -> bool {
    let folders = ["test", "tests", "__tests__", "spec", "e2e"];
    file.contains(".test.")
        || file.contains(".spec.")
        || file.split('/').any(|part| folders.contains(&part))
}

/// Write a map again, with the source in place of the compiled files of these packages.
pub(crate) fn link_to_sources(
    from: &Path,
    to: &Path,
    packages: &BTreeMap<&str, &SourceNames>,
) -> Result<()> {
    let mut index = load_index(from)?;
    rename_symbols(&mut index, |symbol| {
        let linked = split_npm_symbol(symbol).and_then(|(package, file, name)| {
            let source = packages.get(package)?.file_of(name)?;
            let before = symbol.strip_suffix(name)?.strip_suffix(file)?;
            Some(format!("{before}{source}{name}"))
        });
        if let Some(linked) = linked {
            *symbol = linked;
        }
    });
    let part = to.with_extension("part");
    fs::write(&part, index.encode_to_vec())?;
    fs::rename(&part, to)?;
    Ok(())
}

/// Decode raw SCIP protobuf bytes once into both the evidence batch and sorted document list.
/// `root` is the folder in the repo that the index was made in. An index names its files from there.
pub fn read_scip_bytes_with_docs(
    bytes: &[u8],
    path: &Path,
    repo: &str,
    root: Option<&str>,
) -> Result<(Batch, Vec<String>)> {
    let mut index = load_index_bytes(bytes, path)?;
    if let Some(root) = root {
        for doc in &mut index.documents {
            doc.relative_path = format!("{root}/{}", doc.relative_path);
        }
    }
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
            ..Default::default()
        });
    }
    let bytes = fs::read(path)?;
    Ok(read_scip_bytes_with_docs(&bytes, path, repo, None)?.0)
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A map with these symbols in one file, each with its roles: 1 for a definition.
    fn map(symbols: &[(&str, i32)]) -> tempfile::NamedTempFile {
        let occurrence = |(symbol, symbol_roles): &(&str, i32)| Occurrence {
            symbol: symbol.to_string(),
            symbol_roles: *symbol_roles,
            ..Occurrence::default()
        };
        let index = Index {
            documents: vec![Document {
                relative_path: "a.ts".to_string(),
                occurrences: symbols.iter().map(occurrence).collect(),
                ..Document::default()
            }],
            ..Index::default()
        };
        let file = tempfile::NamedTempFile::new().unwrap();
        fs::write(file.path(), index.encode_to_vec()).unwrap();
        file
    }

    #[test]
    fn a_published_version_can_have_the_names_of_the_source() {
        let own = ("scip-typescript npm lib 2.0.0 src/`a.ts`/f().", 1);
        let uses = |symbol, roles| {
            let map = map(&[own, (symbol, roles)]);
            names_its_own_source(map.path(), "lib", "2.0.0").unwrap()
        };
        assert!(uses("scip-typescript npm lib 1.0.0 src/`a.ts`/f().", 0));
        assert!(!uses("scip-typescript npm lib 1.0.0 dist/`a.d.ts`/f().", 0));
        assert!(!uses("scip-typescript npm other 1.0.0 src/`a.ts`/f().", 0));
        assert!(!uses("scip-go gomod lib 1.0.0 src/`a.ts`/f().", 0));
        // A name that is only used here isn't in the source.
        let old = ("scip-typescript npm lib 1.0.0 src/`a.ts`/g().", 0);
        let map = map(&[
            own,
            old,
            ("scip-typescript npm lib 2.0.0 src/`a.ts`/g().", 0),
        ]);
        assert!(!names_its_own_source(map.path(), "lib", "2.0.0").unwrap());
    }

    #[test]
    fn a_name_leads_to_the_one_file_that_defines_it() {
        let file = |file: &str, name: &str| format!("scip-typescript npm lib 1.0.0 {file}{name}");
        let symbols = [
            (file("src/`a.ts`/", "one()."), 1),
            (file("src/`a.ts`/", "one()."), 1),
            (file("dist/`a.d.ts`/", "one()."), 0),
            (file("src/`a.ts`/", "two()."), 1),
            (file("src/`b.ts`/", "two()."), 1),
            (file("src/`a.ts`/", ""), 1),
            (file("src/`a.ts`/", "typeLiteral0:x."), 1),
            (file("src/`c.json`/", "data."), 1),
            (file("src/`c.test.ts`/", "one()."), 1),
            (file("src/`c.spec.ts`/", "one()."), 1),
            (file("test/`c.ts`/", "one()."), 1),
            (file("src/`a.ts`/", "`x.js`/y."), 1),
            ("scip-go gomod lib 1.0.0 src/`b.ts`/one().".to_string(), 1),
        ];
        let symbols: Vec<(&str, i32)> = symbols.iter().map(|(s, r)| (s.as_str(), *r)).collect();
        let packages = SourceNames::read(map(&symbols).path()).unwrap();
        assert_eq!(packages.keys().collect::<Vec<_>>(), ["lib"]);
        let file_of = |name| packages["lib"].file_of(name);
        assert_eq!(file_of("one()."), Some("src/`a.ts`/"));
        assert_eq!(file_of("`x.js`/y."), Some("src/`a.ts`/"));
        for unclear in ["two().", "", "typeLiteral0:x.", "data.", "three()."] {
            assert_eq!(file_of(unclear), None, "{unclear}");
        }
    }
}
