//! Direct supply-chain evidence parsers: npm lock tree, SPDX 2.3, CycloneDX 1.5, GUAC, OSV, and Bazel XML.

use crate::model::{part, safe_join, sha256_hex, Batch, Edge, Gap, LinchpinError, Result};
use percent_encoding::{utf8_percent_encode, AsciiSet, CONTROLS};
use quick_xml::events::Event;
use quick_xml::Reader;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

const PURL_ENCODE_SET: &AsciiSet = &CONTROLS.add(b'%').add(b'@').add(b'/').add(b' ');

fn read_artifact(root: &Path, rel: &str) -> Result<(Vec<u8>, Value)> {
    let path = safe_join(root, rel)?;
    let bytes = fs::read(&path)?;
    let sha = sha256_hex(&bytes);
    Ok((bytes, json!({"path": rel, "sha256": sha})))
}

/// Validates a canonical, versioned PURL (`pkg:<type>/...<name>@<version>`).
pub fn require_purl(raw: Option<&str>, fallback_version: Option<&str>) -> Result<String> {
    let s = raw.ok_or_else(|| LinchpinError::Usage("missing PURL".to_string()))?;
    if !s.starts_with("pkg:")
        || s.contains('?')
        || s.contains('#')
        || s.chars()
            .any(|c| (c as u32) < 32 || c == '\x7f' || c.is_whitespace())
    {
        return Err(LinchpinError::Usage(format!(
            "expected canonical versioned PURL, got {s:?}"
        )));
    }
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return Err(LinchpinError::Usage(format!(
                    "malformed percent-encoding in PURL: {s:?}"
                )));
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    let body = &s[4..];
    let (pkg_type, rest) = body
        .split_once('/')
        .ok_or_else(|| LinchpinError::Usage(format!("malformed PURL: {s:?}")))?;
    if pkg_type.is_empty() || rest.is_empty() {
        return Err(LinchpinError::Usage(format!("malformed PURL: {s:?}")));
    }
    let (name_part, version) = rest
        .rsplit_once('@')
        .ok_or_else(|| LinchpinError::Usage(format!("unversioned PURL: {s:?}")))?;
    if name_part.is_empty() || name_part.ends_with('/') {
        return Err(LinchpinError::Usage(format!(
            "missing package name in PURL: {s:?}"
        )));
    }
    let ver_low = version.to_ascii_lowercase();
    if version.is_empty()
        || version.contains('*')
        || version.starts_with('^')
        || version.starts_with('~')
        || ver_low.starts_with("workspace:")
        || ver_low.starts_with("file:")
        || ver_low.starts_with("link:")
        || ver_low.starts_with("git:")
        || ver_low.starts_with("http:")
        || ver_low.starts_with("https:")
        || matches!(ver_low.as_str(), "latest" | "head" | "next")
    {
        return Err(LinchpinError::Usage(format!(
            "non-exact PURL version: {s:?}"
        )));
    }
    if let Some(fv) = fallback_version {
        if !fv.is_empty() && fv != version {
            return Err(LinchpinError::Usage(format!(
                "PURL version {version:?} disagrees with {fv:?}"
            )));
        }
    }
    Ok(s.to_string())
}

fn npm_purl(name: &str, version: &str) -> Result<String> {
    let encoded = if let Some((scope, pkg)) = name.split_once('/') {
        format!(
            "{}/{}",
            utf8_percent_encode(scope, PURL_ENCODE_SET),
            utf8_percent_encode(pkg, PURL_ENCODE_SET)
        )
    } else {
        utf8_percent_encode(name, PURL_ENCODE_SET).to_string()
    };
    require_purl(Some(&format!("pkg:npm/{encoded}@{version}")), Some(version))
}

fn parse_npm_node(node: &Value, proof: &Value, out: &mut Batch) -> Option<String> {
    if node.get("extraneous").and_then(Value::as_bool) == Some(true) {
        return None;
    }
    let name = node.get("name").and_then(Value::as_str)?;
    let version = node.get("version").and_then(Value::as_str)?;
    let src = match npm_purl(name, version) {
        Ok(p) => p,
        Err(err) => {
            out.gaps
                .push(Gap::new("unresolved_package", name, err.to_string()));
            return None;
        }
    };
    if let Some(deps) = node.get("dependencies").and_then(Value::as_object) {
        for dep in deps.values() {
            if let Some(dst) = parse_npm_node(dep, proof, out) {
                let mut edge_proof = proof.clone();
                edge_proof["source"] = json!("npm-ls");
                out.edges
                    .push(Edge::new(src.clone(), "depends_on", dst, edge_proof));
            }
        }
    }
    Some(src)
}

fn parse_bazel(data: &[u8], workspace: &str, proof: &Value, out: &mut Batch) -> Result<()> {
    let mut reader = Reader::from_reader(data);
    reader.config_mut().trim_text(true);
    let mut rules: Vec<(String, Vec<String>)> = Vec::new();
    let mut targets = BTreeSet::new();
    let mut current_rule: Option<(String, Vec<String>)> = None;
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).to_string();
                let name = e
                    .attributes()
                    .filter_map(|a| a.ok())
                    .find(|a| a.key.as_ref() == b"name")
                    .map(|a| String::from_utf8_lossy(a.value.as_ref()).to_string());
                if tag == "rule" {
                    if let Some(n) = name {
                        targets.insert(n.clone());
                        current_rule = Some((n, Vec::new()));
                    }
                } else if tag == "rule-input" {
                    if let (Some((_, deps)), Some(dep)) = (&mut current_rule, name) {
                        deps.push(dep);
                    }
                }
            }
            Ok(Event::End(e)) if e.name().as_ref() == b"rule" => {
                if let Some(item) = current_rule.take() {
                    rules.push(item);
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(LinchpinError::Usage(format!("invalid Bazel XML: {e}"))),
            _ => {}
        }
        buf.clear();
    }
    let prefix = format!("build:{}/", part(workspace)?);
    for (rule_name, deps) in rules {
        let src = format!("{prefix}{}", part(&rule_name)?);
        for dep in deps {
            if !targets.contains(&dep) {
                out.gaps.push(Gap::new(
                    "unindexed_build_target",
                    dep,
                    "Absent from Bazel query",
                ));
                continue;
            }
            let mut ep = proof.clone();
            ep["source"] = json!("bazel-query");
            ep["configured"] = json!(false);
            out.edges.push(Edge::new(
                src.clone(),
                "build_depends_on",
                format!("{prefix}{}", part(&dep)?),
                ep,
            ));
        }
    }
    Ok(())
}

fn collect_cdx_components(
    node: &Value,
    pkgs: &mut Vec<(Option<String>, Option<String>, Option<String>)>,
) {
    if node.get("type").and_then(Value::as_str) != Some("file") {
        pkgs.push((
            node.get("bom-ref")
                .and_then(Value::as_str)
                .map(String::from),
            node.get("purl").and_then(Value::as_str).map(String::from),
            node.get("version")
                .and_then(Value::as_str)
                .map(String::from),
        ));
    }
    if let Some(children) = node.get("components").and_then(Value::as_array) {
        for child in children {
            collect_cdx_components(child, pkgs);
        }
    }
}

fn parse_sbom(doc: &Value, proof: &Value, out: &mut Batch) -> Result<BTreeSet<(String, String)>> {
    let mut pkgs: Vec<(Option<String>, Option<String>, Option<String>)> = Vec::new();
    let mut links: Vec<(String, String)> = Vec::new();
    let fmt = if doc.get("bomFormat").and_then(Value::as_str) == Some("CycloneDX") {
        if let Some(root_c) = doc.pointer("/metadata/component") {
            collect_cdx_components(root_c, &mut pkgs);
        }
        if let Some(arr) = doc.get("components").and_then(Value::as_array) {
            for c in arr {
                collect_cdx_components(c, &mut pkgs);
            }
        }
        if let Some(deps) = doc.get("dependencies").and_then(Value::as_array) {
            for d in deps {
                if let (Some(src), Some(arr)) = (
                    d.get("ref").and_then(Value::as_str),
                    d.get("dependsOn").and_then(Value::as_array),
                ) {
                    for target in arr.iter().filter_map(Value::as_str) {
                        links.push((src.to_string(), target.to_string()));
                    }
                }
            }
        }
        "cyclonedx"
    } else if doc.get("spdxVersion").is_some() {
        let packages = doc
            .get("packages")
            .and_then(Value::as_array)
            .ok_or_else(|| LinchpinError::Usage("SPDX missing packages".to_string()))?;
        for pkg in packages {
            if pkg.get("primaryPackagePurpose").and_then(Value::as_str) == Some("FILE") {
                continue;
            }
            let spdx_id = pkg.get("SPDXID").and_then(Value::as_str).map(String::from);
            let purls: BTreeSet<&str> = pkg
                .get("externalRefs")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter(|r| r.get("referenceType").and_then(Value::as_str) == Some("purl"))
                .filter_map(|r| r.get("referenceLocator").and_then(Value::as_str))
                .collect();
            let chosen = if purls.len() == 1 {
                purls.into_iter().next().map(String::from)
            } else {
                None
            };
            pkgs.push((spdx_id, chosen, None));
        }
        if let Some(rels) = doc.get("relationships").and_then(Value::as_array) {
            for rel in rels {
                let rtype = rel.get("relationshipType").and_then(Value::as_str);
                let a = rel.get("spdxElementId").and_then(Value::as_str);
                let b = rel.get("relatedSpdxElement").and_then(Value::as_str);
                if let (Some(t), Some(a), Some(b)) = (rtype, a, b) {
                    if t == "DEPENDS_ON" {
                        links.push((a.to_string(), b.to_string()));
                    } else if t == "DEPENDENCY_OF" {
                        links.push((b.to_string(), a.to_string()));
                    }
                }
            }
        }
        "spdx"
    } else {
        return Err(LinchpinError::Usage(
            "Expected CycloneDX or SPDX 2.x JSON".to_string(),
        ));
    };

    let mut base_proof = proof.clone();
    base_proof["source"] = json!(fmt);
    let sha = proof["sha256"].as_str().unwrap_or("");
    let artifact = format!("sbom:sha256:{sha}");
    let mut ids: BTreeMap<String, Option<String>> = BTreeMap::new();
    for (ref_id, raw, ver) in pkgs {
        if let Some(ref r) = ref_id {
            if ids.contains_key(r) {
                return Err(LinchpinError::Usage(format!(
                    "duplicate SBOM reference: {r}"
                )));
            }
        }
        let pkg = match require_purl(raw.as_deref(), ver.as_deref()) {
            Ok(p) => Some(p),
            Err(err) => {
                let target = ref_id.as_deref().or(raw.as_deref()).unwrap_or("sbom");
                out.gaps
                    .push(Gap::new("unresolved_package", target, err.to_string()));
                None
            }
        };
        if let Some(r) = ref_id {
            ids.insert(r, pkg.clone());
        }
        if let Some(p) = pkg {
            out.edges.push(Edge::new(
                artifact.clone(),
                "contains_package",
                p,
                base_proof.clone(),
            ));
        }
    }
    let mut direct = BTreeSet::new();
    for (a, b) in links {
        match (
            ids.get(&a).and_then(|v| v.as_ref()),
            ids.get(&b).and_then(|v| v.as_ref()),
        ) {
            (Some(src), Some(dst)) => {
                let mut ep = base_proof.clone();
                ep["from_ref"] = json!(a);
                ep["to_ref"] = json!(b);
                out.edges
                    .push(Edge::new(src.clone(), "depends_on", dst.clone(), ep));
                direct.insert((src.clone(), dst.clone()));
            }
            _ => {
                out.gaps.push(Gap::new(
                    "unresolved_dependency",
                    a,
                    format!("Cannot resolve both endpoints for {b}"),
                ));
            }
        }
    }
    Ok(direct)
}

fn guac_coordinate(pkg: &Value) -> Result<String> {
    let mut ids = Vec::new();
    for ns in pkg
        .get("namespaces")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        for name in ns
            .get("names")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            for ver in name
                .get("versions")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(p) = ver.get("purl").and_then(Value::as_str) {
                    ids.push(p);
                }
            }
        }
    }
    if ids.len() != 1 {
        return Err(LinchpinError::Usage(
            "ambiguous GUAC package version".to_string(),
        ));
    }
    require_purl(Some(ids[0]), None)
}

fn parse_guac(
    doc: &Value,
    proof: &Value,
    sboms: &BTreeMap<String, BTreeSet<(String, String)>>,
    out: &mut Batch,
) -> Result<()> {
    let has_sbom = doc
        .pointer("/data/HasSBOM")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty() && doc.get("errors").is_none())
        .ok_or_else(|| {
            LinchpinError::Usage("GUAC query failed or returned no matching SBOM".to_string())
        })?;
    for result in has_sbom {
        let sha = result.get("digest").and_then(Value::as_str).unwrap_or("");
        let algo = result
            .get("algorithm")
            .and_then(Value::as_str)
            .unwrap_or("");
        let known_pairs = sboms.get(sha).filter(|_| algo == "sha256").ok_or_else(|| {
            LinchpinError::Usage("GUAC response does not match this SBOM".to_string())
        })?;
        let mut confirmed = BTreeSet::new();
        for rel in result
            .get("includedDependencies")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Ok(src) = guac_coordinate(&rel["package"]) else {
                continue;
            };
            let Ok(dst) = guac_coordinate(&rel["dependencyPackage"]) else {
                continue;
            };
            let pair = (src, dst);
            if known_pairs.contains(&pair) {
                confirmed.insert(pair.clone());
                let mut ep = proof.clone();
                ep["source"] = json!("guac");
                ep["sbom_sha256"] = json!(sha);
                ep["guac_id"] = rel["id"].clone();
                out.edges.push(Edge::new(pair.0, "depends_on", pair.1, ep));
            }
        }
        for (src, dst) in known_pairs.difference(&confirmed) {
            out.gaps
                .push(Gap::new("guac_not_confirmed", src.clone(), dst.clone()));
        }
    }
    Ok(())
}

fn parse_osv(doc: &Value, proof: &Value, out: &mut Batch) -> Result<()> {
    let known: BTreeSet<String> = out
        .edges
        .iter()
        .flat_map(|e| [e.src.as_str(), e.dst.as_str()])
        .filter(|n| n.starts_with("pkg:"))
        .map(String::from)
        .collect();
    let mut seen = BTreeSet::new();
    for result in doc
        .get("results")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        for m in result
            .get("packages")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let pkg_obj = &m["package"];
            let raw_purl = pkg_obj.get("purl").and_then(Value::as_str);
            let ver = pkg_obj.get("version").and_then(Value::as_str);
            let pkg = match require_purl(raw_purl, ver) {
                Ok(p) if known.contains(&p) => p,
                Ok(p) => {
                    out.gaps.push(Gap::new(
                        "unresolved_scan",
                        p,
                        "PURL absent from the pinned inventory and build graph",
                    ));
                    continue;
                }
                Err(err) => {
                    let target = raw_purl
                        .or_else(|| pkg_obj.get("name").and_then(Value::as_str))
                        .unwrap_or("osv");
                    out.gaps
                        .push(Gap::new("unresolved_scan", target, err.to_string()));
                    continue;
                }
            };
            seen.insert(pkg.clone());
            for adv in m
                .get("vulnerabilities")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if adv.get("withdrawn").and_then(Value::as_str).is_some() {
                    continue;
                }
                let Some(adv_id) = adv.get("id").and_then(Value::as_str) else {
                    continue;
                };
                let mut aliases: BTreeSet<&str> = BTreeSet::new();
                aliases.insert(adv_id);
                for a in adv
                    .get("aliases")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    if let Some(s) = a.as_str() {
                        aliases.insert(s);
                    }
                }
                for alias in aliases {
                    let mut ep = proof.clone();
                    ep["source"] = json!("osv-scanner");
                    ep["canonical_id"] = json!(adv_id);
                    ep["modified"] = adv.get("modified").cloned().unwrap_or(Value::Null);
                    ep["scope"] = json!("package_version");
                    out.edges.push(Edge::new(
                        pkg.clone(),
                        "affected_by",
                        format!("advisory:{}", part(alias)?),
                        ep,
                    ));
                }
            }
        }
    }
    for pkg in known.difference(&seen) {
        out.gaps.push(Gap::new(
            "unscanned_package",
            pkg.clone(),
            "Missing from OSV --all-packages report",
        ));
    }
    Ok(())
}

fn read_build(cfg: &Value, root: &Path) -> Result<Batch> {
    let obj = cfg
        .as_object()
        .ok_or_else(|| LinchpinError::Usage("supply config must be an object".to_string()))?;
    let allowed = ["npm", "bazel", "workspace", "sbom", "guac", "osv"];
    if let Some(bad) = obj.keys().find(|k| !allowed.contains(&k.as_str())) {
        return Err(LinchpinError::Usage(format!(
            "Unsupported supply key: {bad}"
        )));
    }
    let mut out = Batch::default();
    if let Some(npm_path) = obj.get("npm").and_then(Value::as_str) {
        let (bytes, proof) = read_artifact(root, npm_path)?;
        let doc: Value = serde_json::from_slice(&bytes)?;
        parse_npm_node(&doc, &proof, &mut out);
    }
    if let Some(bazel_path) = obj.get("bazel").and_then(Value::as_str) {
        let ws = obj
            .get("workspace")
            .and_then(Value::as_str)
            .ok_or_else(|| LinchpinError::Usage("bazel supply requires workspace".to_string()))?;
        let (bytes, proof) = read_artifact(root, bazel_path)?;
        parse_bazel(&bytes, ws, &proof, &mut out)?;
    }
    let mut sboms = BTreeMap::new();
    if let Some(sbom_val) = obj.get("sbom") {
        let files: Vec<&str> = match sbom_val {
            Value::String(s) => vec![s.as_str()],
            Value::Array(arr) => arr.iter().filter_map(Value::as_str).collect(),
            _ => {
                return Err(LinchpinError::Usage(
                    "sbom must be string or array".to_string(),
                ))
            }
        };
        for f in files {
            let (bytes, proof) = read_artifact(root, f)?;
            let sha = proof["sha256"].as_str().unwrap_or("").to_string();
            let doc: Value = serde_json::from_slice(&bytes)?;
            sboms.insert(sha, parse_sbom(&doc, &proof, &mut out)?);
        }
    }
    if let Some(guac_path) = obj.get("guac").and_then(Value::as_str) {
        let (bytes, proof) = read_artifact(root, guac_path)?;
        let doc: Value = serde_json::from_slice(&bytes)?;
        parse_guac(&doc, &proof, &sboms, &mut out)?;
    }
    if let Some(osv_path) = obj.get("osv").and_then(Value::as_str) {
        let (bytes, proof) = read_artifact(root, osv_path)?;
        let doc: Value = serde_json::from_slice(&bytes)?;
        parse_osv(&doc, &proof, &mut out)?;
    }
    Ok(out)
}

/// Union build-local supply facts conservatively without crossing conflicting lock resolutions.
pub fn read_supply(config: &Value, root: &Path) -> Result<Batch> {
    if config.is_object() {
        return read_build(config, root);
    }
    let arr = config.as_array().filter(|a| !a.is_empty()).ok_or_else(|| {
        LinchpinError::Usage("supply requires object or non-empty array".to_string())
    })?;
    let mut result = Batch::default();
    let mut resolutions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut conflicts = BTreeSet::new();
    for build in arr {
        let batch = read_build(build, root)?;
        let mut outgoing: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for e in &batch.edges {
            if e.kind == "depends_on" {
                outgoing
                    .entry(e.src.clone())
                    .or_default()
                    .insert(e.dst.clone());
                outgoing.entry(e.dst.clone()).or_default();
            }
        }
        for (src, deps) in outgoing {
            if let Some(existing) = resolutions.get(&src) {
                if existing != &deps {
                    conflicts.insert(src);
                }
            } else {
                resolutions.insert(src, deps);
            }
        }
        result.gaps.extend(batch.gaps);
        result.edges.extend(batch.edges);
    }
    if !conflicts.is_empty() {
        result
            .edges
            .retain(|e| e.kind != "depends_on" || !conflicts.contains(&e.src));
        for src in conflicts {
            result.gaps.push(Gap::new(
                "ambiguous_package_context",
                src,
                "Builds disagree on outgoing dependencies. Query one build at a time.",
            ));
        }
    }
    Ok(result)
}
