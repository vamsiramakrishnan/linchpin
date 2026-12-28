//! Direct supply-chain evidence parsers: npm lock tree, SPDX 2.3, CycloneDX 1.5, GUAC, OSV, and Bazel XML.

use crate::model::{part, sha256_hex, Batch, ConfinedDir, Edge, Gap, LinchpinError, Result};
use packageurl::PackageUrl;
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, CONTROLS};
use quick_xml::events::Event;
use quick_xml::Reader;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::str::FromStr;

const PURL_ENCODE_SET: &AsciiSet = &CONTROLS.add(b'%').add(b'@').add(b'/').add(b' ');

fn read_artifact(root: &Path, rel: &str) -> Result<(Vec<u8>, Value)> {
    let bytes = ConfinedDir::open(root)?.read(rel)?;
    let sha = sha256_hex(&bytes);
    Ok((bytes, json!({"path": rel, "sha256": sha})))
}

fn has_bad_purl_chars(s: &str) -> bool {
    s.contains('?')
        || s.contains('#')
        || s.chars()
            .any(|c| (c as u32) < 32 || c == '\x7f' || c.is_whitespace())
}

/// Validates a canonical, versioned PURL using `packageurl::PackageUrl` plus exact-version policy.
pub fn require_purl(raw: Option<&str>, fallback_version: Option<&str>) -> Result<String> {
    let s = raw.ok_or_else(|| LinchpinError::Usage("missing PURL".to_string()))?;
    if !s.starts_with("pkg:") || has_bad_purl_chars(s) {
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
    let parsed = PackageUrl::from_str(s)
        .map_err(|e| LinchpinError::Usage(format!("malformed PURL {s:?}: {e}")))?;
    if parsed.name().is_empty()
        || has_bad_purl_chars(parsed.name())
        || parsed.namespace().is_some_and(has_bad_purl_chars)
        || parsed.subpath().is_some_and(has_bad_purl_chars)
        || parsed
            .qualifiers()
            .iter()
            .any(|(k, v)| has_bad_purl_chars(k) || has_bad_purl_chars(v))
    {
        return Err(LinchpinError::Usage(format!(
            "invalid PURL component: {s:?}"
        )));
    }
    let version = parsed
        .version()
        .ok_or_else(|| LinchpinError::Usage(format!("unversioned PURL: {s:?}")))?;
    let ver_low = version.to_ascii_lowercase();
    let non_exact = version.is_empty()
        || has_bad_purl_chars(version)
        || version.contains(['*', '^', '~', '<', '>', '|'])
        || ver_low == "x"
        || ver_low.ends_with(".x")
        || ver_low.starts_with("x.")
        || [
            "workspace:",
            "file:",
            "link:",
            "git:",
            "git+",
            "npm:",
            "http:",
            "https:",
        ]
        .iter()
        .any(|p| ver_low.starts_with(p))
        || matches!(
            ver_low.as_str(),
            "latest" | "head" | "next" | "canary" | "nightly"
        );
    if non_exact {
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
    Ok(parsed.to_string())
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

/// The package name in a registry address, such as `@acme/ui` in
/// `https://registry.npmjs.org/@acme/ui/-/ui-3.0.0.tgz`.
fn npm_name_from_registry(resolved: &str) -> Option<String> {
    let address = url::Url::parse(resolved).ok()?;
    let (package, _) = address.path().split_once("/-/")?;
    let package = percent_decode_str(package).decode_utf8().ok()?;
    let (before, name) = package.rsplit_once('/')?;
    let scope = before.rsplit('/').next().filter(|s| s.starts_with('@'));
    match scope {
        Some(scope) => Some(format!("{scope}/{name}")),
        None => Some(name.to_string()).filter(|n| !n.is_empty()),
    }
}

/// Reads one package from `npm ls --json`. `label` is the name its parent uses, which can be an
/// alias, so it only ever names a gap. npm leaves out the real name unless `--long` is given.
fn parse_npm_node(node: &Value, label: &str, proof: &Value, out: &mut Batch) -> Option<String> {
    let flag = |key: &str| node.get(key).and_then(Value::as_bool) == Some(true);
    // npm writes `{}` for an optional package that isn't installed on this system.
    if flag("extraneous") || node.as_object().is_some_and(|o| o.is_empty()) {
        return None;
    }
    let name = match jstr(node, "name") {
        Some(name) => Some(name.to_string()),
        None => jstr(node, "resolved").and_then(npm_name_from_registry),
    };
    let src = match (name.as_deref(), jstr(node, "version")) {
        _ if flag("missing") => Err("npm lists it as missing".to_string()),
        (None, _) => Err("npm gave no package name. Use `npm ls --all --json --long`".to_string()),
        (_, None) => Err("npm gave no version".to_string()),
        (Some(name), Some(version)) => npm_purl(name, version).map_err(|e| e.to_string()),
    };
    let src = match src {
        Ok(purl) => Some(purl),
        Err(why) => {
            let target = name.as_deref().unwrap_or(label);
            out.gaps.push(Gap::new("unresolved_package", target, why));
            None
        }
    };
    if let Some(deps) = node.get("dependencies").and_then(Value::as_object) {
        for (label, dep) in deps {
            let dst = parse_npm_node(dep, label, proof, out);
            if let (Some(src), Some(dst)) = (&src, dst) {
                let mut edge_proof = proof.clone();
                edge_proof["source"] = json!("npm-ls");
                out.edges
                    .push(Edge::new(src.clone(), "depends_on", dst, edge_proof));
            }
        }
    }
    src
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
                let tag = e.name().as_ref().to_string();
                let name = e
                    .attributes()
                    .filter_map(|a| a.ok())
                    .find(|a| a.key.as_ref() == "name")
                    .map(|a| a.value.as_ref().to_string());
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
            Ok(Event::End(e)) if e.name().as_ref() == "rule" => {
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

fn jstr<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}

fn collect_cdx_components(
    node: &Value,
    pkgs: &mut Vec<(Option<String>, Option<String>, Option<String>)>,
) {
    if jstr(node, "type") != Some("file") {
        pkgs.push((
            jstr(node, "bom-ref").map(String::from),
            jstr(node, "purl").map(String::from),
            jstr(node, "version").map(String::from),
        ));
    }
    for child in json_arr(node, "components") {
        collect_cdx_components(child, pkgs);
    }
}

fn parse_sbom(doc: &Value, proof: &Value, out: &mut Batch) -> Result<BTreeSet<(String, String)>> {
    let (mut pkgs, mut links) = (Vec::new(), Vec::new());
    let fmt = if jstr(doc, "bomFormat") == Some("CycloneDX") {
        if let Some(root_c) = doc.pointer("/metadata/component") {
            collect_cdx_components(root_c, &mut pkgs);
        }
        for c in json_arr(doc, "components") {
            collect_cdx_components(c, &mut pkgs);
        }
        for d in json_arr(doc, "dependencies") {
            if let Some(src) = jstr(d, "ref") {
                for target in json_arr(d, "dependsOn").iter().filter_map(Value::as_str) {
                    links.push((src.to_string(), target.to_string()));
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
            if jstr(pkg, "primaryPackagePurpose") == Some("FILE") {
                continue;
            }
            let purls: BTreeSet<&str> = json_arr(pkg, "externalRefs")
                .iter()
                .filter(|r| jstr(r, "referenceType") == Some("purl"))
                .filter_map(|r| jstr(r, "referenceLocator"))
                .collect();
            let chosen = {
                let mut it = purls.into_iter();
                it.next()
                    .filter(|_| it.next().is_none())
                    .map(str::to_string)
            };
            pkgs.push((jstr(pkg, "SPDXID").map(String::from), chosen, None));
        }
        for rel in json_arr(doc, "relationships") {
            if let (Some(t), Some(a), Some(b)) = (
                jstr(rel, "relationshipType"),
                jstr(rel, "spdxElementId"),
                jstr(rel, "relatedSpdxElement"),
            ) {
                if t == "DEPENDS_ON" {
                    links.push((a.to_string(), b.to_string()));
                } else if t == "DEPENDENCY_OF" {
                    links.push((b.to_string(), a.to_string()));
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

fn json_arr<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn guac_coordinate(pkg: &Value) -> Result<String> {
    let ids: Vec<&str> = json_arr(pkg, "namespaces")
        .iter()
        .flat_map(|ns| json_arr(ns, "names"))
        .flat_map(|nm| json_arr(nm, "versions"))
        .filter_map(|v| v.get("purl").and_then(Value::as_str))
        .collect();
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
        for rel in json_arr(result, "includedDependencies") {
            let (Ok(src), Ok(dst)) = (
                guac_coordinate(&rel["package"]),
                guac_coordinate(&rel["dependencyPackage"]),
            ) else {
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
    for result in json_arr(doc, "results") {
        for m in json_arr(result, "packages") {
            let pkg_obj = &m["package"];
            let raw_purl = pkg_obj.get("purl").and_then(Value::as_str);
            let pkg = match require_purl(raw_purl, pkg_obj.get("version").and_then(Value::as_str)) {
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
            for adv in json_arr(m, "vulnerabilities") {
                if adv.get("withdrawn").and_then(Value::as_str).is_some() {
                    continue;
                }
                let Some(adv_id) = adv.get("id").and_then(Value::as_str) else {
                    continue;
                };
                let aliases: BTreeSet<&str> = std::iter::once(adv_id)
                    .chain(json_arr(adv, "aliases").iter().filter_map(Value::as_str))
                    .collect();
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
        parse_npm_node(&doc, npm_path, &proof, &mut out);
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
