//! Monotonic multiset static violation ratchet for `dependency-cruiser` and `opengrep`.
//! Fixing one historical exception never masks introducing a new violation elsewhere.

use crate::model::{LinchpinError, Result};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub type Finding = (String, String, String, String);

fn mk_finding(a: &str, b: &str, c: &str, d: &str) -> Result<Finding> {
    if [a, b, c, d].iter().any(|s| s.trim().is_empty()) {
        return Err(LinchpinError::Usage(
            "Missing violation identity".to_string(),
        ));
    }
    Ok((a.to_string(), b.to_string(), c.to_string(), d.to_string()))
}

pub fn extract(tool: &str, report: &Value) -> Result<BTreeMap<Finding, usize>> {
    let mut findings: BTreeMap<Finding, usize> = BTreeMap::new();
    match tool {
        "dependency-cruiser" => {
            let summary = report.get("summary").ok_or_else(|| {
                LinchpinError::Usage("missing dependency-cruiser summary".to_string())
            })?;
            let modules = report
                .get("modules")
                .and_then(Value::as_array)
                .filter(|m| !m.is_empty())
                .ok_or_else(|| {
                    LinchpinError::Usage("Failed or empty dependency-cruiser analysis".to_string())
                })?;
            let total_cruised = summary
                .get("totalCruised")
                .and_then(Value::as_u64)
                .ok_or_else(|| {
                    LinchpinError::Usage("Failed or empty dependency-cruiser analysis".to_string())
                })?;
            let errors = summary
                .get("error")
                .and_then(Value::as_u64)
                .ok_or_else(|| {
                    LinchpinError::Usage(
                        "Invalid or missing dependency-cruiser summary.error".to_string(),
                    )
                })?;
            if total_cruised == 0 || errors > 0 {
                return Err(LinchpinError::Usage(
                    "Failed or empty dependency-cruiser analysis".to_string(),
                ));
            }
            if summary
                .pointer("/environment/issues")
                .and_then(Value::as_array)
                .is_some_and(|i| !i.is_empty())
            {
                return Err(LinchpinError::Usage(
                    "Dependency-cruiser environment issue".to_string(),
                ));
            }
            for m in modules {
                for d in m
                    .get("dependencies")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    if let Some(val) = d.get("couldNotResolve") {
                        match val {
                            Value::Bool(false) => {}
                            Value::Bool(true) => {
                                return Err(LinchpinError::Usage("Unresolved module".to_string()));
                            }
                            _ => {
                                return Err(LinchpinError::Usage(
                                    "Invalid non-boolean couldNotResolve field".to_string(),
                                ));
                            }
                        }
                    }
                }
            }
            let violations = summary
                .get("violations")
                .and_then(Value::as_array)
                .ok_or_else(|| LinchpinError::Usage("Missing violations array".to_string()))?;
            for v in violations {
                let rule = v
                    .pointer("/rule/name")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let from = v.get("from").and_then(Value::as_str).unwrap_or("");
                let to = v.get("to").and_then(Value::as_str).unwrap_or("");
                *findings
                    .entry(mk_finding(tool, rule, from, to)?)
                    .or_insert(0) += 1;
            }
        }
        "opengrep" => {
            let errors_empty = report
                .get("errors")
                .and_then(Value::as_array)
                .is_some_and(Vec::is_empty);
            let skipped_empty = report
                .get("skipped_rules")
                .and_then(Value::as_array)
                .is_some_and(Vec::is_empty);
            let scanned_nonempty = report
                .pointer("/paths/scanned")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty());
            if !errors_empty || !skipped_empty || !scanned_nonempty {
                return Err(LinchpinError::Usage(
                    "Failed or empty Opengrep analysis".to_string(),
                ));
            }
            let results = report
                .get("results")
                .and_then(Value::as_array)
                .ok_or_else(|| LinchpinError::Usage("Missing results array".to_string()))?;
            for v in results {
                let extra = &v["extra"];
                let ignored = extra
                    .get("is_ignored")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let fp = extra
                    .get("fingerprint")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if ignored || fp == "requires login" {
                    return Err(LinchpinError::Usage(
                        "Suppressed or unidentified finding".to_string(),
                    ));
                }
                let check_id = v.get("check_id").and_then(Value::as_str).unwrap_or("");
                let path = v.get("path").and_then(Value::as_str).unwrap_or("");
                *findings
                    .entry(mk_finding(tool, check_id, path, fp)?)
                    .or_insert(0) += 1;
            }
        }
        _ => return Err(LinchpinError::Usage(format!("Unknown scanner {tool}"))),
    }
    Ok(findings)
}

pub fn load_snapshot(path: &Path, tool: &str) -> Result<BTreeMap<Finding, usize>> {
    let data: Value = serde_json::from_slice(&fs::read(path)?)?;
    let arr = data
        .as_array()
        .ok_or_else(|| LinchpinError::Usage(format!("Invalid baseline for {tool}")))?;
    let mut out = BTreeMap::new();
    for row in arr {
        let items = row
            .as_array()
            .filter(|r| r.len() == 4 && r[0].as_str() == Some(tool))
            .ok_or_else(|| LinchpinError::Usage(format!("Invalid baseline for {tool}")))?;
        let f = mk_finding(
            items[0].as_str().unwrap_or(""),
            items[1].as_str().unwrap_or(""),
            items[2].as_str().unwrap_or(""),
            items[3].as_str().unwrap_or(""),
        )?;
        *out.entry(f).or_insert(0) += 1;
    }
    Ok(out)
}

pub fn check(
    tool: &str,
    report: &Value,
    base_path: &Path,
    proposed_path: Option<&Path>,
) -> Result<Vec<Finding>> {
    let current = extract(tool, report)?;
    let baseline = load_snapshot(base_path, tool)?;
    let mut added = Vec::new();
    for (finding, count) in &current {
        let base_count = baseline.get(finding).copied().unwrap_or(0);
        if *count > base_count {
            for _ in 0..(count - base_count) {
                added.push(finding.clone());
            }
        }
    }
    if !added.is_empty() {
        return Err(LinchpinError::Usage(format!(
            "New boundary violations: {added:?}"
        )));
    }
    if let Some(prop) = proposed_path {
        if current != load_snapshot(prop, tool)? {
            return Err(LinchpinError::Usage(
                "Proposed baseline must contain exactly the remaining findings".to_string(),
            ));
        }
    }
    let mut flat = Vec::new();
    for (f, c) in current {
        for _ in 0..c {
            flat.push(f.clone());
        }
    }
    Ok(flat)
}
