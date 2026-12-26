//! CounterexampleOracle (Invariant B4): AST-based changed-line mutation testing
//! in isolated temp copies using `tree-sitter` byte-span mutations.
//! Never modifies original workspace files and never invokes a shell interpreter.

use crate::checks::run_isolated_command;
use crate::model::{safe_join, ConfinedDir, LinchpinError, Result};
pub use crate::syntax::{generate_ast_mutants, Mutant};
use serde_json::{json, Value};
use similar::{ChangeTag, TextDiff};
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use tempfile::TempDir;

/// Returns 1-based line numbers changed relative to `base_text` (or all non-blank/comment lines).
pub fn changed_lines(base_text: Option<&str>, target_text: &str) -> BTreeSet<usize> {
    let mut lines = BTreeSet::new();
    match base_text {
        Some(base) => {
            let diff = TextDiff::from_lines(base, target_text);
            for change in diff.iter_all_changes() {
                if change.tag() == ChangeTag::Insert {
                    if let Some(idx) = change.new_index() {
                        lines.insert(idx + 1);
                    }
                }
            }
        }
        None => {
            for (idx, line) in target_text.lines().enumerate() {
                let t = line.trim();
                if !t.is_empty()
                    && !t.starts_with("//")
                    && !t.starts_with('#')
                    && !t.starts_with("/*")
                    && !t.starts_with('*')
                {
                    lines.insert(idx + 1);
                }
            }
        }
    }
    lines
}

/// Deterministically generate AST changed-line mutants up to `max_mutants`.
pub fn generate_mutants(
    rel_file: &str,
    source: &str,
    lines: &BTreeSet<usize>,
    max_mutants: usize,
) -> Vec<Mutant> {
    generate_ast_mutants(rel_file, source, lines, max_mutants)
}

fn relative_path(from_dir: &Path, to: &Path) -> std::path::PathBuf {
    let f: Vec<_> = from_dir.components().collect();
    let t: Vec<_> = to.components().collect();
    let common = f.iter().zip(t.iter()).take_while(|(a, b)| a == b).count();
    let mut out = std::path::PathBuf::new();
    for _ in common..f.len() {
        out.push("..");
    }
    for c in &t[common..] {
        out.push(c.as_os_str());
    }
    out
}

fn copy_node_modules(src: &Path, dst: &Path, work_dir_canon: &Path, tmp_root: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        let src_path = entry.path();
        let dst_path = dst.join(&name);
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            let link_target = fs::read_link(&src_path)?;
            if link_target.is_relative() {
                if let Ok(resolved) = src_path.canonicalize() {
                    if let Ok(rel_in_ws) = resolved.strip_prefix(work_dir_canon) {
                        let target_in_tmp = tmp_root.join(rel_in_ws);
                        let parent = dst_path.parent().unwrap_or(tmp_root);
                        if target_in_tmp.starts_with(tmp_root) && parent.starts_with(tmp_root) {
                            let rebased = relative_path(parent, &target_in_tmp);
                            symlink(&rebased, &dst_path)?;
                        }
                    }
                }
            }
        } else if ft.is_dir() {
            copy_node_modules(&src_path, &dst_path, work_dir_canon, tmp_root)?;
        } else if ft.is_file() {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

fn copy_dir_recursive(
    src: &Path,
    dst: &Path,
    work_dir_canon: &Path,
    tmp_root: &Path,
) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        let src_path = entry.path();
        let dst_path = dst.join(&name);
        if name == "node_modules" {
            if entry.file_type()?.is_dir() {
                copy_node_modules(&src_path, &dst_path, work_dir_canon, tmp_root)?;
            }
            continue;
        }
        if name == "target" || name == ".git" || name == "__pycache__" {
            continue;
        }
        let ft = entry.file_type()?;
        if ft.is_dir() {
            copy_dir_recursive(&src_path, &dst_path, work_dir_canon, tmp_root)?;
        } else if ft.is_file() {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

fn remove_pycache(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }
        let path = entry.path();
        if entry.file_name() == "__pycache__" {
            let _ = fs::remove_dir_all(&path);
        } else {
            remove_pycache(&path);
        }
    }
}

fn apply_span_mutation(
    source: &str,
    start_byte: usize,
    end_byte: usize,
    replacement: &str,
) -> String {
    let mut out = String::with_capacity(source.len() + replacement.len());
    out.push_str(&source[..start_byte]);
    out.push_str(replacement);
    out.push_str(&source[end_byte..]);
    out
}

fn first_error_line(output: &[u8]) -> String {
    let text = String::from_utf8_lossy(output);
    text.lines()
        .find(|l| {
            let low = l.to_ascii_lowercase();
            low.contains("assert")
                || low.contains("error")
                || low.contains("fail")
                || low.contains("!== ")
        })
        .or_else(|| text.lines().find(|l| !l.trim().is_empty()))
        .unwrap_or("non-zero exit")
        .trim()
        .chars()
        .take(200)
        .collect()
}

pub struct OracleOptions<'a> {
    pub work_dir: &'a Path,
    pub target_rel: &'a str,
    pub cmd: &'a [String],
    pub base_file: Option<&'a Path>,
    pub explicit_lines: Option<&'a BTreeSet<usize>>,
    pub max_mutants: usize,
    pub timeout_secs: u64,
}

pub fn run_oracle(opts: &OracleOptions<'_>) -> Result<Value> {
    if opts.cmd.is_empty() || opts.cmd.iter().any(|s| s.is_empty()) {
        return Err(LinchpinError::Usage(
            "oracle requires a nonempty command argv".to_string(),
        ));
    }
    if !(1..=64).contains(&opts.max_mutants) {
        return Err(LinchpinError::Usage(
            "max_mutants must be 1..64".to_string(),
        ));
    }
    let work_dir_canon = opts
        .work_dir
        .canonicalize()
        .map_err(|e| LinchpinError::Usage(format!("invalid work_dir {:?}: {e}", opts.work_dir)))?;
    let confined = ConfinedDir::open(&work_dir_canon)?;
    if confined.is_symlink(opts.target_rel) {
        return Err(LinchpinError::Usage(format!(
            "oracle target must not be a symlink: {:?}",
            opts.target_rel
        )));
    }
    let target_src = safe_join(&work_dir_canon, opts.target_rel)?;
    if !target_src.is_file() {
        return Err(LinchpinError::Usage(format!(
            "target file not found: {:?}",
            opts.target_rel
        )));
    }
    let source = confined.read_to_string(opts.target_rel)?;
    let base_text = match opts.base_file {
        Some(p) => Some(fs::read_to_string(p)?),
        None => None,
    };
    let lines = match opts.explicit_lines {
        Some(set) => set.clone(),
        None => changed_lines(base_text.as_deref(), &source),
    };
    let mutants = generate_mutants(opts.target_rel, &source, &lines, opts.max_mutants);

    let tmp = TempDir::new()?;
    let tmp_root = tmp.path().canonicalize()?;
    copy_dir_recursive(&work_dir_canon, &tmp_root, &work_dir_canon, &tmp_root)?;
    let tmp_confined = ConfinedDir::open(&tmp_root)?;
    if !tmp_confined.is_file(opts.target_rel) {
        return Err(LinchpinError::Usage(format!(
            "oracle target unreachable inside isolated copy: {:?}",
            opts.target_rel
        )));
    }

    // 1. Baseline check must pass before mutating.
    let base_run = run_isolated_command(opts.cmd, Some(&tmp_root), opts.timeout_secs)?;
    if base_run.status != "pass" {
        return Ok(json!({
            "status": "baseline_fail",
            "target": opts.target_rel,
            "changed_lines": lines.into_iter().collect::<Vec<_>>(),
            "baseline_exit_code": base_run.exit_code,
            "baseline_error": first_error_line(&base_run.output),
            "killed": 0,
            "survived": 0,
            "equivalent": 0,
            "total_non_equivalent": 0,
            "discriminating_score": "0 / 0 (BASELINE_FAIL)",
            "killed_mutants": [],
            "surviving_mutants": [],
            "equivalent_mutants": [],
            "fix_hint": "Fix baseline test failure before running mutation oracle.",
        }));
    }

    let mut killed = Vec::new();
    let mut survived = Vec::new();
    let mut equivalent = Vec::new();
    for m in mutants {
        if m.equivalent {
            equivalent.push(serde_json::to_value(&m)?);
            continue;
        }
        let mutated_src = apply_span_mutation(&source, m.start_byte, m.end_byte, &m.replacement);
        tmp_confined.write(opts.target_rel, mutated_src.as_bytes())?;
        remove_pycache(&tmp_root);
        let out = run_isolated_command(opts.cmd, Some(&tmp_root), opts.timeout_secs)?;
        tmp_confined.write(opts.target_rel, source.as_bytes())?;
        remove_pycache(&tmp_root);
        let mut mv = serde_json::to_value(&m)?;
        if out.status == "pass" {
            mv["counterexample"] = json!(format!(
                "mutant {} ({}) at {}:{} survived with exit 0; no assertion failed",
                m.id, m.description, m.file, m.line
            ));
            survived.push(mv);
        } else {
            mv["evidence"] = json!(first_error_line(&out.output));
            killed.push(mv);
        }
    }
    let total = killed.len() + survived.len();
    let status = if total == 0 {
        "no_mutants"
    } else if survived.is_empty() {
        "pass"
    } else {
        "fail"
    };
    let score = format!(
        "{} / {} non-equivalent mutants killed ({})",
        killed.len(),
        total,
        status.to_ascii_uppercase()
    );
    let fix_hint = if total == 0 {
        "No non-equivalent mutants were generated on the changed lines; cannot certify behavioral strength.".to_string()
    } else if survived.is_empty() {
        String::new()
    } else {
        format!(
            "Add an assertion distinguishing surviving mutant(s): {}",
            survived
                .iter()
                .filter_map(|m| m["description"].as_str())
                .collect::<Vec<_>>()
                .join("; ")
        )
    };
    Ok(json!({
        "status": status,
        "target": opts.target_rel,
        "changed_lines": lines.into_iter().collect::<Vec<_>>(),
        "total_non_equivalent": total,
        "killed": killed.len(),
        "survived": survived.len(),
        "equivalent": equivalent.len(),
        "discriminating_score": score,
        "killed_mutants": killed,
        "surviving_mutants": survived,
        "equivalent_mutants": equivalent,
        "fix_hint": fix_hint,
    }))
}
