//! CounterexampleOracle (Invariant B4): changed-line mutation testing in isolated temp copies.
//! Never modifies original workspace files and never invokes a shell interpreter.

use crate::checks::run_isolated_command;
use crate::model::{safe_join, LinchpinError, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use similar::{ChangeTag, TextDiff};
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::sync::LazyLock;
use tempfile::TempDir;

static TERNARY_GUARD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(\s*(?:return\s+)?)([^?;]+?)\s*\?\s*([^:;]+?)\s*:\s*(.+?)(;?\s*)$").unwrap()
});
static EQ_COND_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\(?\s*([A-Za-z_$][\w$]*)\s*<=\s*0\s*\)?$").unwrap());
static IDENT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z_$][\w$]*$").unwrap());
static NUM_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d+(?:\.\d+)?$").unwrap());
static RETURN_ZERO_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\breturn\s+0\b").unwrap());
static RETURN_TRUE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\breturn\s+true\b").unwrap());
static RETURN_PY_TRUE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\breturn\s+True\b").unwrap());

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Mutant {
    pub id: String,
    pub file: String,
    pub line: usize,
    pub operator: String,
    pub original: String,
    pub mutated: String,
    pub description: String,
    pub equivalent: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub equivalence_reason: Option<String>,
}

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

fn strip_outer_parens(mut s: &str) -> &str {
    loop {
        let t = s.trim();
        if t.starts_with('(') && t.ends_with(')') {
            let mut depth = 0usize;
            let mut balanced = true;
            for (idx, ch) in t.char_indices() {
                if ch == '(' {
                    depth += 1;
                } else if ch == ')' {
                    depth -= 1;
                    if depth == 0 && idx + 1 < t.len() {
                        balanced = false;
                        break;
                    }
                }
            }
            if balanced && depth == 0 {
                s = &t[1..t.len() - 1];
                continue;
            }
        }
        return t;
    }
}

fn is_algebraically_equivalent_lte_zero(line: &str) -> bool {
    let Some(caps) = TERNARY_GUARD_RE.captures(line) else {
        return false;
    };
    let cond = caps[2].trim();
    let then_expr = caps[3].trim();
    let else_expr = caps[4].trim();
    if then_expr != "0" {
        return false;
    }
    let Some(ccaps) = EQ_COND_RE.captures(cond) else {
        return false;
    };
    let var = &ccaps[1];
    // Pure product only: reject +, -, /, function calls, commas, ternaries, etc.
    if !else_expr.contains('*') {
        return false;
    }
    let mut saw_var = false;
    for raw_factor in else_expr.split('*') {
        let f = strip_outer_parens(raw_factor);
        if IDENT_RE.is_match(f) {
            if f == var {
                saw_var = true;
            }
        } else if !NUM_RE.is_match(f) {
            return false;
        }
    }
    saw_var
}

/// Deterministically generate changed-line mutants up to `max_mutants`.
pub fn generate_mutants(
    rel_file: &str,
    source: &str,
    lines: &BTreeSet<usize>,
    max_mutants: usize,
) -> Vec<Mutant> {
    let mut out = Vec::new();
    let mut seq = 0usize;
    let is_py = rel_file.ends_with(".py");
    let mut push = |line_no: usize,
                    op: &str,
                    orig: &str,
                    mut_line: String,
                    desc: &str,
                    eq: bool,
                    eq_why: Option<&str>| {
        if out.len() >= max_mutants || mut_line == orig {
            return;
        }
        seq += 1;
        out.push(Mutant {
            id: format!("m{seq}"),
            file: rel_file.to_string(),
            line: line_no,
            operator: op.to_string(),
            original: orig.trim().to_string(),
            mutated: mut_line.trim().to_string(),
            description: desc.to_string(),
            equivalent: eq,
            equivalence_reason: eq_why.map(String::from),
        });
    };

    for (idx, line) in source.lines().enumerate() {
        let line_no = idx + 1;
        if !lines.contains(&line_no) {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') {
            continue;
        }
        // 1. Arithmetic swap: * -> +
        if line.contains(" * ") {
            push(
                line_no,
                "arith_mul_to_add",
                line,
                line.replacen(" * ", " + ", 1),
                "replace multiplication (*) with addition (+)",
                false,
                None,
            );
        } else if line.contains(" + ") && !line.contains("'") && !line.contains('"') {
            push(
                line_no,
                "arith_add_to_sub",
                line,
                line.replacen(" + ", " - ", 1),
                "replace addition (+) with subtraction (-)",
                false,
                None,
            );
        }
        // 2. Ternary guard removal & literal perturbation (TS/JS/Rust-like)
        if !is_py {
            if let Some(caps) = TERNARY_GUARD_RE.captures(line) {
                let prefix = &caps[1];
                let cond = caps[2].trim();
                let then_expr = caps[3].trim();
                let else_expr = caps[4].trim();
                let suffix = &caps[5];
                push(
                    line_no,
                    "remove_guard",
                    line,
                    format!("{prefix}{else_expr}{suffix}"),
                    &format!("remove {cond} guard"),
                    false,
                    None,
                );
                if then_expr == "0" {
                    push(
                        line_no,
                        "guard_return_zero_to_one",
                        line,
                        format!("{prefix}{cond} ? 1 : {else_expr}{suffix}"),
                        "return 1 instead of 0 on guard branch",
                        false,
                        None,
                    );
                }
            }
        }
        // 3. Direct return literal flips
        if RETURN_ZERO_RE.is_match(line) && !line.contains('?') {
            push(
                line_no,
                "return_zero_to_one",
                line,
                RETURN_ZERO_RE.replace(line, "return 1").to_string(),
                "return 1 instead of 0",
                false,
                None,
            );
        }
        if RETURN_TRUE_RE.is_match(line) {
            push(
                line_no,
                "return_true_to_false",
                line,
                RETURN_TRUE_RE.replace(line, "return false").to_string(),
                "return false instead of true",
                false,
                None,
            );
        }
        if is_py && RETURN_PY_TRUE_RE.is_match(line) {
            push(
                line_no,
                "return_true_to_false",
                line,
                RETURN_PY_TRUE_RE.replace(line, "return False").to_string(),
                "return False instead of True",
                false,
                None,
            );
        }
        // 4. Relational boundary flip with algebraic equivalence check
        if line.contains("<=") {
            let eq = is_algebraically_equivalent_lte_zero(line);
            let reason =
                eq.then_some("boundary 0 produces identical result in fallback multiplication");
            push(
                line_no,
                "rel_lte_to_lt",
                line,
                line.replacen("<=", "<", 1),
                "relax <= boundary to <",
                eq,
                reason,
            );
        } else if line.contains(">=") {
            push(
                line_no,
                "rel_gte_to_gt",
                line,
                line.replacen(">=", ">", 1),
                "relax >= boundary to >",
                false,
                None,
            );
        } else if line.contains("===") {
            push(
                line_no,
                "rel_eq_to_neq",
                line,
                line.replacen("===", "!==", 1),
                "invert strict equality (=== -> !==)",
                false,
                None,
            );
        } else if line.contains(" == ") {
            push(
                line_no,
                "rel_eq_to_neq",
                line,
                line.replacen(" == ", " != ", 1),
                "invert equality (== -> !=)",
                false,
                None,
            );
        }
    }
    out
}

fn copy_node_modules(src: &Path, dst: &Path, work_dir_canon: &Path) -> Result<()> {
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
                    if resolved.starts_with(work_dir_canon) {
                        symlink(&link_target, &dst_path)?;
                    }
                }
            }
        } else if ft.is_dir() {
            copy_node_modules(&src_path, &dst_path, work_dir_canon)?;
        } else if ft.is_file() {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path, work_dir_canon: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        let src_path = entry.path();
        let dst_path = dst.join(&name);
        if name == "node_modules" {
            if entry.file_type()?.is_dir() {
                copy_node_modules(&src_path, &dst_path, work_dir_canon)?;
            }
            continue;
        }
        if name == "target" || name == ".git" || name == "__pycache__" {
            continue;
        }
        let ft = entry.file_type()?;
        if ft.is_dir() {
            copy_dir_recursive(&src_path, &dst_path, work_dir_canon)?;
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

fn apply_line_mutation(source: &str, line_no: usize, replacement: &str) -> String {
    let ends_nl = source.ends_with('\n');
    let mut lines: Vec<String> = source.lines().map(String::from).collect();
    if line_no >= 1 && line_no <= lines.len() {
        let orig = &lines[line_no - 1];
        let indent_len = orig.len() - orig.trim_start().len();
        lines[line_no - 1] = format!("{}{}", &orig[..indent_len], replacement);
    }
    let mut joined = lines.join("\n");
    if ends_nl {
        joined.push('\n');
    }
    joined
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
    let target_src = safe_join(&work_dir_canon, opts.target_rel)?;
    let raw_target = work_dir_canon.join(opts.target_rel);
    if fs::symlink_metadata(&raw_target)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(LinchpinError::Usage(format!(
            "oracle target must not be a symlink: {:?}",
            opts.target_rel
        )));
    }
    if !target_src.is_file() {
        return Err(LinchpinError::Usage(format!(
            "target file not found: {:?}",
            opts.target_rel
        )));
    }
    let source = fs::read_to_string(&target_src)?;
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
    copy_dir_recursive(&work_dir_canon, tmp.path(), &work_dir_canon)?;
    let tmp_target = safe_join(tmp.path(), opts.target_rel)?;

    // 1. Baseline check must pass before mutating.
    let base_run = run_isolated_command(opts.cmd, Some(tmp.path()), opts.timeout_secs)?;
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
        let mutated_src = apply_line_mutation(&source, m.line, &m.mutated);
        fs::write(&tmp_target, &mutated_src)?;
        remove_pycache(tmp.path());
        let out = run_isolated_command(opts.cmd, Some(tmp.path()), opts.timeout_secs)?;
        fs::write(&tmp_target, &source)?;
        remove_pycache(tmp.path());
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
