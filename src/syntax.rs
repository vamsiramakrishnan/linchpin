//! Unified `tree-sitter` concrete syntax tree engine for TypeScript/JavaScript, TSX/JSX,
//! Rust, Python, and Go. Replaces hand-rolled regexes for export extraction, behavioral
//! guard detection, byte-span mutation generation, and algebraic equivalence proving.

use serde::{Deserialize, Serialize};
use similar::{ChangeTag, TextDiff};
use std::collections::{BTreeMap, BTreeSet};
use tree_sitter::{Language, Node, Parser};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Mutant {
    pub id: String,
    pub file: String,
    pub line: usize,
    pub start_byte: usize,
    pub end_byte: usize,
    pub replacement: String,
    pub operator: String,
    pub original: String,
    pub mutated: String,
    pub description: String,
    pub equivalent: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub equivalence_reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lang {
    Ts,
    Tsx,
    Rust,
    Python,
    Go,
}

fn detect_lang(path: &str) -> Option<Lang> {
    let ext = path.rsplit('.').next()?.to_ascii_lowercase();
    match ext.as_str() {
        "ts" | "mts" | "cts" | "js" | "mjs" | "cjs" => Some(Lang::Ts),
        "tsx" | "jsx" => Some(Lang::Tsx),
        "rs" => Some(Lang::Rust),
        "py" => Some(Lang::Python),
        "go" => Some(Lang::Go),
        _ => None,
    }
}

fn ts_language(lang: Lang) -> Language {
    match lang {
        Lang::Ts => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        Lang::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
        Lang::Rust => tree_sitter_rust::LANGUAGE.into(),
        Lang::Python => tree_sitter_python::LANGUAGE.into(),
        Lang::Go => tree_sitter_go::LANGUAGE.into(),
    }
}

fn parse(lang: Lang, source: &str) -> Option<tree_sitter::Tree> {
    let mut parser = Parser::new();
    parser.set_language(&ts_language(lang)).ok()?;
    parser.parse(source, None)
}

/// The syntax tree of a Go file. None if it has errors.
pub(crate) fn go_tree(source: &str) -> Option<tree_sitter::Tree> {
    parse(Lang::Go, source).filter(|tree| !tree.root_node().has_error())
}

fn text_of<'a>(node: Node<'_>, src: &'a str) -> &'a str {
    node.utf8_text(src.as_bytes()).unwrap_or("")
}

const STR_KINDS: &[&str] = &[
    "string",
    "string_literal",
    "raw_string_literal",
    "interpreted_string_literal",
    "template_string",
    "char_literal",
];

fn is_comment_or_string(kind: &str) -> bool {
    matches!(kind, "comment" | "line_comment" | "block_comment" | "regex")
        || STR_KINDS.contains(&kind)
}

fn extract_param_name(param: Node<'_>, src: &str, lang: Lang) -> Option<String> {
    let mut cur = param;
    if cur.kind() == "comment" || cur.kind() == "," || cur.kind() == "(" || cur.kind() == ")" {
        return None;
    }
    let name_node = match lang {
        Lang::Ts | Lang::Tsx => match cur.kind() {
            "required_parameter" | "optional_parameter" => cur.child_by_field_name("pattern"),
            "assignment_pattern" => cur.child_by_field_name("left"),
            "rest_pattern" => cur.named_child(0),
            _ => Some(cur),
        },
        Lang::Rust => match cur.kind() {
            "self_parameter" => return None,
            "parameter" => cur.child_by_field_name("pattern"),
            _ => None,
        },
        Lang::Python => match cur.kind() {
            "identifier" => Some(cur),
            "typed_parameter" | "default_parameter" | "typed_default_parameter" => cur
                .child_by_field_name("name")
                .or_else(|| cur.named_child(0)),
            "list_splat_pattern" | "dictionary_splat_pattern" => cur.named_child(0),
            _ => None,
        },
        Lang::Go => {
            if cur.kind() == "parameter_declaration" {
                return cur
                    .child_by_field_name("name")
                    .map(|n| text_of(n, src).to_string());
            }
            None
        }
    };
    if let Some(n) = name_node {
        cur = n;
    }
    let raw = text_of(cur, src).trim();
    if raw.is_empty() || matches!(raw, "self" | "cls" | "&self" | "&mut self") {
        return None;
    }
    Some(raw.to_string())
}

fn params_from_list(params_node: Option<Node<'_>>, src: &str, lang: Lang) -> Vec<String> {
    let Some(list) = params_node else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut cursor = list.walk();
    if matches!(lang, Lang::Go) {
        for child in list.named_children(&mut cursor) {
            if child.kind() == "parameter_declaration" {
                let mut inner = child.walk();
                let mut names = Vec::new();
                for n in child.children_by_field_name("name", &mut inner) {
                    names.push(text_of(n, src).trim().to_string());
                }
                for nm in names {
                    if !nm.is_empty() {
                        out.push(nm);
                    }
                }
            }
        }
        return out;
    }
    for child in list.named_children(&mut cursor) {
        if let Some(name) = extract_param_name(child, src, lang) {
            out.push(name);
        }
    }
    out
}

fn has_rust_pub(node: Node<'_>, src: &str) -> bool {
    let mut cursor = node.walk();
    let ok = node
        .children(&mut cursor)
        .any(|c| c.kind() == "visibility_modifier" && text_of(c, src).trim() == "pub");
    ok
}

fn is_go_exported(name: &str) -> bool {
    name.chars().next().is_some_and(char::is_uppercase)
}

fn insert_fn(out: &mut BTreeMap<String, Vec<String>>, node: Node<'_>, src: &str, lang: Lang) {
    if let Some(name) = node.child_by_field_name("name") {
        let ps = params_from_list(node.child_by_field_name("parameters"), src, lang);
        out.insert(text_of(name, src).to_string(), ps);
    }
}

/// Extract exported/public declarations and AST parameter names across TS/JS/TSX/Rust/Python/Go.
pub fn extract_exports(path: &str, source: &str) -> BTreeMap<String, Vec<String>> {
    let (Some(lang), mut out) = (detect_lang(path), BTreeMap::new()) else {
        return BTreeMap::new();
    };
    let Some(tree) = parse(lang, source) else {
        return BTreeMap::new();
    };
    let root = tree.root_node();
    let mut cursor = root.walk();
    for node in root.named_children(&mut cursor) {
        match lang {
            Lang::Ts | Lang::Tsx if node.kind() == "export_statement" => {
                let Some(decl) = node.child_by_field_name("declaration") else {
                    continue;
                };
                match decl.kind() {
                    "function_declaration" | "generator_function_declaration" => {
                        insert_fn(&mut out, decl, source, lang)
                    }
                    "class_declaration"
                    | "interface_declaration"
                    | "type_alias_declaration"
                    | "enum_declaration" => {
                        if let Some(n) = decl.child_by_field_name("name") {
                            out.entry(text_of(n, source).to_string()).or_default();
                        }
                    }
                    "lexical_declaration" | "variable_declaration" => {
                        let mut vc = decl.walk();
                        for item in decl.named_children(&mut vc) {
                            if item.kind() != "variable_declarator" {
                                continue;
                            }
                            let Some(name) = item.child_by_field_name("name") else {
                                continue;
                            };
                            let ps = item
                                .child_by_field_name("value")
                                .filter(|v| {
                                    matches!(v.kind(), "arrow_function" | "function_expression")
                                })
                                .map(|v| match v.child_by_field_name("parameters") {
                                    Some(list) => params_from_list(Some(list), source, lang),
                                    None => v
                                        .child_by_field_name("parameter")
                                        .map(|p| vec![text_of(p, source).trim().to_string()])
                                        .unwrap_or_default(),
                                })
                                .unwrap_or_default();
                            out.insert(text_of(name, source).to_string(), ps);
                        }
                    }
                    _ => {}
                }
            }
            Lang::Rust if has_rust_pub(node, source) => match node.kind() {
                "function_item" => insert_fn(&mut out, node, source, lang),
                "struct_item" | "enum_item" | "trait_item" | "type_item" => {
                    if let Some(n) = node.child_by_field_name("name") {
                        out.entry(text_of(n, source).to_string()).or_default();
                    }
                }
                _ => {}
            },
            Lang::Python => {
                let target = if node.kind() == "decorated_definition" {
                    node.child_by_field_name("definition")
                } else {
                    Some(node)
                };
                if let Some(t) = target {
                    if let Some(name) = t
                        .child_by_field_name("name")
                        .filter(|n| !text_of(*n, source).starts_with('_'))
                    {
                        match t.kind() {
                            "function_definition" => insert_fn(&mut out, t, source, lang),
                            "class_definition" => {
                                out.entry(text_of(name, source).to_string()).or_default();
                            }
                            _ => {}
                        }
                    }
                }
            }
            Lang::Go if node.kind() == "function_declaration" => {
                if node
                    .child_by_field_name("name")
                    .is_some_and(|n| is_go_exported(text_of(n, source)))
                {
                    insert_fn(&mut out, node, source, lang);
                }
            }
            Lang::Go if node.kind() == "type_declaration" => {
                let mut tc = node.walk();
                for spec in node.named_children(&mut tc) {
                    if spec.kind() == "type_spec" {
                        if let Some(n) = spec
                            .child_by_field_name("name")
                            .filter(|n| is_go_exported(text_of(*n, source)))
                        {
                            out.entry(text_of(n, source).to_string()).or_default();
                        }
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn overlaps_lines(node: Node<'_>, lines: &BTreeSet<usize>) -> bool {
    (node.start_position().row + 1..=node.end_position().row + 1).any(|l| lines.contains(&l))
}

fn walk_guards(
    node: Node<'_>,
    src: &str,
    lines: Option<&BTreeSet<usize>>,
    out: &mut BTreeSet<String>,
) {
    if is_comment_or_string(node.kind()) || lines.is_some_and(|ls| !overlaps_lines(node, ls)) {
        return;
    }
    let hit = match node.kind() {
        "ternary_expression" | "if_statement" | "if_expression" => node
            .child_by_field_name("condition")
            .map(|c| text_of(c, src).trim().to_string()),
        "conditional_expression" => node
            .child_by_field_name("condition")
            .or_else(|| node.named_child(1))
            .map(|c| text_of(c, src).trim().to_string()),
        "throw_statement" | "raise_statement" => Some(text_of(node, src).trim().to_string()),
        "macro_invocation" if text_of(node, src).trim_start().starts_with("panic!") => {
            Some(text_of(node, src).trim().to_string())
        }
        _ => None,
    };
    if let Some(expr) = hit.filter(|e| !e.is_empty()) {
        out.insert(expr);
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        walk_guards(child, src, lines, out);
    }
}

/// Extract AST-verified behavioral guards (`if`, ternary conditions, `throw`/`raise`, `panic!`).
pub fn extract_behavioral_guards(
    path: &str,
    source: &str,
    lines: Option<&BTreeSet<usize>>,
) -> BTreeSet<String> {
    let (Some(lang), mut out) = (detect_lang(path), BTreeSet::new()) else {
        return BTreeSet::new();
    };
    let Some(tree) = parse(lang, source) else {
        return BTreeSet::new();
    };
    walk_guards(tree.root_node(), source, lines, &mut out);
    out
}

fn is_zero_literal(node: Node<'_>, src: &str) -> bool {
    matches!(
        node.kind(),
        "number" | "integer" | "integer_literal" | "int_literal"
    ) && text_of(node, src).trim() == "0"
}

fn enclosing_params(node: Node<'_>, src: &str) -> BTreeSet<String> {
    let mut cur = node.parent();
    while let Some(n) = cur {
        if matches!(
            n.kind(),
            "function_declaration"
                | "function_expression"
                | "arrow_function"
                | "method_definition"
                | "function_item"
                | "function_definition"
        ) {
            let lang = match n.kind() {
                "function_item" => Lang::Rust,
                "function_definition" => Lang::Python,
                _ => Lang::Ts,
            };
            let mut set: BTreeSet<String> =
                params_from_list(n.child_by_field_name("parameters"), src, lang)
                    .into_iter()
                    .collect();
            if let Some(p) = n.child_by_field_name("parameter") {
                set.insert(text_of(p, src).trim().to_string());
            }
            return set;
        }
        cur = n.parent();
    }
    BTreeSet::new()
}

fn is_pure_product_containing(
    node: Node<'_>,
    src: &str,
    var: &str,
    locals: &BTreeSet<String>,
) -> (bool, bool) {
    match node.kind() {
        "parenthesized_expression" => {
            let mut c = node.walk();
            let mut kids = node.named_children(&mut c);
            match (kids.next(), kids.next()) {
                (Some(inner), None) => is_pure_product_containing(inner, src, var, locals),
                _ => (false, false),
            }
        }
        "identifier" => {
            let name = text_of(node, src).trim();
            (locals.contains(name), name == var)
        }
        "number" | "integer" | "float" | "integer_literal" | "float_literal" | "int_literal" => {
            (true, false)
        }
        "binary_expression" | "binary_operator" => {
            if node
                .child_by_field_name("operator")
                .is_none_or(|op| text_of(op, src).trim() != "*")
            {
                return (false, false);
            }
            let (Some(l), Some(r)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) else {
                return (false, false);
            };
            let (l_ok, l_has) = is_pure_product_containing(l, src, var, locals);
            let (r_ok, r_has) = is_pure_product_containing(r, src, var, locals);
            (l_ok && r_ok, l_has || r_has)
        }
        _ => (false, false),
    }
}

fn ast_lte_zero_equivalent(op_node: Node<'_>, src: &str) -> bool {
    let Some(bin) = op_node.parent().filter(|b| b.kind() == "binary_expression") else {
        return false;
    };
    let (Some(left), Some(right)) = (
        bin.child_by_field_name("left"),
        bin.child_by_field_name("right"),
    ) else {
        return false;
    };
    if left.kind() != "identifier" || !is_zero_literal(right, src) {
        return false;
    }
    let var = text_of(left, src).trim();
    let locals = enclosing_params(bin, src);
    if !locals.contains(var) {
        return false;
    }
    let mut cond_node = bin;
    while let Some(p) = cond_node
        .parent()
        .filter(|p| p.kind() == "parenthesized_expression")
    {
        cond_node = p;
    }
    let Some(tern) = cond_node
        .parent()
        .filter(|t| t.kind() == "ternary_expression")
    else {
        return false;
    };
    let (Some(conseq), Some(alt)) = (
        tern.child_by_field_name("consequence"),
        tern.child_by_field_name("alternative"),
    ) else {
        return false;
    };
    is_zero_literal(conseq, src)
        && is_pure_product_containing(alt, src, var, &locals) == (true, true)
}

/// Shallow string-expression check (skips call arguments, subscripts, and object literals).
fn is_string_expr(node: Node<'_>, src: &str) -> bool {
    match node.kind() {
        k if STR_KINDS.contains(&k) => true,
        "parenthesized_expression" => node.named_child(0).is_some_and(|n| is_string_expr(n, src)),
        "binary_expression" | "binary_operator" => {
            node.child_by_field_name("operator")
                .is_some_and(|op| text_of(op, src).trim() == "+")
                && ["left", "right"].iter().any(|f| {
                    node.child_by_field_name(f)
                        .is_some_and(|n| is_string_expr(n, src))
                })
        }
        _ => false,
    }
}

const BIN_MUTS: &[(&str, &str, &str, &str)] = &[
    ("*", "+", "arith_mul_to_add", "* -> +"),
    ("+", "-", "arith_add_to_sub", "+ -> -"),
    ("-", "+", "arith_sub_to_add", "- -> +"),
    ("/", "*", "arith_div_to_mul", "/ -> *"),
    ("<=", "<", "rel_lte_to_lt", "<= -> <"),
    ("<", "<=", "rel_lt_to_lte", "< -> <="),
    (">=", ">", "rel_gte_to_gt", ">= -> >"),
    (">", ">=", "rel_gt_to_gte", "> -> >="),
    ("===", "!==", "rel_eq_to_neq", "=== -> !=="),
    ("!==", "===", "rel_neq_to_eq", "!== -> ==="),
    ("==", "!=", "rel_eq_to_neq", "== -> !="),
    ("!=", "==", "rel_neq_to_eq", "!= -> =="),
    ("&&", "||", "logic_and_to_or", "&& -> ||"),
    ("||", "&&", "logic_or_to_and", "|| -> &&"),
    ("and", "or", "logic_and_to_or", "and -> or"),
    ("or", "and", "logic_or_to_and", "or -> and"),
];
const EQ_REASON: &str = "AST equivalence (finite arithmetic domain): guard returns 0 for <= 0 and fallback is a pure parameter product containing the guarded parameter";

struct MutCtx<'a> {
    file: &'a str,
    src: &'a str,
    lines: &'a BTreeSet<usize>,
}

fn line_snippet(src: &str, line_no: usize) -> String {
    src.lines()
        .nth(line_no.saturating_sub(1))
        .unwrap_or("")
        .trim()
        .to_string()
}

fn patch_preview(src: &str, start: usize, end: usize, repl: &str) -> String {
    let mut patched = String::with_capacity(src.len() + repl.len());
    patched.push_str(&src[..start]);
    patched.push_str(repl);
    patched.push_str(&src[end..]);
    line_snippet(
        &patched,
        src[..start].bytes().filter(|&b| b == b'\n').count() + 1,
    )
}

fn push_mutant(
    out: &mut Vec<Mutant>,
    ctx: &MutCtx<'_>,
    node: (usize, usize, usize),
    replacement: &str,
    operator: &str,
    description: String,
    eq_reason: Option<&str>,
) {
    let (line, start_byte, end_byte) = node;
    out.push(Mutant {
        id: String::new(),
        file: ctx.file.to_string(),
        line,
        start_byte,
        end_byte,
        original: line_snippet(ctx.src, line),
        mutated: patch_preview(ctx.src, start_byte, end_byte, replacement),
        replacement: replacement.to_string(),
        operator: operator.to_string(),
        description,
        equivalent: eq_reason.is_some(),
        equivalence_reason: eq_reason.map(String::from),
    });
}

fn collect_ast_mutants(node: Node<'_>, ctx: &MutCtx<'_>, out: &mut Vec<Mutant>) {
    let kind = node.kind();
    if is_comment_or_string(kind) || !overlaps_lines(node, ctx.lines) {
        return;
    }
    let line = node.start_position().row + 1;
    let src = ctx.src;
    match kind {
        "binary_expression" | "binary_operator" | "boolean_operator" | "comparison_operator" => {
            let mut ops = Vec::new();
            if let Some(op) = node.child_by_field_name("operator") {
                ops.push(op);
            } else {
                let mut c = node.walk();
                ops.extend(node.children(&mut c).filter(|ch| {
                    BIN_MUTS
                        .iter()
                        .any(|(sym, _, _, _)| *sym == text_of(*ch, src).trim())
                }));
            }
            let has_str = ["left", "right"].iter().any(|f| {
                node.child_by_field_name(f)
                    .is_some_and(|n| is_string_expr(n, src))
            });
            for op in ops {
                let op_line = op.start_position().row + 1;
                let sym = text_of(op, src).trim();
                if !ctx.lines.contains(&op_line) || (sym == "+" && has_str) {
                    continue;
                }
                if let Some((_, repl, op_name, desc)) =
                    BIN_MUTS.iter().find(|(s, _, _, _)| *s == sym)
                {
                    let eq = (sym == "<=" && ast_lte_zero_equivalent(op, src)).then_some(EQ_REASON);
                    push_mutant(
                        out,
                        ctx,
                        (op_line, op.start_byte(), op.end_byte()),
                        repl,
                        op_name,
                        (*desc).into(),
                        eq,
                    );
                }
            }
        }
        "ternary_expression" if ctx.lines.contains(&line) => {
            if let (Some(cond), Some(conseq), Some(alt)) = (
                node.child_by_field_name("condition"),
                node.child_by_field_name("consequence"),
                node.child_by_field_name("alternative"),
            ) {
                let desc = format!("remove {} guard", text_of(cond, src).trim());
                push_mutant(
                    out,
                    ctx,
                    (line, node.start_byte(), node.end_byte()),
                    text_of(alt, src),
                    "remove_guard",
                    desc,
                    None,
                );
                if is_zero_literal(conseq, src) {
                    let cn = (
                        conseq.start_position().row + 1,
                        conseq.start_byte(),
                        conseq.end_byte(),
                    );
                    push_mutant(
                        out,
                        ctx,
                        cn,
                        "1",
                        "guard_return_zero_to_one",
                        "return 1 instead of 0 on guard branch".into(),
                        None,
                    );
                }
            }
        }
        "return_statement" | "return_expression" if ctx.lines.contains(&line) => {
            let mut c = node.walk();
            let first = node.named_children(&mut c).next();
            if let Some(expr) = first.filter(|e| is_zero_literal(*e, src)) {
                let en = (
                    expr.start_position().row + 1,
                    expr.start_byte(),
                    expr.end_byte(),
                );
                push_mutant(
                    out,
                    ctx,
                    en,
                    "1",
                    "return_zero_to_one",
                    "return 1 instead of 0".into(),
                    None,
                );
            }
        }
        "true" | "false" | "boolean_literal" if ctx.lines.contains(&line) => {
            let flip = match text_of(node, src) {
                "true" => Some(("false", "bool_true_to_false", "true -> false")),
                "false" => Some(("true", "bool_false_to_true", "false -> true")),
                "True" => Some(("False", "bool_true_to_false", "True -> False")),
                "False" => Some(("True", "bool_false_to_true", "False -> True")),
                _ => None,
            };
            if let Some((repl, op_name, desc)) = flip {
                push_mutant(
                    out,
                    ctx,
                    (line, node.start_byte(), node.end_byte()),
                    repl,
                    op_name,
                    desc.into(),
                    None,
                );
            }
        }
        _ => {}
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        collect_ast_mutants(child, ctx, out);
    }
}

/// Deterministically generate AST byte-span mutants on `lines`, skipping comments & string literals.
pub fn generate_ast_mutants(
    rel_file: &str,
    source: &str,
    lines: &BTreeSet<usize>,
    max_mutants: usize,
) -> Vec<Mutant> {
    if lines.is_empty() || max_mutants == 0 {
        return Vec::new();
    }
    let (Some(lang), mut raw) = (detect_lang(rel_file), Vec::new()) else {
        return Vec::new();
    };
    let Some(tree) = parse(lang, source) else {
        return Vec::new();
    };
    let ctx = MutCtx {
        file: rel_file,
        src: source,
        lines,
    };
    collect_ast_mutants(tree.root_node(), &ctx, &mut raw);
    raw.sort_by(|a, b| {
        (a.start_byte, a.end_byte, &a.operator).cmp(&(b.start_byte, b.end_byte, &b.operator))
    });
    let mut seen = BTreeSet::new();
    raw.retain(|m| seen.insert((m.start_byte, m.end_byte, m.replacement.clone())));
    raw.truncate(max_mutants);
    for (i, m) in raw.iter_mut().enumerate() {
        m.id = format!("m{}", i + 1);
    }
    raw
}

fn go_build_tag_reason(rel_path: &str, source: &str) -> &'static str {
    for line in source.lines() {
        let t = line.trim_start();
        if t.is_empty() {
            continue;
        }
        if t.starts_with("//go:build") || t.starts_with("// +build") {
            return "build_tag";
        }
        if !t.starts_with("//") && !t.starts_with("/*") {
            break;
        }
    }
    let stem = rel_path
        .rsplit('/')
        .next()
        .unwrap_or(rel_path)
        .strip_suffix(".go")
        .unwrap_or(rel_path);
    const SUFFIXES: &[&str] = &[
        "_windows",
        "_windows_test",
        "_darwin",
        "_darwin_test",
        "_linux_386",
        "_linux_arm",
        "_linux_arm64",
        "_aix",
        "_aix_test",
        "_js",
        "_js_test",
        "_plan9",
        "_plan9_test",
        "_solaris",
        "_solaris_test",
        "_openbsd",
        "_openbsd_test",
        "_freebsd",
        "_netbsd",
        "_dragonfly",
        "_amd64",
        "_arm64",
        "_386",
        "_other",
        "_dedupelabels",
        "_dedupelabels_test",
        "_slicelabels",
        "_slicelabels_test",
    ];
    if SUFFIXES.iter().any(|s| stem.ends_with(s)) {
        "build_tag"
    } else {
        "unindexed_source"
    }
}

fn unquote_str_lit(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"'))
            || (t.starts_with('\'') && t.ends_with('\''))
            || (t.starts_with('`') && t.ends_with('`')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn collect_ascii_words(source: &str, out: &mut BTreeSet<String>) {
    let mut cur = String::new();
    for c in source.chars() {
        if c.is_ascii_alphanumeric() || c == '_' || c == '$' {
            cur.push(c);
        } else if !cur.is_empty() {
            if cur.starts_with(|ch: char| ch.is_ascii_alphabetic() || ch == '_' || ch == '$') {
                out.insert(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
        }
    }
    if cur.starts_with(|ch: char| ch.is_ascii_alphabetic() || ch == '_' || ch == '$') {
        out.insert(cur);
    }
}

fn walk_go_skipped(
    node: Node<'_>,
    src: &str,
    pkg_name: &mut String,
    imports: &mut BTreeSet<String>,
    idents: &mut BTreeSet<String>,
    flags: &mut BTreeSet<String>,
) {
    match node.kind() {
        "package_clause" if pkg_name.is_empty() => {
            if let Some(id) = node.named_child(0) {
                *pkg_name = text_of(id, src).trim().to_string();
            }
        }
        "import_spec" => {
            if let Some(path) = node.child_by_field_name("path") {
                let imp = unquote_str_lit(text_of(path, src));
                if !imp.is_empty() {
                    if imp == "reflect" {
                        flags.insert("reflect".to_string());
                    } else if imp == "C" {
                        flags.insert("cgo".to_string());
                    }
                    imports.insert(imp);
                }
            }
            return;
        }
        "comment" => {
            if text_of(node, src).trim_start().starts_with("//go:generate") {
                flags.insert("go_generate".to_string());
            }
            return;
        }
        "identifier" | "field_identifier" | "type_identifier" | "package_identifier" => {
            let tok = text_of(node, src).trim();
            if !tok.is_empty() {
                idents.insert(tok.to_string());
            }
        }
        _ => {}
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_go_skipped(child, src, pkg_name, imports, idents, flags);
    }
}

/// What a Go file defines for its package. A method comes after its type, as in `Client.Do`.
fn go_definitions(root: Node<'_>, src: &str) -> Vec<String> {
    let mut found = BTreeSet::new();
    let mut open: Vec<Node<'_>> = vec![root];
    while let Some(node) = open.pop() {
        match node.kind() {
            "source_file" | "type_declaration" | "var_declaration" | "var_spec_list"
            | "const_declaration" => {
                open.extend(node.named_children(&mut node.walk()));
            }
            "method_declaration" => {
                let name = node.child_by_field_name("name");
                let receiver = node.child_by_field_name("receiver");
                let ty = receiver.and_then(|n| first_of_kind(n, "type_identifier"));
                if let (Some(ty), Some(name)) = (ty, name) {
                    found.insert(format!("{}.{}", text_of(ty, src), text_of(name, src)));
                }
            }
            "function_declaration" | "type_spec" | "type_alias" | "var_spec" | "const_spec" => {
                let mut cursor = node.walk();
                let names = node.children_by_field_name("name", &mut cursor);
                let names = names.filter(|n| n.kind() != ",");
                found.extend(names.map(|n| text_of(n, src).to_string()));
            }
            _ => {}
        }
    }
    found.into_iter().collect()
}

fn first_of_kind<'t>(node: Node<'t>, kind: &str) -> Option<Node<'t>> {
    if node.kind() == kind {
        return Some(node);
    }
    let children: Vec<Node<'t>> = node.children(&mut node.walk()).collect();
    children.into_iter().find_map(|n| first_of_kind(n, kind))
}

fn walk_ts_skipped(
    node: Node<'_>,
    src: &str,
    imports: &mut BTreeSet<String>,
    idents: &mut BTreeSet<String>,
    flags: &mut BTreeSet<String>,
) {
    match node.kind() {
        "import_statement" | "export_statement" => {
            if let Some(s) = node.child_by_field_name("source") {
                let imp = unquote_str_lit(text_of(s, src));
                if !imp.is_empty() {
                    imports.insert(imp);
                }
            }
        }
        "call_expression" => {
            if let Some(func) = node.child_by_field_name("function") {
                let fn_txt = text_of(func, src).trim();
                if fn_txt == "require" || func.kind() == "import" {
                    if let Some(args) = node.child_by_field_name("arguments") {
                        let mut ac = args.walk();
                        let first = args.named_children(&mut ac).next();
                        match first {
                            Some(arg) if matches!(arg.kind(), "string" | "template_string") => {
                                let raw = text_of(arg, src);
                                if raw.contains("${") {
                                    flags.insert("dynamic_import".to_string());
                                } else {
                                    let imp = unquote_str_lit(raw);
                                    if !imp.is_empty() {
                                        imports.insert(imp);
                                    }
                                }
                            }
                            _ => {
                                flags.insert("dynamic_import".to_string());
                            }
                        }
                    }
                }
            }
        }
        "identifier"
        | "property_identifier"
        | "type_identifier"
        | "shorthand_property_identifier"
        | "shorthand_property_identifier_pattern" => {
            let tok = text_of(node, src).trim();
            if !tok.is_empty() {
                idents.insert(tok.to_string());
            }
        }
        "comment" => return,
        _ => {}
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_ts_skipped(child, src, imports, idents, flags);
    }
}

fn walk_generic_idents(node: Node<'_>, src: &str, idents: &mut BTreeSet<String>) {
    if is_comment_or_string(node.kind()) {
        return;
    }
    if node.kind().contains("identifier") {
        let tok = text_of(node, src).trim();
        if !tok.is_empty() {
            idents.insert(tok.to_string());
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_generic_idents(child, src, idents);
    }
}

/// The language that an indexer reads, as skipped files name it.
pub(crate) fn indexed_language(indexer: &str) -> Option<&'static str> {
    match indexer {
        "scip-go" => Some("go"),
        "scip-typescript" => Some("typescript"),
        "scip-python" => Some("python"),
        "rust-analyzer" => Some("rust"),
        _ => None,
    }
}

/// Summarize an unindexed source file using Tree-sitter so query clearance can decide
/// whether it can refer to a queried symbol without missing `build_tag` or default imports.
pub fn summarize_skipped_file(rel_path: &str, source: &str) -> crate::model::SkippedFileRecord {
    let lang = detect_lang(rel_path);
    let language = match lang {
        Some(Lang::Go) => "go",
        Some(Lang::Ts) | Some(Lang::Tsx) => "typescript",
        Some(Lang::Python) => "python",
        Some(Lang::Rust) => "rust",
        None => "unknown",
    }
    .to_string();
    let reason = if matches!(lang, Some(Lang::Go)) {
        go_build_tag_reason(rel_path, source)
    } else {
        "unindexed_source"
    }
    .to_string();
    let mut pkg_name = String::new();
    let mut imports = BTreeSet::new();
    let mut idents = BTreeSet::new();
    let mut flags = BTreeSet::new();
    let mut defines = None;

    if let Some(l) = lang {
        if let Some(tree) = parse(l, source) {
            let root = tree.root_node();
            if root.has_error() {
                flags.insert("parse_error".to_string());
                collect_ascii_words(source, &mut idents);
            }
            match l {
                Lang::Go => {
                    walk_go_skipped(
                        root,
                        source,
                        &mut pkg_name,
                        &mut imports,
                        &mut idents,
                        &mut flags,
                    );
                    defines = (!root.has_error()).then(|| go_definitions(root, source));
                }
                Lang::Ts | Lang::Tsx => {
                    walk_ts_skipped(root, source, &mut imports, &mut idents, &mut flags);
                }
                Lang::Python | Lang::Rust => walk_generic_idents(root, source, &mut idents),
            }
        } else {
            flags.insert("parse_error".to_string());
            collect_ascii_words(source, &mut idents);
        }
    } else {
        collect_ascii_words(source, &mut idents);
    }
    if matches!(lang, Some(Lang::Go))
        && source
            .lines()
            .any(|l| l.trim_start().starts_with("//go:generate"))
    {
        flags.insert("go_generate".to_string());
    }

    crate::model::SkippedFileRecord {
        path: rel_path.to_string(),
        language,
        reason,
        package_name: pkg_name,
        imports: imports.into_iter().collect(),
        identifiers: idents.into_iter().collect(),
        flags: flags.into_iter().collect(),
        defines,
    }
}

/// Returns `true` for semantic/compiler directive comments that must affect AST hashes.
pub fn is_directive_comment(text: &str) -> bool {
    let t = text.trim_start();
    const DIRECTIVES: &[&str] = &[
        "//go:build",
        "// +build",
        "//go:embed",
        "//go:linkname",
        "//go:noinline",
        "//go:nosplit",
        "//go:wasmimport",
        "//go:wasmexport",
        "//go:generate",
        "/// <reference",
        "@ts-expect-error",
        "@ts-ignore",
        "@ts-nocheck",
        "# type: ignore",
    ];
    DIRECTIVES.iter().any(|d| t.contains(d))
}

fn is_comment_node(kind: &str) -> bool {
    matches!(kind, "comment" | "line_comment" | "block_comment")
}

fn hash_cst_node(node: Node<'_>, src: &str, hasher: &mut sha2::Sha256) {
    use sha2::Digest;
    let kind = node.kind();
    if is_comment_node(kind) {
        let txt = text_of(node, src).trim();
        if is_directive_comment(txt) {
            hasher.update(b"D:");
            hasher.update(txt.as_bytes());
            hasher.update(b"\0");
        }
        return;
    }
    let child_count = node.child_count();
    if child_count == 0 {
        let txt = text_of(node, src).trim();
        if !txt.is_empty() {
            hasher.update(b"L:");
            hasher.update(kind.as_bytes());
            hasher.update(b":");
            hasher.update(txt.as_bytes());
            hasher.update(b"\0");
        }
        return;
    }
    hasher.update(b"N:");
    hasher.update(kind.as_bytes());
    hasher.update(b"\0");
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        hash_cst_node(child, src, hasher);
    }
    hasher.update(b"E\0");
}

fn hash_node_sha256(node: Node<'_>, src: &str) -> String {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hash_cst_node(node, src, &mut hasher);
    hex::encode(hasher.finalize())
}

/// Comment-stripped, whitespace-normalized Tree-sitter CST hash preserving compiler directives.
/// Returns `None` on unknown language or syntax error so callers fall back conservatively.
pub fn file_ast_hash(rel_path: &str, source: &str) -> Option<String> {
    let lang = detect_lang(rel_path)?;
    let tree = parse(lang, source)?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    Some(hash_node_sha256(root, source))
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeclAstMeta {
    pub ast_hash: String,
    pub access_modifier: String,
}

fn is_decl_node_kind(kind: &str, lang: Lang) -> bool {
    match lang {
        Lang::Ts | Lang::Tsx => matches!(
            kind,
            "function_declaration"
                | "generator_function_declaration"
                | "method_definition"
                | "method_signature"
                | "property_signature"
                | "public_field_definition"
                | "field_definition"
                | "class_declaration"
                | "interface_declaration"
                | "type_alias_declaration"
                | "enum_declaration"
                | "variable_declarator"
                | "lexical_declaration"
        ),
        Lang::Go => matches!(
            kind,
            "function_declaration"
                | "method_declaration"
                | "type_spec"
                | "const_spec"
                | "var_spec"
                | "field_declaration"
                | "method_elem"
        ),
        Lang::Rust => matches!(
            kind,
            "function_item"
                | "struct_item"
                | "enum_item"
                | "trait_item"
                | "type_item"
                | "const_item"
                | "static_item"
                | "impl_item"
        ),
        Lang::Python => matches!(kind, "function_definition" | "class_definition"),
    }
}

fn extract_access_modifier(node: Node<'_>, src: &str, lang: Lang) -> String {
    match lang {
        Lang::Ts | Lang::Tsx => {
            let mut mods = BTreeSet::new();
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                match child.kind() {
                    "accessibility_modifier" | "override_modifier" => {
                        let t = text_of(child, src).trim();
                        if !t.is_empty() {
                            mods.insert(t.to_string());
                        }
                    }
                    "readonly" | "abstract" | "static" => {
                        mods.insert(child.kind().to_string());
                    }
                    _ => {}
                }
            }
            if let Some(name) = node.child_by_field_name("name") {
                if name.kind() == "private_property_identifier"
                    || text_of(name, src).starts_with('#')
                {
                    mods.insert("private".to_string());
                }
            }
            if node
                .parent()
                .is_some_and(|p| p.kind() == "export_statement")
            {
                mods.insert("export".to_string());
            }
            if matches!(
                node.kind(),
                "method_definition"
                    | "method_signature"
                    | "property_signature"
                    | "public_field_definition"
                    | "field_definition"
            ) && !mods.contains("private")
                && !mods.contains("protected")
                && !mods.contains("public")
            {
                mods.insert("public".to_string());
            }
            mods.into_iter().collect::<Vec<_>>().join(" ")
        }
        Lang::Rust => {
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if child.kind() == "visibility_modifier" {
                    return text_of(child, src).trim().to_string();
                }
            }
            "private".to_string()
        }
        Lang::Go => {
            if let Some(name) = node.child_by_field_name("name") {
                if is_go_exported(text_of(name, src).trim()) {
                    "exported".to_string()
                } else {
                    "unexported".to_string()
                }
            } else {
                String::new()
            }
        }
        Lang::Python => {
            if let Some(name) = node.child_by_field_name("name") {
                let n = text_of(name, src).trim();
                if n.starts_with("__") && !n.ends_with("__") {
                    "private".to_string()
                } else if n.starts_with('_') {
                    "protected".to_string()
                } else {
                    "public".to_string()
                }
            } else {
                String::new()
            }
        }
    }
}

fn find_enclosing_decl<'a>(root: Node<'a>, line_0: usize, lang: Lang) -> Option<Node<'a>> {
    let mut best: Option<Node<'a>> = None;
    let mut cur = root;
    loop {
        if is_decl_node_kind(cur.kind(), lang) {
            best = Some(cur);
        }
        let mut cursor = cur.walk();
        let next = cur
            .named_children(&mut cursor)
            .find(|c| c.start_position().row <= line_0 && line_0 <= c.end_position().row);
        match next {
            Some(c) if c.id() != cur.id() => cur = c,
            _ => break,
        }
    }
    if matches!(lang, Lang::Go) {
        if let Some(decl) = best {
            if decl.kind() == "const_spec" {
                if let Some(parent) = decl.parent() {
                    if parent.kind() == "const_declaration" {
                        return Some(parent);
                    }
                }
            }
        }
    }
    best
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TsInterfaceExtends {
    pub iface_line: i32,
    pub iface_col_u8: i32,
    pub iface_col_u16: i32,
    pub bases: Vec<(i32, i32, i32)>,
}

#[derive(Debug, Clone, Default)]
pub struct FileAstMeta {
    pub file_hash: Option<String>,
    pub decls: BTreeMap<i32, DeclAstMeta>,
    pub ts_extends: Vec<TsInterfaceExtends>,
}

fn utf8_byte_col_to_utf16(line: &str, byte_col: usize) -> i32 {
    let clamped = byte_col.min(line.len());
    let mut end = clamped;
    while end > 0 && !line.is_char_boundary(end) {
        end -= 1;
    }
    line[..end].encode_utf16().count() as i32
}

fn pos_u8_u16(node: Node<'_>, line_starts: &[usize], src: &str) -> (i32, i32, i32) {
    let p = node.start_position();
    let row = p.row;
    let byte_col = p.column;
    let line_start = line_starts.get(row).copied().unwrap_or(0);
    let line_end = src[line_start..]
        .find('\n')
        .map_or(src.len(), |off| line_start + off);
    let line_str = &src[line_start..line_end];
    let col_u16 = utf8_byte_col_to_utf16(line_str, byte_col);
    (row as i32, byte_col as i32, col_u16)
}

fn unwrap_ts_extends_type_ident<'a>(node: Node<'a>) -> Option<Node<'a>> {
    match node.kind() {
        "type_identifier" => Some(node),
        "generic_type" | "nested_type_identifier" => node
            .child_by_field_name("name")
            .and_then(unwrap_ts_extends_type_ident),
        _ => None,
    }
}

fn collect_ts_interface_extends(
    node: Node<'_>,
    line_starts: &[usize],
    src: &str,
    out: &mut Vec<TsInterfaceExtends>,
) {
    if node.kind() == "interface_declaration" {
        if let Some(name_node) = node.child_by_field_name("name") {
            let mut bases = Vec::new();
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if child.kind() == "extends_type_clause" {
                    let mut ec = child.walk();
                    for ty in child.children_by_field_name("type", &mut ec) {
                        if let Some(ident) = unwrap_ts_extends_type_ident(ty) {
                            bases.push(pos_u8_u16(ident, line_starts, src));
                        }
                    }
                }
            }
            if !bases.is_empty() {
                let (iface_line, iface_col_u8, iface_col_u16) =
                    pos_u8_u16(name_node, line_starts, src);
                out.push(TsInterfaceExtends {
                    iface_line,
                    iface_col_u8,
                    iface_col_u16,
                    bases,
                });
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        collect_ts_interface_extends(child, line_starts, src, out);
    }
}

/// Parse `source` once with Tree-sitter, returning the whole-file directive-preserving AST hash,
/// per-line declaration AST hashes/access modifiers, and TypeScript `interface extends` clauses.
pub fn file_and_decl_ast_meta(rel_path: &str, source: &str, def_lines_0: &[i32]) -> FileAstMeta {
    let Some(lang) = detect_lang(rel_path) else {
        return FileAstMeta::default();
    };
    let Some(tree) = parse(lang, source) else {
        return FileAstMeta::default();
    };
    let root = tree.root_node();
    if root.has_error() {
        return FileAstMeta::default();
    }
    let file_hash = Some(hash_node_sha256(root, source));
    let mut decls = BTreeMap::new();
    for &ln in def_lines_0 {
        if ln < 0 || decls.contains_key(&ln) {
            continue;
        }
        let Some(decl) = find_enclosing_decl(root, ln as usize, lang) else {
            continue;
        };
        let mut hash_target = decl;
        if matches!(lang, Lang::Go) && decl.kind() == "const_declaration" {
            // Hash entire const_declaration when iota is present so shifts invalidate siblings.
            if !text_of(decl, source).contains("iota") {
                if let Some(spec) = decl.named_children(&mut decl.walk()).find(|c| {
                    c.start_position().row <= ln as usize && ln as usize <= c.end_position().row
                }) {
                    hash_target = spec;
                }
            }
        }
        let ast_hash = hash_node_sha256(hash_target, source);
        let access_modifier = extract_access_modifier(decl, source, lang);
        decls.insert(
            ln,
            DeclAstMeta {
                ast_hash,
                access_modifier,
            },
        );
    }
    let mut ts_extends = Vec::new();
    if matches!(lang, Lang::Ts | Lang::Tsx) {
        let mut line_starts = vec![0usize];
        for (idx, b) in source.bytes().enumerate() {
            if b == b'\n' {
                line_starts.push(idx + 1);
            }
        }
        collect_ts_interface_extends(root, &line_starts, source, &mut ts_extends);
    }
    FileAstMeta {
        file_hash,
        decls,
        ts_extends,
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_skipped_go_file_lists_what_it_defines() {
        let code = r#"package log

import "os"

var A, B = os.Args, New()

var (
	C int
)

const (
	D = 1
	E
)

type (
	File struct{ Name string }
	Copy = File
)

func (f *File) Close() { var inner int; _ = inner }

func (List[T]) Len() int { return 0 }

func Open[T any](t T) {}
"#;
        let defines = |path: &str, code: &str| summarize_skipped_file(path, code).defines;
        let names = [
            "A",
            "B",
            "C",
            "Copy",
            "D",
            "E",
            "File",
            "File.Close",
            "List.Len",
            "Open",
        ];
        assert_eq!(defines("a.go", code).unwrap(), names);
        assert_eq!(defines("a.go", "package log\n"), Some(Vec::new()));
        assert_eq!(defines("a.go", "package log\nfunc (\n"), None);
        assert_eq!(defines("a.ts", "export const a = 1;"), None);
    }
}
