//! How a Go file uses a name, read from its text. A map only says where a name is used.

use crate::go_signature::Function;
use crate::model::{NamedUse, Place};
use crate::syntax::go_tree;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use tree_sitter::{Node, Point, Tree};

/// A Go file without syntax errors.
pub(crate) struct Source {
    text: String,
    tree: Tree,
}

/// A place where a function is called.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Call {
    /// How many arguments it gets. None for `f(g())`, where `g` can give several.
    pub arguments: Option<usize>,
    /// Whether the last argument is a list, as in `f(all...)`.
    pub spread: bool,
    pub result: ResultOf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ResultOf {
    /// `f()` on its own, or after `go` or `defer`.
    Dropped,
    /// The only argument of another call, which then gets everything that `f` gives.
    Passed,
    Used,
}

impl Source {
    pub fn read(text: String) -> Option<Self> {
        let tree = go_tree(&text)?;
        Some(Self { text, tree })
    }

    fn text_of(&self, node: Node<'_>) -> &str {
        &self.text[node.byte_range()]
    }

    /// The call of `name` at this place, both counted from 0, the column in bytes. None if the
    /// name isn't there or isn't being called.
    pub fn call(&self, name: &str, line: usize, column: usize) -> Option<Call> {
        let at = Point::new(line, column);
        let root = self.tree.root_node();
        let node = root.named_descendant_for_point_range(at, at)?;
        if node.start_position() != at || self.text_of(node) != name {
            return None;
        }
        let mut function = node;
        let mut above = node.parent()?;
        if above.kind() == "selector_expression" && above.child_by_field_name("field") == Some(node)
        {
            function = above;
            above = above.parent()?;
        }
        if above.child_by_field_name("function") != Some(function) {
            return None;
        }
        let arguments = arguments(above)?;
        let several =
            matches!(arguments.as_slice(), [only] if bare(*only).kind() == "call_expression");
        let mut call = above;
        while let Some(outer) = call
            .parent()
            .filter(|n| n.kind() == "parenthesized_expression")
        {
            call = outer;
        }
        let around = call.parent()?;
        Some(Call {
            arguments: (!several).then_some(arguments.len()),
            spread: arguments
                .last()
                .is_some_and(|n| n.kind() == "variadic_argument"),
            result: match around.kind() {
                "expression_statement" | "go_statement" | "defer_statement" => ResultOf::Dropped,
                "argument_list"
                    if around
                        .parent()
                        .and_then(arguments_of)
                        .is_some_and(|n| n == 1) =>
                {
                    ResultOf::Passed
                }
                _ => ResultOf::Used,
            },
        })
    }

    /// Every name that may stand for a field or a method here: after a dot, before a colon, or as a
    /// new method. `log.Name` is left out if `log` is a package. `variables` are the names that the
    /// rest of the project gives to variables, which can hide a package.
    pub fn members(&self, variables: &BTreeSet<String>) -> BTreeSet<&str> {
        self.members_at(variables).into_keys().collect()
    }

    /// As [`Source::members`], each with a line that has it, counted from 1.
    pub fn members_at(&self, variables: &BTreeSet<String>) -> BTreeMap<&str, usize> {
        let mut packages = BTreeSet::new();
        let mut other = BTreeSet::new();
        let mut found = Vec::new();
        let mut open = vec![self.tree.root_node()];
        while let Some(node) = open.pop() {
            open.extend(node.children(&mut node.walk()));
            let above = node.parent();
            let is = |kind: &str| above.is_some_and(|n| n.kind() == kind);
            match node.kind() {
                "import_spec" => {
                    let name = node.child_by_field_name("name").map(|n| self.text_of(n));
                    let path = node.child_by_field_name("path").map(|n| self.text_of(n));
                    let path = path.unwrap_or("").trim_matches(['"', '`']);
                    let last = path.rsplit_once('/').map_or(path, |(_, last)| last);
                    packages.insert(name.unwrap_or(last));
                }
                "field_identifier" if is("selector_expression") => {
                    let of = above.and_then(|n| n.child_by_field_name("operand"));
                    let of = of.filter(|n| n.kind() == "identifier");
                    found.push((of.map(|n| self.text_of(n)), node));
                }
                // Not the names of the fields in a new type.
                "field_identifier" if !is("field_declaration") => {
                    found.push((None, node));
                }
                "identifier" if is("literal_element") => {
                    found.push((None, node));
                    other.insert(self.text_of(node));
                }
                "identifier" if !is("selector_expression") => {
                    other.insert(self.text_of(node));
                }
                _ => {}
            }
        }
        packages.retain(|name| !other.contains(name) && !variables.contains(*name));
        let of_value = |of: &Option<&str>| of.is_none_or(|name| !packages.contains(name));
        let found = found.into_iter().filter(|(of, _)| of_value(of));
        found
            .map(|(_, node)| (self.text_of(node), node.start_position().row + 1))
            .collect()
    }

    /// The variables, constants and functions that every file of the package can use.
    pub fn globals(&self) -> BTreeSet<String> {
        let mut found = BTreeSet::new();
        let mut open: Vec<Node<'_>> = Vec::new();
        let root = self.tree.root_node();
        open.extend(root.children(&mut root.walk()));
        while let Some(node) = open.pop() {
            match node.kind() {
                "var_declaration" | "var_spec_list" | "const_declaration" => {
                    open.extend(node.children(&mut node.walk()));
                }
                "var_spec" | "const_spec" | "function_declaration" => {
                    let mut cursor = node.walk();
                    let names = node.children_by_field_name("name", &mut cursor);
                    found.extend(names.map(|n| self.text_of(n).to_string()));
                }
                _ => {}
            }
        }
        found
    }

    /// Every use of `package.Name` for these packages, which are given by path, each with the name
    /// that code gives it. None if the file takes in all names of one, so that no prefix shows them.
    pub fn named(
        &self,
        file: &str,
        packages: &BTreeMap<String, String>,
        variables: &BTreeSet<String>,
    ) -> Option<Vec<NamedUse>> {
        let mut imported: BTreeMap<&str, &str> = BTreeMap::new();
        let mut other = BTreeSet::new();
        let mut prefixed = Vec::new();
        let mut found = Vec::new();
        let place = |node: Node<'_>| Place {
            file: file.to_string(),
            line: node.start_position().row + 1,
        };
        let mut open = vec![self.tree.root_node()];
        while let Some(node) = open.pop() {
            open.extend(node.children(&mut node.walk()));
            let above = node.parent().map_or("", |n| n.kind());
            let field = |name: &str| node.child_by_field_name(name);
            match node.kind() {
                "import_spec" => {
                    let path = field("path").map_or("", |n| self.text_of(n));
                    let Some((path, name)) = packages.get_key_value(path.trim_matches(['"', '`']))
                    else {
                        continue;
                    };
                    let name = field("name").map_or(name.as_str(), |n| self.text_of(n));
                    if name == "." {
                        return None;
                    }
                    imported.insert(name, path);
                    found.push(NamedUse {
                        package: path.clone(),
                        name: String::new(),
                        sure: true,
                        call: None,
                        at: place(node),
                    });
                }
                "selector_expression" => {
                    let of = field("operand").filter(|n| n.kind() == "identifier");
                    prefixed.extend(of.zip(field("field")));
                }
                "qualified_type" => prefixed.extend(field("package").zip(field("name"))),
                "identifier" if above != "selector_expression" => {
                    other.insert(self.text_of(node));
                }
                _ => {}
            }
        }
        for (of, name) in prefixed {
            let prefix = self.text_of(of);
            let Some(path) = imported.get(prefix) else {
                continue;
            };
            let at = name.start_position();
            let text = self.text_of(name);
            found.push(NamedUse {
                package: (*path).to_string(),
                name: text.to_string(),
                sure: !other.contains(prefix) && !variables.contains(prefix),
                call: self.call(text, at.row, at.column),
                at: place(name),
            });
        }
        Some(found)
    }
}

/// Whether a call of `old` still compiles now that the function is `new`. None if there is no
/// telling. What a type is called is taken for what it is: the caller knows about changed types.
pub(crate) fn still_compiles(old: &Function<'_>, new: &Function<'_>, call: &Call) -> Option<bool> {
    // It compiled before, so without a parameter for any number of arguments, the old function
    // says how many there are.
    let count = match old.any_number_of() {
        None => Some(old.takes.len()),
        Some(_) => call.arguments,
    };
    let any_number = new.any_number_of().is_some();
    let least = new.takes.len() - usize::from(any_number);
    let fits = match count {
        Some(count) if call.spread => any_number && count == new.takes.len(),
        Some(count) if any_number => count >= least,
        Some(count) => count == least,
        None => true,
    };
    let has_result = match call.result {
        ResultOf::Dropped => true,
        ResultOf::Passed => !new.gives.is_empty(),
        ResultOf::Used => old.gives.len() == new.gives.len(),
    };
    if !fits || !has_result {
        return Some(false);
    }
    let same_arguments = old.generics == new.generics && old.takes == new.takes;
    let simple = old.generics.is_empty() && new.generics.is_empty() && !call.spread;
    let takes_them = |count| (0..count).all(|at| old.takes_at(at) == new.takes_at(at));
    let fine = same_arguments || (simple && count.is_some_and(takes_them));
    (fine && (old.gives == new.gives || call.result == ResultOf::Dropped)).then_some(true)
}

/// The node inside any brackets around it.
fn bare(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        match node.named_child(0) {
            Some(inner) => node = inner,
            None => break,
        }
    }
    node
}

fn arguments(call: Node<'_>) -> Option<Vec<Node<'_>>> {
    let list = call.child_by_field_name("arguments")?;
    let mut cursor = list.walk();
    let all = list.named_children(&mut cursor);
    Some(all.filter(|n| n.kind() != "comment").collect())
}

fn arguments_of(call: Node<'_>) -> Option<usize> {
    arguments(call).map(|all| all.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ResultOf::{Dropped, Passed, Used};

    fn source(body: &str) -> Source {
        Source::read(format!("package app\n\n{body}\n")).unwrap()
    }

    fn call(statement: &str) -> Option<Call> {
        let source = source(&format!("func app() {{\n{statement}\n}}"));
        let column = statement.find("New").unwrap();
        source.call("New", 3, column)
    }

    #[test]
    fn it_reads_how_a_function_is_called() {
        for (statement, arguments, spread, result) in [
            ("log.New()", Some(0), false, Dropped),
            ("New(a, b)", Some(2), false, Dropped),
            (
                "go log.New(a, /* why */ func() { f(1, 2) })",
                Some(2),
                false,
                Dropped,
            ),
            ("defer (x.y.New(a...))", Some(1), true, Dropped),
            ("log.New(a, b...)", Some(2), true, Dropped),
            ("log.New(read())", None, false, Dropped),
            ("log.New((read()))", None, false, Dropped),
            ("log.New(1, read())", Some(2), false, Dropped),
            ("x := log.New()", Some(0), false, Used),
            ("a, b = log.New()", Some(0), false, Used),
            ("return log.New()", Some(0), false, Used),
            ("log.New().Info()", Some(0), false, Used),
            ("if err := log.New(); err != nil {}", Some(0), false, Used),
            ("for log.New() {}", Some(0), false, Used),
            ("f(log.New())", Some(0), false, Passed),
            ("f((log.New()))", Some(0), false, Passed),
            ("f(log.New(), 1)", Some(0), false, Used),
        ] {
            let expected = Call {
                arguments,
                spread,
                result,
            };
            assert_eq!(call(statement), Some(expected), "{statement}");
        }
        for statement in [
            "log.New[int](1)",
            "f(log.New)",
            "x := New",
            "log.New.Name()",
            "(log.New)()",
            "var x New",
            "New{}.A()",
        ] {
            assert_eq!(call(statement), None, "{statement}");
        }
    }

    #[test]
    fn it_knows_which_calls_still_compile() {
        let check = |old: &str, new: &str, statement: &str| {
            let read = |text: &str| format!("func New{text}");
            let (old, new) = (read(old), read(new));
            let (old, new) = (Function::read(&old).unwrap(), Function::read(&new).unwrap());
            still_compiles(&old, &new, &call(statement).unwrap())
        };
        for (old, new, statement, expected) in [
            // One more, one less, or an optional one.
            ("(a int)", "(a int, b int)", "New(1)", Some(false)),
            ("(a int)", "(a int, b int)", "New(f())", Some(false)),
            ("(a, b int)", "(a int)", "New(1, 2)", Some(false)),
            ("(a int)", "(a int, b ...T)", "New(1)", Some(true)),
            ("(a int)", "(a int, b ...T)", "New(f())", Some(true)),
            ("()", "(b ...T)", "New()", Some(true)),
            ("(a int, b ...T)", "(a int)", "New(1)", Some(true)),
            ("(a int, b ...T)", "(a int)", "New(1, 2)", Some(false)),
            ("(a int, b ...T)", "(a int)", "New(1, b...)", Some(false)),
            ("(a int, b ...T)", "(a int)", "New(f())", None),
            (
                "(a int, b ...T)",
                "(a int, c U, b ...T)",
                "New(1)",
                Some(false),
            ),
            ("(a int, b ...T)", "(a int, c U, b ...T)", "New(1, 2)", None),
            (
                "(a int, b ...T)",
                "(a int, c U, b ...T)",
                "New(1, b...)",
                Some(false),
            ),
            (
                "(a int, b ...T)",
                "(a int, c T, b ...T)",
                "New(1, 2)",
                Some(true),
            ),
            // Another type.
            ("(a int)", "(a int64)", "New(1)", None),
            ("(a int)", "(a ...int)", "New(1)", Some(true)),
            ("(a ...int)", "(a []int)", "New(1)", None),
            ("(a ...int)", "(a []int)", "New(a...)", Some(false)),
            ("(a ...int)", "(a ...any)", "New(a...)", None),
            ("(a ...int)", "(b ...int)", "New(a...)", Some(true)),
            // What it gives.
            ("() int", "() (int, error)", "x := New()", Some(false)),
            ("() int", "() (int, error)", "New()", Some(true)),
            ("() int", "() (int, error)", "f(New())", None),
            ("() int", "()", "f(New())", Some(false)),
            ("() int", "() string", "x := New()", None),
            ("() int", "() string", "New()", Some(true)),
            ("()", "() error", "New()", Some(true)),
            // The compiler works out `T` from the arguments.
            ("[T any](a T)", "[T any](a T, b ...T)", "New(1)", None),
            ("[T any](a T)", "[T any](a T, b T)", "New(1)", Some(false)),
            ("[T any](a T)", "[T comparable](a T)", "New(1)", None),
            ("[T any](a T)", "(a T)", "New(1)", None),
            ("(a int)", "[T any](a int, b ...T)", "New(1)", None),
            (
                "[T any](a T) int",
                "[T any](b T) error",
                "New(1)",
                Some(true),
            ),
        ] {
            assert_eq!(
                check(old, new, statement),
                expected,
                "{old} {new} {statement}"
            );
        }
    }

    #[test]
    fn it_only_answers_for_the_name_at_that_place() {
        let source = source("func app() { log.New(1) }");
        assert!(source.call("New", 2, 17).is_some());
        for (name, line, column) in [
            ("New", 2, 18),
            ("New", 2, 13),
            ("Old", 2, 17),
            ("New", 9, 17),
        ] {
            assert_eq!(source.call(name, line, column), None);
        }
        // Something that `New` holds is called, not `New`.
        assert_eq!(
            self::source("func app() { New.Run(1) }").call("New", 2, 13),
            None
        );
        assert!(Source::read("package app\nfunc app( {".into()).is_none());
    }

    #[test]
    fn it_finds_the_names_that_may_be_fields_or_methods() {
        let members = |body: &str, variables: &[&str]| -> Vec<String> {
            let variables = variables.iter().map(|v| v.to_string()).collect();
            let source = source(body);
            let found = source.members(&variables);
            found.into_iter().map(String::from).collect()
        };
        let imports = "import (\n\"example.org/log\"\nother \"example.org/x\"\n)\n";
        let with = |body: &str| format!("{imports}{body}");
        let body = with("var a = log.New(other.Old, x.Third, log.New().Last)\nvar Name = 1");
        assert_eq!(members(&body, &[]), ["Last", "Third"]);
        assert_eq!(members(&body, &["log"]), ["Last", "New", "Third"]);
        // `log` is a parameter here.
        let body = with("func f(log T) { log.New() }");
        assert_eq!(members(&body, &[]), ["New"]);
        let body =
            "type T struct { A int }\nfunc (t T) B() {}\nvar x = T{C: D}\ntype I interface { E() }";
        assert_eq!(members(body, &[]), ["B", "C", "D", "E"]);
        assert_eq!(
            members("func f(a T) { a.Text.Name = b.Other }", &[]),
            ["Name", "Other", "Text"]
        );
    }

    #[test]
    fn it_finds_what_a_file_uses_of_a_package() {
        let packages = BTreeMap::from([
            ("ex.org/log/v2".to_string(), "log".to_string()),
            ("ex.org/other".to_string(), "other".to_string()),
        ]);
        let read = |imports: &str, body: &str, variables: &[&str]| {
            let source = Source::read(format!("package app\n\nimport ({imports})\n\n{body}\n"));
            let variables = variables.iter().map(|v| v.to_string()).collect();
            let found = source.unwrap().named("a.go", &packages, &variables)?;
            Some(
                found
                    .iter()
                    .map(|u| {
                        let arguments = u.call.as_ref().and_then(|c| c.arguments);
                        assert_eq!(u.at.file, "a.go");
                        format!(
                            "{}.{} {} {:?} {}",
                            u.package, u.name, u.sure, arguments, u.at.line
                        )
                    })
                    .collect::<BTreeSet<_>>(),
            )
        };
        let set = |lines: &[&str]| Some(lines.iter().map(|l| l.to_string()).collect());
        let body = "var a log.Box\nfunc f() { log.New(1); b.log.Old(); fmt.Print() }";
        let import = "ex.org/log/v2. true None 3";
        assert_eq!(
            read("\"ex.org/log/v2\"; \"fmt\"", body, &[]),
            set(&[
                import,
                "ex.org/log/v2.Box true None 5",
                "ex.org/log/v2.New true Some(1) 6"
            ])
        );
        // The file gives the package another name.
        assert_eq!(
            read("l `ex.org/log/v2`", "func f() { l.New(1); log.Old() }", &[]),
            set(&[import, "ex.org/log/v2.New true Some(1) 5"])
        );
        // Something else has the package's name too, here or in another file.
        let unsure = set(&[import, "ex.org/log/v2.New false Some(1) 5"]);
        let body = "func f(log T) { log.New(1) }";
        assert_eq!(read("\"ex.org/log/v2\"", body, &[]), unsure);
        let body = "func f() { log.New(1) }";
        assert_eq!(read("\"ex.org/log/v2\"", body, &["log"]), unsure);
        assert_eq!(read(". \"ex.org/log/v2\"", body, &[]), None);
        assert_eq!(read("\"fmt\"", body, &[]), set(&[]));
    }

    #[test]
    fn it_finds_the_names_that_a_whole_package_shares() {
        let source = source(
            "var a, b = 1, 2\nvar (\n\tc int\n)\nconst (\n\td = 1\n)\n\
             func e(f int) { var g int }\nfunc (h T) i() {}\ntype j int",
        );
        let expected = ["a", "b", "c", "d", "e"].map(String::from);
        assert_eq!(source.globals(), BTreeSet::from(expected));
    }

    #[test]
    fn members_come_with_a_line() {
        let source = source("func f() {\n\ta.b.Run()\n\tx.Stop()\n}");
        let found = source.members_at(&BTreeSet::new());
        assert_eq!(found.get("Run"), Some(&4), "{found:?}");
        assert_eq!(
            source.members(&BTreeSet::new()),
            found.into_keys().collect()
        );
    }
}
