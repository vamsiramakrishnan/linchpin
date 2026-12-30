//! Which projects break when they move to the version of a library in a view.

use linchpin::auth::AuthorizedScope;
use linchpin::breaks::breaks;
use linchpin::model::{symbol_join_key, Batch, Between, Edge, SkippedFileRecord, SymbolMeta};
use linchpin::store::{SQLiteStore, Store};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const OLD: &str = "1111111111111111111111111111111111111111";
const NEW: &str = "2222222222222222222222222222222222222222";
const APP: &str = "3333333333333333333333333333333333333333";
const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

const FUNC: i32 = 17;
const METHOD: i32 = 26;
const INTERFACE_METHOD: i32 = 67;
const INTERFACE: i32 = 21;
const STRUCT: i32 = 49;
const TYPE: i32 = 54;
const ALIAS: i32 = 55;

/// A name in the library, such as `log`/New(). in version v1.
fn go(version: &str, name: &str) -> String {
    let (package, rest) = name.split_once('/').unwrap();
    format!("scip:scip-go gomod example.org/lib {version} `example.org/lib/{package}`/{rest}")
}

fn ts(version: &str, name: &str) -> String {
    format!("scip:scip-typescript npm @demo/lib {version} `index.ts`/{name}")
}

fn proof(path: &str, line: usize, roles: i32) -> Value {
    json!({
        "path": path, "range": [line, 0, line, 3], "language": "go",
        "position_encoding": 1, "roles": roles, "indexer": "scip-go", "version": "0.2.10",
    })
}

#[derive(Default)]
struct Code {
    batch: Batch,
    lines: usize,
    /// Where the next definitions are, such as `log/`. Empty for the top of the repository.
    folder: &'static str,
}

impl Code {
    fn within(folder: &'static str) -> Self {
        Self {
            folder,
            ..Self::default()
        }
    }

    fn define(mut self, symbol: &str, kind: i32, signature: &str) -> Self {
        self.lines += 1;
        let path = format!("{}lib.go", self.folder);
        let file = format!("file:demo/lib//{path}");
        let at = proof(&path, self.lines, 1);
        self.batch
            .edges
            .push(Edge::new(symbol, "defined_in", &*file, at));
        let enclosing = symbol
            .rfind('#')
            .filter(|at| at + 1 < symbol.len())
            .map(|at| symbol_join_key(&symbol[..=at]))
            .unwrap_or_default();
        self.batch.symbol_meta.push(SymbolMeta {
            symbol: symbol.into(),
            join_key: symbol_join_key(symbol),
            kind,
            signature: signature.into(),
            doc_sig: "The comment stays the same.".into(),
            enclosing_type: enclosing,
            def_file: file,
            ..SymbolMeta::default()
        });
        self
    }

    /// The newest type includes another one.
    fn includes(mut self, other: &str) -> Self {
        let newest = self.batch.symbol_meta.last_mut().unwrap();
        newest.embedded_types.push(symbol_join_key(other));
        self
    }

    /// A reference on the line of the newest definition.
    fn mentions(mut self, symbol: &str) -> Self {
        let at = proof("lib.go", self.lines, 0);
        self.batch
            .edges
            .push(Edge::new("file:demo/lib//lib.go", "references", symbol, at));
        self
    }

    fn uses(mut self, repo: &str, symbols: &[&str]) -> Self {
        for symbol in symbols {
            self.lines += 1;
            let at = proof("main.go", self.lines, 0);
            let file = format!("file:{repo}//main.go");
            self.batch
                .edges
                .push(Edge::new(file, "references", *symbol, at));
        }
        self
    }

    fn implements(mut self, own: &str, interface: &str) -> Self {
        let at = json!({
            "source": "scip", "is_reference": false,
            "indexer": "scip-go", "version": "0.2.10",
        });
        self.batch
            .edges
            .push(Edge::new(own, "implements", interface, at));
        self
    }
}

fn row(repo: &str, commit: &str, batch: &str, pins: Value) -> Value {
    let files: &[&str] = if repo == "demo/lib" {
        &["lib.go", "log/lib.go"]
    } else {
        &["main.go"]
    };
    let files = files.iter().map(|f| (format!("file:{repo}//{f}"), SHA));
    json!({
        "repo": repo, "target": "go", "status": "indexed", "batch": batch, "commit": commit,
        "pins": pins, "files": files.collect::<BTreeMap<_, _>>(), "gaps": [],
    })
}

struct Case {
    store: SQLiteStore,
    targets: Vec<Value>,
    batches: BTreeMap<String, Batch>,
}

impl Case {
    fn new(old: Code, new: Code) -> Self {
        let store = SQLiteStore::open_memory().unwrap();
        let before = json!({"version": 1, "view": "before", "targets": [row("demo/lib", OLD, "old", json!({}))]});
        store
            .publish(
                "before",
                &before,
                &BTreeMap::from([("old".into(), old.batch)]),
            )
            .unwrap();
        Self {
            store,
            targets: vec![row("demo/lib", NEW, "new", json!({}))],
            batches: BTreeMap::from([("new".into(), new.batch)]),
        }
    }

    fn project(self, repo: &str, code: Code) -> Self {
        self.pinned(repo, code, json!({"demo/lib": OLD}))
    }

    fn pinned(mut self, repo: &str, mut code: Code, pins: Value) -> Self {
        // Unless a test says otherwise, the project uses no other library.
        code.batch.between.get_or_insert_default();
        self.targets.push(row(repo, APP, repo, pins));
        self.batches.insert(repo.into(), code.batch);
        self
    }

    fn publish(&self) {
        let view = json!({"version": 1, "view": "org", "targets": self.targets});
        self.store.publish("org", &view, &self.batches).unwrap();
    }

    fn run(&self) -> Value {
        self.publish();
        self.ask(500, &AuthorizedScope::unrestricted_local())
    }

    fn ask(&self, limit: usize, scope: &AuthorizedScope) -> Value {
        breaks(&self.store, "org", "demo/lib", limit, scope).unwrap()
    }
}

fn repos(answer: &Value, list: &str) -> Vec<String> {
    let found = answer[list]
        .as_array()
        .unwrap_or_else(|| panic!("{answer}"));
    found
        .iter()
        .map(|p| p["repo"].as_str().unwrap().to_string())
        .collect()
}

fn codes(answer: &Value) -> Vec<&str> {
    let gaps = answer["gaps"].as_array().unwrap();
    gaps.iter().map(|g| g["code"].as_str().unwrap()).collect()
}

/// (name, change) of everything listed for the only project in `list`.
fn changes(answer: &Value, list: &str) -> Vec<(String, String)> {
    let projects = answer[list].as_array().unwrap();
    assert_eq!(projects.len(), 1, "{answer}");
    let names = projects[0]["names"].as_array().unwrap();
    let text = |v: &Value| v.as_str().unwrap().to_string();
    names
        .iter()
        .map(|n| (text(&n["name"]), text(&n["change"])))
        .collect()
}

fn pair(name: &str, change: &str) -> (String, String) {
    (name.into(), change.into())
}

#[test]
fn a_removed_go_name_breaks_only_the_projects_that_use_it() {
    let (gone, kept) = (go("v1", "log/New()."), go("v1", "log/Keep()."));
    let old = Code::default()
        .define(&gone, FUNC, "func New()")
        .define(&kept, FUNC, "func Keep()");
    let new = Code::default().define(&go("v2", "log/Keep()."), FUNC, "func Keep()");
    let answer = Case::new(old, new)
        .project(
            "demo/broken",
            Code::default().uses("demo/broken", &[&kept, &gone, &gone]),
        )
        .project("demo/fine", Code::default().uses("demo/fine", &[&kept]))
        .run();
    assert_eq!(repos(&answer, "breaks"), ["demo/broken"], "{answer}");
    assert_eq!(repos(&answer, "no_break_found"), ["demo/fine"], "{answer}");
    assert_eq!(
        changes(&answer, "breaks"),
        [pair("example.org/lib/log.New", "removed")]
    );
    let name = &answer["breaks"][0]["names"][0];
    assert_eq!(name["uses"], 2);
    assert_eq!(name["used_at"][0], json!({"file": "main.go", "line": 3}));
    assert_eq!(answer["breaks"][0]["uses_commit"], OLD);
    assert_eq!(answer["commit"], NEW);
    assert_eq!(answer["coverage"], "indexed_scope", "{answer}");
}

#[test]
fn a_removed_package_breaks_a_project_that_only_imports_it() {
    let package = go("v1", "log/");
    let kept = go("v1", "other/Keep().");
    let old = Code::default()
        .define(&package, 0, "package log")
        .define(&kept, FUNC, "func Keep()");
    let new = Code::default().define(&go("v2", "other/Keep()."), FUNC, "func Keep()");
    let answer = Case::new(old, new)
        .project("demo/app", Code::default().uses("demo/app", &[&package]))
        .run();
    assert_eq!(
        changes(&answer, "breaks"),
        [pair("example.org/lib/log", "removed")]
    );
}

#[test]
fn a_changed_signature_may_break_even_if_its_comment_is_the_same() {
    let used = go("v1", "log/New().");
    let old = Code::default().define(&used, FUNC, "func New()");
    let new = Code::default().define(&go("v2", "log/New()."), FUNC, "func New(level int)");
    let answer = Case::new(old, new)
        .project("demo/app", Code::default().uses("demo/app", &[&used]))
        .run();
    assert_eq!(repos(&answer, "breaks"), Vec::<String>::new());
    assert_eq!(
        changes(&answer, "may_break"),
        [pair("example.org/lib/log.New", "signature_changed")]
    );
    let name = &answer["may_break"][0]["names"][0];
    assert_eq!(name["before"], "func New()");
    assert_eq!(name["after"], "func New(level int)");
}

#[test]
fn a_new_struct_field_is_not_a_break() {
    let used = go("v1", "log/Config#");
    let old = Code::default().define(&used, STRUCT, "type Config struct {\n    A int\n}");
    let new = Code::default().define(
        &go("v2", "log/Config#"),
        STRUCT,
        "type Config struct {\n    A int\n    B int\n}",
    );
    let answer = Case::new(old, new)
        .project("demo/app", Code::default().uses("demo/app", &[&used]))
        .run();
    assert_eq!(repos(&answer, "no_break_found"), ["demo/app"], "{answer}");
}

/// `config.Secret` becomes `type Secret = secret.Secret`, as in prometheus/common v0.75.0.
fn moved_type(target_signature: &str, with_method: bool) -> Value {
    let (used, method) = (
        go("v1", "config/Secret#"),
        go("v1", "config/Secret#Show()."),
    );
    let old = Code::default()
        .define(&used, TYPE, "type Secret string")
        .define(&method, METHOD, "func (Secret).Show() string");
    let target = go("v2", "secret/Secret#");
    let mut new = Code::default()
        .define(
            &go("v2", "config/Secret#"),
            ALIAS,
            "type Secret = secret.Secret",
        )
        .mentions(&target)
        .define(&target, TYPE, target_signature);
    if with_method {
        let moved = go("v2", "secret/Secret#Show().");
        new = new.define(&moved, METHOD, "func (Secret).Show() string");
    }
    Case::new(old, new)
        .project(
            "demo/app",
            Code::default().uses("demo/app", &[&used, &method]),
        )
        .run()
}

#[test]
fn a_type_that_moved_behind_an_alias_still_works() {
    let answer = moved_type("type Secret string", true);
    assert_eq!(repos(&answer, "no_break_found"), ["demo/app"], "{answer}");
    assert_eq!(answer["coverage"], "indexed_scope");
}

#[test]
fn an_alias_does_not_hide_a_changed_type_or_a_lost_method() {
    let changed = moved_type("type Secret []byte", true);
    assert_eq!(
        changes(&changed, "may_break"),
        [pair("example.org/lib/config.Secret", "signature_changed")]
    );
    let lost = moved_type("type Secret string", false);
    assert_eq!(
        changes(&lost, "breaks"),
        [
            pair("example.org/lib/config.Secret", "uses_changed_type"),
            pair("example.org/lib/config.Secret.Show", "member_removed"),
        ]
    );
}

/// The project only calls `log.Open`, which returns the type that changes.
fn unnamed_type(old: Code, new: Code) -> Value {
    let open = |code: Code, v: &str| code.define(&go(v, "log/Open()."), FUNC, "func Open() *File");
    Case::new(open(old, "v1"), open(new, "v2"))
        .project(
            "demo/app",
            Code::default().uses("demo/app", &[&go("v1", "log/Open().")]),
        )
        .run()
}

#[test]
fn a_go_type_that_lost_a_method_reaches_the_functions_that_return_it() {
    let file = |v: &str| {
        Code::default().define(
            &go(v, "log/File#"),
            STRUCT,
            "type File struct {\n    A int\n}",
        )
    };
    let close = go("v1", "log/File#Close().");
    let with_method = file("v1").define(&close, METHOD, "func (*File).Close() error");
    let answer = unnamed_type(with_method, file("v2"));
    assert_eq!(
        changes(&answer, "may_break"),
        [pair("example.org/lib/log.Open", "uses_changed_type")]
    );

    // A lost field can only matter to a project that names it, even if it is named like its type.
    let field = go("v1", "log/File#Size.");
    let with_field = Code::default()
        .define(
            &go("v1", "log/File#"),
            STRUCT,
            "type File struct {\n    A    int\n    Size *Size `json:\"size\"`\n}",
        )
        .define(&field, 15, "struct field Size *Size");
    let answer = unnamed_type(with_field, file("v2"));
    assert_eq!(repos(&answer, "no_break_found"), ["demo/app"], "{answer}");
}

#[test]
fn a_changed_go_type_does_not_reach_another_type_with_the_same_short_name() {
    let answer = |package: &str, signature: &str| {
        let lib = |v: &str| {
            Code::default()
                .define(&go(v, "log/"), 35, "package log")
                .define(&go(v, "slog/"), 35, "package slog")
                .define(
                    &go(v, "slog/File#"),
                    STRUCT,
                    "type File struct {\n    A int\n}",
                )
                .define(&go(v, &format!("{package}/Open().")), FUNC, signature)
        };
        let old = lib("v1").define(&go("v1", "log/File#"), TYPE, "type File int");
        let new = lib("v2").define(&go("v2", "log/File#"), TYPE, "type File string");
        let used = go("v1", &format!("{package}/Open()."));
        Case::new(old, new)
            .project("demo/app", Code::default().uses("demo/app", &[&used]))
            .run()
    };
    for other in [
        "func Open() *File",
        "func Open(m map[string]File)",
        "func Open() *log.Dir",
    ] {
        assert_eq!(
            repos(&answer("slog", other), "no_break_found"),
            ["demo/app"]
        );
    }
    // Even in log itself, a return type explicitly qualified as slog.File
    // cannot be the local log.File.
    assert_eq!(
        repos(&answer("log", "func Open() *slog.File"), "no_break_found"),
        ["demo/app"]
    );
    for changed in ["func Open() *log.File", "func Open(f ...log.File)"] {
        assert_eq!(repos(&answer("slog", changed), "may_break"), ["demo/app"]);
    }
}

#[test]
fn a_go_type_that_no_longer_includes_another_may_break() {
    let base = |v: &str| {
        Code::default().define(
            &go(v, "log/Base#"),
            STRUCT,
            "type Base struct {\n    A int\n}",
        )
    };
    let old = base("v1")
        .define(
            &go("v1", "log/File#"),
            STRUCT,
            "type File struct {\n    *Base\n}",
        )
        .define(&go("v1", "log/File#Base."), 15, "struct field Base *Base");
    let new = base("v2").define(
        &go("v2", "log/File#"),
        STRUCT,
        "type File struct {\n    A int\n}",
    );
    let answer = unnamed_type(old, new);
    assert_eq!(
        changes(&answer, "may_break"),
        [pair("example.org/lib/log.Open", "uses_changed_type")]
    );
}

#[test]
fn a_go_interface_that_includes_less_or_a_changed_one_may_break() {
    let base = |v: &str, signature: &str| {
        Code::default()
            .define(&go(v, "log/Base#"), INTERFACE, signature)
            .define(
                &go(v, "log/File#"),
                INTERFACE,
                "type File interface {\n    Base\n}",
            )
    };
    let closer = "type Base interface {\n    Close()\n}";
    let old = || base("v1", closer).includes(&go("v1", "log/Base#"));
    let with_close = |code: Code, v: &str| {
        code.define(
            &go(v, "log/Base#Close."),
            INTERFACE_METHOD,
            "func (Base).Close()",
        )
    };
    let same = base("v2", closer).includes(&go("v2", "log/Base#"));
    let same = unnamed_type(with_close(old(), "v1"), with_close(same, "v2"));
    assert_eq!(repos(&same, "no_break_found"), ["demo/app"], "{same}");

    let lost = unnamed_type(old(), base("v2", closer));
    let smaller = base("v2", "type Base interface {\n}").includes(&go("v2", "log/Base#"));
    let smaller = unnamed_type(with_close(old(), "v1"), smaller);
    for answer in [lost, smaller] {
        assert_eq!(
            changes(&answer, "may_break"),
            [pair("example.org/lib/log.Open", "uses_changed_type")]
        );
    }
}

#[test]
fn a_go_type_that_includes_a_changed_type_may_break() {
    let code = |v: &str| {
        Code::default()
            .define(
                &go(v, "log/Base#"),
                STRUCT,
                "type Base struct {\n    A int\n}",
            )
            .define(
                &go(v, "log/File#"),
                STRUCT,
                "type File struct {\n    Base\n}",
            )
            .define(&go(v, "log/File#Base."), 15, "struct field Base Base")
    };
    let close = go("v1", "log/Base#Close().");
    let old = code("v1").define(&close, METHOD, "func (Base).Close() error");
    let answer = unnamed_type(old, code("v2"));
    assert_eq!(
        changes(&answer, "may_break"),
        [pair("example.org/lib/log.Open", "uses_changed_type")]
    );
}

#[test]
fn a_new_interface_method_may_break_projects_that_implement_it_or_pass_a_value_to_it() {
    let (face, read) = (go("v1", "io/Reader#"), go("v1", "io/Reader#Read."));
    let copy = go("v1", "io/Copy().");
    let copies = "func Copy(r Reader)";
    let own = "scip:scip-go gomod example.org/app v1 `example.org/app`/File#";
    let old = Code::default()
        .define(&face, INTERFACE, "type Reader interface {\n    Read()\n}")
        .define(&read, METHOD, "func (Reader).Read()")
        .define(&copy, FUNC, copies);
    let new = Code::default()
        .define(
            &go("v2", "io/Reader#"),
            INTERFACE,
            "type Reader interface {\n    Close()\n    Read()\n}",
        )
        .define(&go("v2", "io/Reader#Read."), METHOD, "func (Reader).Read()")
        .define(&go("v2", "io/Copy()."), FUNC, copies)
        .define(
            &go("v2", "io/Reader#Close."),
            METHOD,
            "func (Reader).Close()",
        );
    let answer = Case::new(old, new)
        .project("demo/caller", Code::default().uses("demo/caller", &[&read]))
        .project("demo/file", Code::default().implements(own, &face))
        .project("demo/passes", Code::default().uses("demo/passes", &[&copy]))
        .run();
    assert_eq!(
        repos(&answer, "may_break"),
        ["demo/file", "demo/passes"],
        "{answer}"
    );
    assert_eq!(repos(&answer, "no_break_found"), ["demo/caller"]);
    let change = |at: usize| answer["may_break"][at]["names"][0]["change"].clone();
    assert_eq!(change(0), "new_method_required");
    assert_eq!(change(1), "uses_changed_type");
}

#[test]
fn outside_go_a_removed_name_may_have_been_moved() {
    let used = ts("1.0.0", "quote().");
    let old = Code::default().define(&used, FUNC, "function quote(): number");
    let answer = Case::new(
        old,
        Code::default().define(&ts("2.0.0", "other()."), FUNC, "x"),
    )
    .project("demo/app", Code::default().uses("demo/app", &[&used]))
    .run();
    assert_eq!(repos(&answer, "breaks"), Vec::<String>::new());
    assert_eq!(
        changes(&answer, "may_break"),
        [pair("index.ts#quote", "removed")]
    );
}

#[test]
fn outside_go_a_changed_type_reaches_the_functions_that_take_it() {
    let (used, face) = (ts("1.0.0", "quote()."), ts("1.0.0", "Options#"));
    let quote = "function quote(o: Options): number";
    let old = Code::default()
        .define(&face, INTERFACE, "interface Options")
        .define(&used, FUNC, quote);
    let new = Code::default()
        .define(&ts("2.0.0", "Options#"), INTERFACE, "interface Options")
        .define(&ts("2.0.0", "Options#tax."), 41, "(property) tax: number")
        .define(&ts("2.0.0", "quote()."), FUNC, quote);
    let answer = Case::new(old, new)
        .project("demo/app", Code::default().uses("demo/app", &[&used]))
        .run();
    assert_eq!(
        changes(&answer, "may_break"),
        [pair("index.ts#quote", "uses_changed_type")]
    );
}

#[test]
fn projects_that_cannot_be_compared_are_never_called_fine() {
    let used = go("v1", "log/New().");
    let lib = |v: &str| Code::default().define(&go(v, "log/New()."), FUNC, "func New()");
    let app = |repo: &str| Code::default().uses(repo, &[&used]);
    let answer = Case::new(lib("v1"), lib("v2"))
        .pinned(
            "demo/current",
            app("demo/current"),
            json!({"demo/lib": NEW}),
        )
        .pinned("demo/no-version", app("demo/no-version"), json!({}))
        .pinned(
            "demo/unloaded",
            app("demo/unloaded"),
            json!({"demo/lib": APP}),
        )
        .pinned("demo/unrelated", Code::default(), json!({}))
        .run();
    assert_eq!(repos(&answer, "up_to_date"), ["demo/current"], "{answer}");
    assert_eq!(
        repos(&answer, "not_checked"),
        ["demo/no-version", "demo/unloaded"]
    );
    assert_eq!(repos(&answer, "no_break_found"), Vec::<String>::new());
    assert_eq!(codes(&answer), ["PIN_MISMATCH", "UNVERIFIED_BINDING"]);
    assert_eq!(answer["coverage"], "partial");
}

#[test]
fn a_name_missing_from_both_versions_is_a_gap() {
    let unknown = go("v1", "log/Hidden().");
    let lib = |v: &str| Code::default().define(&go(v, "log/New()."), FUNC, "func New()");
    let answer = Case::new(lib("v1"), lib("v2"))
        .project("demo/app", Code::default().uses("demo/app", &[&unknown]))
        .run();
    assert_eq!(repos(&answer, "not_checked"), ["demo/app"], "{answer}");
    assert_eq!(codes(&answer), ["UNINDEXED_SYMBOL"]);
}

#[test]
fn a_skipped_file_that_mentions_a_changed_name_is_a_gap() {
    let (gone, kept) = (go("v1", "log/New()."), go("v1", "log/Keep()."));
    let lib = Code::default()
        .define(&gone, FUNC, "func New()")
        .define(&kept, FUNC, "func Keep()");
    let new = || Code::default().define(&go("v2", "log/Keep()."), FUNC, "func Keep()");
    let skipping = |name: &str| {
        let mut code = Code::default().uses("demo/app", &[&kept]);
        code.batch.skipped_files.push(SkippedFileRecord {
            path: "main_windows.go".into(),
            language: "go".into(),
            package_name: "main".into(),
            imports: vec!["example.org/lib/log".into()],
            identifiers: vec![name.into()],
            ..SkippedFileRecord::default()
        });
        code
    };
    let answer = Case::new(lib, new())
        .project("demo/app", skipping("New"))
        .run();
    assert_eq!(repos(&answer, "not_checked"), ["demo/app"], "{answer}");
    assert_eq!(codes(&answer), ["SKIPPED_FILE_MATCH"]);

    let lib = Code::default()
        .define(&gone, FUNC, "func New()")
        .define(&kept, FUNC, "func Keep()");
    let answer = Case::new(lib, new())
        .project("demo/app", skipping("Keep"))
        .run();
    assert_eq!(repos(&answer, "no_break_found"), ["demo/app"], "{answer}");
}

#[test]
fn a_skipped_go_file_cannot_use_a_private_name() {
    let (private, kept) = (go("v1", "log/state#err."), go("v1", "log/Keep()."));
    let old = Code::default()
        .define(&private, 15, "struct field err error")
        .define(&kept, FUNC, "func Keep()");
    let new = Code::default().define(&go("v2", "log/Keep()."), FUNC, "func Keep()");
    let mut app = Code::default().uses("demo/app", &[&kept]);
    app.batch.skipped_files.push(SkippedFileRecord {
        path: "main_windows.go".into(),
        language: "go".into(),
        package_name: "main".into(),
        imports: vec!["example.org/lib/log".into()],
        identifiers: vec!["err".into()],
        ..SkippedFileRecord::default()
    });
    let answer = Case::new(old, new).project("demo/app", app).run();
    assert_eq!(repos(&answer, "no_break_found"), ["demo/app"], "{answer}");
}

#[test]
fn a_library_file_that_was_skipped_makes_a_removal_uncertain() {
    let gone = go("v1", "log/New().");
    let old = Code::default().define(&gone, FUNC, "func New()");
    let mut new = Code::within("log/").define(&go("v2", "log/Keep()."), FUNC, "func Keep()");
    new.batch.skipped_files.push(SkippedFileRecord {
        path: "log/new_windows.go".into(),
        language: "go".into(),
        package_name: "log".into(),
        identifiers: vec!["New".into()],
        ..SkippedFileRecord::default()
    });
    let answer = Case::new(old, new)
        .project("demo/app", Code::default().uses("demo/app", &[&gone]))
        .run();
    assert_eq!(repos(&answer, "breaks"), Vec::<String>::new());
    assert_eq!(repos(&answer, "may_break"), ["demo/app"], "{answer}");
}

#[test]
fn a_skipped_file_in_another_folder_cannot_hold_a_name_of_a_go_package() {
    let certain = |gone: &str, path: &str, flag: &str| {
        let gone = go("v1", gone);
        let old = Code::within("log/").define(&gone, FUNC, "old");
        let mut new = Code::within("log/").define(&go("v2", "log/Keep()."), FUNC, "kept");
        new.batch.skipped_files.push(SkippedFileRecord {
            path: path.into(),
            identifiers: vec!["New".into()],
            flags: vec![flag.into()],
            ..SkippedFileRecord::default()
        });
        let answer = Case::new(old, new)
            .project("demo/app", Code::default().uses("demo/app", &[&gone]))
            .run();
        repos(&answer, "breaks") == ["demo/app"]
    };
    let unread = "oversized_or_binary";
    for path in ["io/a_windows.go", "a_windows.go", "log/deep/a_windows.go"] {
        assert!(certain("log/New().", path, ""), "{path}");
        assert!(certain("log/New().", path, unread), "{path}");
    }
    assert!(!certain("log/New().", "log/a_windows.go", ""));
    assert!(!certain("log/New().", "log/a_windows.go", unread));
    // The map doesn't know this package any more, so it doesn't know its folder either.
    assert!(!certain("io/New().", "elsewhere/a_windows.go", ""));
}

#[test]
fn a_library_that_is_not_loaded_is_a_gap() {
    let lib = |v: &str| Code::default().define(&go(v, "log/New()."), FUNC, "func New()");
    let case = Case::new(lib("v1"), lib("v2"));
    case.publish();
    let scope = AuthorizedScope::unrestricted_local();
    let answer = breaks(&case.store, "org", "demo/nowhere", 500, &scope).unwrap();
    assert_eq!(codes(&answer), ["UNINDEXED"]);
    assert_eq!(answer["coverage"], "partial");
    for limit in [0, 5001] {
        assert!(breaks(&case.store, "org", "demo/lib", limit, &scope).is_err());
    }
}

#[test]
fn a_caller_sees_only_projects_they_may_read() {
    let gone = go("v1", "log/New().");
    let old = Code::default().define(&gone, FUNC, "func New()");
    let new = Code::default().define(&go("v2", "log/Keep()."), FUNC, "func Keep()");
    let app = |repo: &str| Code::default().uses(repo, &[&gone]);
    let case = Case::new(old, new)
        .project("demo/open", app("demo/open"))
        .project("demo/secret", app("demo/secret"));
    case.publish();
    let only = |names: &[&str]| {
        AuthorizedScope::from_repos(
            names
                .iter()
                .map(|n| (*n).to_string())
                .collect::<BTreeSet<_>>(),
        )
    };
    let answer = case.ask(500, &only(&["demo/lib", "demo/open"]));
    assert_eq!(repos(&answer, "breaks"), ["demo/open"], "{answer}");
    assert!(!answer.to_string().contains("secret"), "{answer}");
    assert_eq!(answer["scope_restricted"], true);

    // A library the caller may not read looks like one that is not there.
    let hidden = case.ask(500, &only(&["demo/open"]));
    assert_eq!(repos(&hidden, "breaks"), Vec::<String>::new());
    assert_eq!(codes(&hidden), ["UNINDEXED"]);
    assert!(!hidden.to_string().contains("log.New"), "{hidden}");
}

#[test]
fn a_long_list_is_cut_and_says_so() {
    let (one, two) = (go("v1", "log/One()."), go("v1", "log/Two()."));
    let old = || {
        Code::default()
            .define(&one, FUNC, "func One()")
            .define(&two, FUNC, "func Two()")
    };
    let new = || Code::default().define(&go("v2", "log/Keep()."), FUNC, "func Keep()");
    let case = Case::new(old(), new())
        .project("demo/app", Code::default().uses("demo/app", &[&one, &two]));
    case.publish();
    let scope = AuthorizedScope::unrestricted_local();
    let cut = case.ask(1, &scope);
    assert_eq!(cut["breaks"][0]["names"].as_array().unwrap().len(), 1);
    assert_eq!(
        (&cut["truncated"], &cut["coverage"]),
        (&json!(true), &json!("partial"))
    );
    let whole = case.ask(2, &scope);
    assert_eq!(whole["truncated"], false);
}

const PAIR: &str = "type Pair struct {\n    A int\n}";

/// What a project that uses `name` is told when the library changes from `old` to `new`.
fn verdict(name: &str, old: Code, new: Code) -> String {
    let answer = Case::new(old, new)
        .project("demo/app", Code::default().uses("demo/app", &[name]))
        .run();
    match answer["may_break"][0]["names"][0]["change"].as_str() {
        Some(change) => change.to_string(),
        None => {
            assert_eq!(repos(&answer, "no_break_found"), ["demo/app"], "{answer}");
            "fine".to_string()
        }
    }
}

#[test]
fn signatures_are_compared_only_as_far_as_they_are_known() {
    let used = go("v1", "log/New().");
    let compare = |edit: &dyn Fn(&mut SymbolMeta, &mut SymbolMeta)| {
        let mut old = Code::default().define(&used, FUNC, "func New()");
        let mut new = Code::default().define(&go("v2", "log/New()."), FUNC, "func New()");
        edit(&mut old.batch.symbol_meta[0], &mut new.batch.symbol_meta[0]);
        verdict(&used, old, new)
    };
    let access = |a: &'static str, b: &'static str| {
        compare(&|old, new| {
            (old.access_modifier, new.access_modifier) = (a.into(), b.into());
        })
    };
    assert_eq!(access("public", "private"), "access_changed");
    assert_eq!(access("public", "public"), "fine");
    assert_eq!(access("", "private"), "fine");
    assert_eq!(access("public", ""), "fine");

    let empty = |before: bool, after: bool, a: &'static str, b: &'static str| {
        compare(&|old, new| {
            if before {
                old.signature.clear();
            }
            if after {
                new.signature.clear();
            }
            (old.ast_hash, new.ast_hash) = (a.into(), b.into());
        })
    };
    assert_eq!(empty(true, true, "same", "same"), "fine");
    assert_eq!(empty(true, true, "one", "two"), "signature_unknown");
    assert_eq!(empty(true, true, "", ""), "signature_unknown");
    assert_eq!(empty(true, false, "one", "two"), "signature_unknown");
    assert_eq!(empty(false, true, "one", "two"), "signature_unknown");
    assert_eq!(empty(false, false, "one", "two"), "fine");

    let cut = |before: bool, after: bool, a: &'static str, b: &'static str| {
        compare(&|old, new| {
            (old.sig_truncated, new.sig_truncated) = (before, after);
            (old.ast_hash, new.ast_hash) = (a.into(), b.into());
        })
    };
    assert_eq!(cut(true, true, "same", "same"), "fine");
    assert_eq!(cut(true, false, "one", "two"), "signature_unknown");
    assert_eq!(cut(false, true, "one", "two"), "signature_unknown");
}

#[test]
fn any_is_the_same_type_as_an_empty_interface() {
    let used = go("v1", "log/New().");
    let compare = |before: &str, after: &str, own_any: bool| {
        let mut new = Code::default().define(&go("v2", "log/New()."), FUNC, after);
        if own_any {
            new = new.define(&go("v2", "log/any#"), TYPE, "type any int");
        }
        verdict(&used, Code::default().define(&used, FUNC, before), new)
    };
    let (old, new) = ("func New(v ...interface{})", "func New(v ...any)");
    assert_eq!(compare(old, new, false), "fine");
    assert_eq!(compare(new, old, false), "fine");
    assert_eq!(compare(old, "func New(v any)", false), "signature_changed");
    // This package has a type of its own with that name.
    assert_eq!(compare(new, old, true), "signature_changed");
}

#[test]
fn only_the_body_of_a_go_type_is_compared_one_by_one() {
    let same_name = |name: &str, kind: i32, old: &str, new: &str| {
        let used = go("v1", name);
        let old = Code::default().define(&used, kind, old);
        verdict(
            &used,
            old,
            Code::default().define(&go("v2", name), kind, new),
        )
    };
    let (one, two) = ("func New(o struct{ A int })", "func New(o struct{ B int })");
    assert_eq!(same_name("log/New().", FUNC, one, two), "signature_changed");
    let (one, two) = ("type T struct{ A int }", "type T struct{ B int }");
    assert_eq!(same_name("log/T#", STRUCT, one, two), "fine");

    let used = ts("1.0.0", "Options#");
    let old = Code::default().define(&used, INTERFACE, "interface Options { a: string }");
    let new = "interface Options { a: number }";
    let new = Code::default().define(&ts("2.0.0", "Options#"), INTERFACE, new);
    assert_eq!(verdict(&used, old, new), "signature_changed");
}

#[test]
fn an_alias_is_followed_to_the_type_on_its_own_line() {
    let used = go("v1", "log/File#");
    let old = || Code::default().define(&used, STRUCT, "type File struct {\n    A int\n}");
    let (target, same_name) = (go("v2", "disk/Document#"), go("v2", "other/Document#"));
    let (same_line, function) = (go("v2", "disk/Other#"), go("v2", "disk/Document()."));
    let to = |alias: &str| {
        Code::default()
            .define(&same_name, TYPE, "type Document int")
            .mentions(&same_name)
            .define(&go("v2", "log/File#"), ALIAS, alias)
            .mentions(&target)
            .mentions(&same_line)
            .mentions(&function)
            .define(&target, STRUCT, "type Document struct {\n    A int\n}")
            .define(&same_line, TYPE, "type Other int")
    };
    assert_eq!(
        verdict(&used, old(), to("type File = disk.Document")),
        "fine"
    );
    // Nothing on that line has this name, so there is nothing to compare with.
    let unknown = verdict(&used, old(), to("type File = disk.Missing"));
    assert_eq!(unknown, "signature_changed");

    // Missing locations on both edges do not establish a shared line.
    let mut unlocated = Code::default()
        .define(&go("v2", "log/File#"), ALIAS, "type File = disk.Document")
        .mentions(&target)
        .define(&target, STRUCT, "type Document struct {}");
    for edge in &mut unlocated.batch.edges {
        edge.proof["range"] = Value::Null;
    }
    assert_eq!(verdict(&used, old(), unlocated), "signature_changed");
}

#[test]
fn a_changed_type_reaches_only_names_that_mention_it() {
    let lib = |v: &str| {
        Code::default()
            .define(&go(v, "log/Pair#"), STRUCT, PAIR)
            .define(
                &go(v, "log/Box#"),
                STRUCT,
                "type Box struct {\n    P Pair\n}",
            )
            .define(&go(v, "log/Box#P."), 15, "struct field P Pair")
            .define(&go(v, "log/Boxed()."), FUNC, "func Boxed() Box")
            .define(&go(v, "log/Paired()."), FUNC, "func Paired() Pair")
            .define(&go(v, "log/Count()."), FUNC, "func Count(a int) int")
    };
    let told = |name: &str| {
        let lost = go("v1", "log/Pair#Sum().");
        let old = lib("v1").define(&lost, METHOD, "func (Pair).Sum() int");
        verdict(&go("v1", name), old, lib("v2"))
    };
    assert_eq!(told("log/Paired()."), "uses_changed_type");
    assert_eq!(told("log/Box#P."), "uses_changed_type");
    assert_eq!(told("log/Boxed()."), "fine");
    assert_eq!(told("log/Count()."), "fine");

    let lib = |v: &str, options: &str| {
        Code::default()
            .define(&ts(v, "Options#"), INTERFACE, options)
            .define(
                &ts(v, "quote()."),
                FUNC,
                "function quote(o: Options): number",
            )
            .define(
                &ts(v, "total()."),
                FUNC,
                "function total(quote: number, a: my_Options, b: $Options)",
            )
    };
    let told = |name: &str| {
        let old = lib("1.0.0", "interface Options");
        verdict(
            &ts("1.0.0", name),
            old,
            lib("2.0.0", "interface Options<T>"),
        )
    };
    assert_eq!(told("quote()."), "uses_changed_type");
    assert_eq!(told("total()."), "fine");
}

/// Whether a skipped file of a project makes its answer uncertain when `gone` is gone.
fn skipped_file_matters(gone: &str, kept: &str, file: SkippedFileRecord) -> bool {
    let lib = Code::default()
        .define(gone, FUNC, "old")
        .define(kept, FUNC, "kept");
    let new = kept.replace(" v1 ", " v2 ").replace(" 1.0.0 ", " 2.0.0 ");
    let mut app = Code::default().uses("demo/app", &[kept]);
    app.batch.skipped_files.push(file);
    let answer = Case::new(lib, Code::default().define(&new, FUNC, "kept"))
        .project("demo/app", app)
        .run();
    let matters = codes(&answer) == ["SKIPPED_FILE_MATCH"];
    let list = if matters {
        "not_checked"
    } else {
        "no_break_found"
    };
    assert_eq!(repos(&answer, list), ["demo/app"], "{answer}");
    matters
}

#[test]
fn a_skipped_file_matters_only_if_it_may_use_a_changed_name() {
    let file = |import: &str, name: &str, flag: &str| {
        let some = |text: &str| Vec::from_iter((!text.is_empty()).then(|| text.to_string()));
        SkippedFileRecord {
            path: "skipped".into(),
            imports: some(import),
            identifiers: some(name),
            flags: some(flag),
            ..SkippedFileRecord::default()
        }
    };
    let quote = |import: &str, name: &str, flag: &str| {
        let (gone, kept) = (ts("1.0.0", "quote()."), ts("1.0.0", "keep()."));
        skipped_file_matters(&gone, &kept, file(import, name, flag))
    };
    assert!(quote("@demo/lib", "quote", ""));
    assert!(quote("@demo/lib/deep", "quote", ""));
    assert!(!quote("@demo/library", "quote", ""));
    assert!(!quote("@demo/lib", "other", ""));
    assert!(!quote("", "quote", ""));
    assert!(quote("", "quote", "dynamic_import"));
    assert!(quote("", "quote", "parse_error"));
    assert!(!quote("", "other", "parse_error"));
    // Nothing is known about this one.
    assert!(quote("", "", "oversized_or_binary"));

    let kept = go("v1", "io/Keep().");
    let member = |name: &str| {
        skipped_file_matters(&go("v1", "log/File#Close()."), &kept, file("", name, ""))
    };
    assert!(member("Close"));
    assert!(!member("Open"));
    let package =
        |import: &str| skipped_file_matters(&go("v1", "log/"), &kept, file(import, "", ""));
    assert!(package("example.org/lib/log"));
    assert!(!package("example.org/lib/io"));
}

#[test]
fn a_removal_is_certain_unless_a_skipped_library_file_may_hold_the_name() {
    let certain = |gone: &str, path: &str, name: &str, flag: &str| {
        let gone = go("v1", gone);
        let old = Code::default().define(&gone, FUNC, "old");
        let mut new = Code::default().define(&go("v2", "io/Keep()."), FUNC, "kept");
        new.batch.skipped_files.push(SkippedFileRecord {
            path: path.into(),
            identifiers: vec![name.into()],
            flags: vec![flag.into()],
            ..SkippedFileRecord::default()
        });
        let answer = Case::new(old, new)
            .project("demo/app", Code::default().uses("demo/app", &[&gone]))
            .run();
        repos(&answer, "breaks") == ["demo/app"]
    };
    assert!(certain("log/New().", "log/a_windows.go", "Other", ""));
    assert!(!certain("log/New().", "log/a_windows.go", "New", ""));
    assert!(!certain(
        "log/New().",
        "log/a_windows.go",
        "",
        "oversized_or_binary"
    ));
    assert!(certain("log/", "io/a_windows.go", "Other", ""));
    assert!(!certain("log/", "log/a_windows.go", "Other", ""));
}

#[test]
fn a_skipped_library_file_that_only_uses_a_name_does_not_hold_it() {
    let certain = |gone: &str, defines: &[&str]| {
        let gone = go("v1", gone);
        let file = |v: &str| {
            Code::within("log/").define(&go(v, "log/File#"), STRUCT, "type File struct{}")
        };
        let old = file("v1").define(&gone, FUNC, "old");
        let mut new = file("v2");
        new.batch.skipped_files.push(SkippedFileRecord {
            path: "log/a_windows.go".into(),
            language: "go".into(),
            identifiers: ["New", "Close", "File"].map(String::from).to_vec(),
            defines: Some(defines.iter().map(ToString::to_string).collect()),
            ..SkippedFileRecord::default()
        });
        let answer = Case::new(old, new)
            .project("demo/app", Code::default().uses("demo/app", &[&gone]))
            .run();
        repos(&answer, "breaks") == ["demo/app"]
    };
    assert!(certain("log/New().", &["Open", "File.New"]));
    assert!(!certain("log/New().", &["Open", "New"]));
    assert!(certain("log/File#Close().", &["Close", "New.Close"]));
    assert!(!certain("log/File#Close().", &["File.Close"]));
    // The type is defined there, perhaps with a field of this name.
    assert!(!certain("log/File#Close().", &["File"]));
}

#[test]
fn names_are_shown_as_people_write_them() {
    let used = "scip:scip-typescript npm @demo/lib 1.0.0 app/`(shop)`/`page.v2.ts`/Cart#total().";
    let old = Code::default().define(used, METHOD, "(method) total(): number");
    let new = Code::default().define(&ts("2.0.0", "other()."), FUNC, "x");
    let answer = Case::new(old, new)
        .project("demo/app", Code::default().uses("demo/app", &[used]))
        .run();
    assert_eq!(
        changes(&answer, "may_break"),
        [pair("app/(shop)/page.v2.ts#Cart.total", "member_removed")]
    );
}

#[test]
fn the_library_is_not_one_of_its_own_users() {
    let name = go("v1", "log/New().");
    let lib = |v: &str| Code::default().define(&go(v, "log/New()."), FUNC, "func New()");
    let mut tool = row("demo/lib", NEW, "tool", json!({}));
    tool["target"] = json!("tool");
    let mut case = Case::new(lib("v1"), lib("v2"));
    case.targets.push(tool);
    let mut code = Code::default();
    code.batch.edges.push(Edge::new(
        "file:demo/lib//lib.go",
        "references",
        name.as_str(),
        proof("lib.go", 1, 0),
    ));
    case.batches.insert("tool".into(), code.batch);
    let answer = case.run();
    for list in [
        "breaks",
        "may_break",
        "not_checked",
        "no_break_found",
        "immediate",
        "up_to_date",
    ] {
        assert_eq!(repos(&answer, list), Vec::<String>::new(), "{answer}");
    }
}

fn diff(case: &Case, limit: usize) -> Value {
    case.publish();
    // Neither side of this file diff contains the consumer's old dependency.
    linchpin::engine::diff(
        &case.store,
        "org",
        "org",
        "demo/lib",
        4,
        limit,
        &AuthorizedScope::unrestricted_local(),
    )
    .unwrap()
}

#[test]
fn diff_checks_each_pin_even_when_the_package_disappeared_before_base() {
    let gone = go("v1", "log/");
    let kept = go("v1", "api/Keep().");
    let old = Code::default()
        .define(&gone, 0, "package log")
        .define(&kept, FUNC, "func Keep()");
    let new = Code::default().define(&go("v3", "api/Keep()."), FUNC, "func Keep()");
    let case = Case::new(old, new)
        .project("demo/broken", Code::default().uses("demo/broken", &[&gone]))
        .project("demo/safe", Code::default().uses("demo/safe", &[&kept]))
        .pinned("demo/current", Code::default(), json!({"demo/lib": NEW}))
        .pinned(
            "demo/range",
            Code::default(),
            json!({"demo/lib": "range:^1"}),
        );
    let result = diff(&case, 100);
    assert_eq!(result["changed"], json!([]));
    for field in ["build_impact", "upgrade_impact", "impacted_repos"] {
        assert_eq!(result[field], json!(["demo/broken"]), "{result}");
    }
    assert_eq!(result["upgrade_pins"][0]["pinned_commit"], OLD);
    assert_eq!(result["immediate_impact"], json!([]));
    let impact = &result["compatibility"];
    assert_eq!(repos(impact, "breaks"), ["demo/broken"]);
    assert_eq!(repos(impact, "no_break_found"), ["demo/safe"]);
    assert_eq!(repos(impact, "up_to_date"), ["demo/current"]);
    assert_eq!(repos(impact, "not_checked"), ["demo/range"]);
    assert_eq!(result["coverage"], "partial");
    assert!(codes(&result["head"]).contains(&"UNPINNED_RANGE"));
    let scope =
        AuthorizedScope::from_repos(BTreeSet::from(["demo/lib".into(), "demo/safe".into()]));
    let restricted =
        linchpin::engine::diff(&case.store, "org", "org", "demo/lib", 4, 100, &scope).unwrap();
    assert_eq!(restricted["coverage"], "indexed_scope", "{restricted}");
    assert_eq!(restricted["build_impact"], json!([]));
    assert!(!restricted.to_string().contains("demo/broken"));
}

#[test]
fn diff_does_not_join_conflicting_versions_or_assume_a_head_only_name_was_in_the_pin() {
    let gone = go("v1", "log/Old().");
    let added = go("v2", "log/New().");
    let case = Case::new(
        Code::default().define(&gone, FUNC, "func Old()"),
        Code::default().define(&added, FUNC, "func New()"),
    )
    .project(
        "demo/mixed",
        Code::default().uses("demo/mixed", &[&gone, &added]),
    )
    .project("demo/stale", Code::default().uses("demo/stale", &[&added]));
    let result = diff(&case, 100);
    let impact = &result["compatibility"];
    assert_eq!(
        repos(impact, "not_checked"),
        ["demo/mixed", "demo/stale"],
        "{result}"
    );
    assert_eq!(result["build_impact"], json!([]));
    assert!(codes(&result["head"]).contains(&"AMBIGUOUS_VERSION"));
    assert!(codes(&result["head"]).contains(&"UNINDEXED_SYMBOL"));
}

#[test]
fn diff_preserves_risk_when_the_evidence_limit_is_hit() {
    let used = go("v1", "api/Run().");
    let case = Case::new(
        Code::default().define(&used, FUNC, "func Run()"),
        Code::default().define(&go("v2", "api/Run()."), FUNC, "func Run(n int)"),
    )
    .project("demo/a", Code::default().uses("demo/a", &[&used]))
    .project("demo/b", Code::default().uses("demo/b", &[&used]));
    let result = diff(&case, 1);
    assert_eq!(
        result["build_impact"],
        json!(["demo/a", "demo/b"]),
        "{result}"
    );
    assert_eq!(result["truncated"], true);
    assert_eq!(result["coverage"], "partial");
    assert_eq!(
        repos(&result["compatibility"], "may_break"),
        ["demo/a", "demo/b"]
    );
}

#[test]
fn diff_compares_the_same_name_against_two_distinct_historical_pins() {
    let first = go("v1", "api/Run().");
    let second = go("v2", "api/Run().");
    let current = go("v3", "api/Run().");
    let unchanged = "func Run(n int)";
    let case = Case::new(
        Code::default().define(&first, FUNC, "func Run()"),
        Code::default().define(&current, FUNC, unchanged),
    )
    .project("demo/v1", Code::default().uses("demo/v1", &[&first]))
    .pinned(
        "demo/v2",
        Code::default().uses("demo/v2", &[&second]),
        json!({"demo/lib":APP}),
    );
    let previous = Code::default().define(&second, FUNC, unchanged);
    case.store.publish("middle",&json!({"version":1,"view":"middle","targets":[row("demo/lib",APP,"second",json!({}))]}),
        &BTreeMap::from([("second".into(),previous.batch)])).unwrap();
    let answer = diff(&case, 100);
    assert_eq!(answer["build_impact"], json!(["demo/v1"]), "{answer}");
    assert_eq!(
        repos(&answer["compatibility"], "no_break_found"),
        ["demo/v2"]
    );
    assert_eq!(
        answer["compatibility"]["no_break_found"][0]["uses_commit"],
        APP
    );
    assert_eq!(answer["compatibility"]["may_break"][0]["uses_commit"], OLD);
}

#[test]
fn an_unchanged_alias_spelling_can_hide_a_changed_underlying_type() {
    let alias = go("v1", "api/Value#");
    let lib = |v: &str, sig: &str| {
        let target = go(v, "internal/Base#");
        Code::default()
            .define(&go(v, "api/Value#"), ALIAS, "type Value = internal.Base")
            .mentions(&target)
            .define(&target, TYPE, sig)
    };
    let case = Case::new(lib("v1", "type Base int"), lib("v2", "type Base string"))
        .project("demo/user", Code::default().uses("demo/user", &[&alias]));
    let answer = diff(&case, 100);
    assert_eq!(
        repos(&answer["compatibility"], "may_break"),
        ["demo/user"],
        "{answer}"
    );
}

#[test]
fn partial_maps_cannot_clear_a_consumer_or_prove_a_removal() {
    let keep = go("v1", "log/Keep().");
    let gone = go("v1", "log/New().");
    let old = || {
        Code::default()
            .define(&keep, FUNC, "func Keep()")
            .define(&gone, FUNC, "func New()")
    };
    let new = || Code::default().define(&go("v2", "log/Keep()."), FUNC, "func Keep()");
    let app = || Code::default().uses("demo/app", &[&keep]);
    let gap = json!([{"code":"UNINDEXED","target":"demo/lib","detail":"missing source"}]);
    let mut case = Case::new(old(), new()).project("demo/app", app());
    case.targets[1]["gaps"] = gap.clone();
    let answer = case.run();
    assert_eq!(repos(&answer, "not_checked"), ["demo/app"]);
    assert!(repos(&answer, "no_break_found").is_empty());

    let mut case = Case::new(old(), new())
        .project("demo/app", app())
        .project(
            "demo/changed",
            Code::default().uses("demo/changed", &[&gone]),
        )
        .pinned("demo/current", Code::default(), json!({"demo/lib":NEW}));
    case.targets[0]["gaps"] = gap;
    let answer = case.run();
    assert_eq!(repos(&answer, "not_checked"), ["demo/app", "demo/current"]);
    assert_eq!(repos(&answer, "may_break"), ["demo/changed"]);
    assert!(repos(&answer, "breaks").is_empty());

    let answer = Case::new(Code::default(), new())
        .project("demo/app", app())
        .run();
    assert!(codes(&answer).contains(&"UNVERIFIED_BINDING"), "{answer}");
    assert_eq!(repos(&answer, "not_checked"), ["demo/app"]);
    let answer = Case::new(old(), Code::default())
        .project("demo/app", app())
        .run();
    assert!(codes(&answer).contains(&"UNINDEXED_SYMBOL"), "{answer}");
    assert_eq!(repos(&answer, "may_break"), ["demo/app"]);
    assert!(repos(&answer, "breaks").is_empty());
}

const DEP_OLD: &str = "4444444444444444444444444444444444444444";
const DEP_NEW: &str = "5555555555555555555555555555555555555555";

/// A name in another library, which the library uses too.
fn dep(version: &str, name: &str) -> String {
    go(version, name).replace("example.org/lib", "example.org/dep")
}

/// The other library at one commit, in a view of its own.
fn load_dep(case: &Case, commit: &str, mut code: Code) {
    let home = "file:demo/dep//main.go";
    for edge in &mut code.batch.edges {
        edge.dst = home.into();
    }
    for meta in &mut code.batch.symbol_meta {
        meta.def_file = home.into();
    }
    let view = format!("dep-{}", &commit[..4]);
    let targets = [row("demo/dep", commit, &view, json!({}))];
    let body = json!({"version": 1, "view": view, "targets": targets});
    let batches = BTreeMap::from([(view.clone(), code.batch)]);
    case.store.publish(&view, &body, &batches).unwrap();
}

/// A project uses `Keep` of the library at v1 and `Gone` of the other library at `now`. The new
/// version of the library uses `Stay` of the other library at `then`, which has no `Gone`.
fn dep_case(now: &str, then: &str) -> Case {
    let lib = |v: &str| Code::default().define(&go(v, "log/Keep()."), FUNC, "func Keep()");
    let new = lib("v2").uses("demo/lib", &[&dep(then, "api/Stay().")]);
    let app = Code::default().uses(
        "demo/app",
        &[&go("v1", "log/Keep()."), &dep(now, "api/Gone().")],
    );
    let pins = json!({"demo/lib": OLD, "demo/dep": DEP_OLD});
    let mut case = Case::new(lib("v1"), new).pinned("demo/app", app, pins);
    case.targets[0]["pins"] = json!({"demo/dep": DEP_NEW});
    case
}

fn dep_maps(case: &Case, now: &str, then: &str) {
    let stay = |v: &str| Code::default().define(&dep(v, "api/Stay()."), FUNC, "func Stay()");
    let old = stay(now).define(&dep(now, "api/Gone()."), FUNC, "func Gone()");
    load_dep(case, DEP_OLD, old);
    load_dep(case, DEP_NEW, stay(then));
}

#[test]
fn a_project_breaks_on_another_library_that_moves_along() {
    let case = dep_case("v1.9.0", "v1.10.0");
    dep_maps(&case, "v1.9.0", "v1.10.0");
    let answer = case.run();
    assert_eq!(
        changes(&answer, "breaks"),
        [pair("example.org/dep/api.Gone", "removed")]
    );
    let moves = json!([{"repo": "demo/dep", "uses_commit": DEP_OLD, "moves_to": DEP_NEW}]);
    assert_eq!(answer["breaks"][0]["also_moves"], moves);
    assert_eq!(codes(&answer), Vec::<&str>::new());
}

#[test]
fn a_library_never_moves_a_project_back() {
    for (now, then) in [
        ("v1.10.0", "v1.9.0"),
        ("v1.10.0", "v1.10.0-rc.1"),
        ("v1.10.0", "v1.10.0+incompatible"),
    ] {
        let case = dep_case(now, then);
        dep_maps(&case, now, then);
        let answer = case.run();
        assert_eq!(repos(&answer, "no_break_found"), ["demo/app"], "{answer}");
        assert!(answer["no_break_found"][0].get("also_moves").is_none());
    }
}

#[test]
fn an_unknown_order_counts_as_a_move() {
    for (now, then) in [("v1.10.0", "abc123"), ("abc123", "v1.9.0"), ("v1", "v2")] {
        let case = dep_case(now, then);
        dep_maps(&case, now, then);
        assert_eq!(repos(&case.run(), "breaks"), ["demo/app"], "{now} {then}");
    }
}

#[test]
fn the_other_library_tells_its_own_version() {
    // The new version of the library has a pin, but its map shows no use of the other library.
    for (now, then, list) in [
        ("v1.9.0", "v1.10.0", "breaks"),
        ("v1.10.0", "v1.9.0", "no_break_found"),
    ] {
        let mut case = dep_case(now, then);
        let new = Code::default().define(&go("v2", "log/Keep()."), FUNC, "func Keep()");
        case.batches.insert("new".into(), new.batch);
        dep_maps(&case, now, then);
        let answer = case.run();
        assert_eq!(repos(&answer, list), ["demo/app"], "{answer}");
    }
}

#[test]
fn a_library_that_moves_along_but_is_not_loaded_is_a_gap() {
    let case = dep_case("v1.9.0", "v1.10.0");
    let answer = case.run();
    assert_eq!(repos(&answer, "not_checked"), ["demo/app"], "{answer}");
    assert_eq!(codes(&answer), ["UNINDEXED"]);
    assert_eq!(answer["gaps"][0]["target"], "demo/dep");

    // With only the new version loaded, there is nothing to compare it with.
    let stay = Code::default().define(&dep("v1.10.0", "api/Stay()."), FUNC, "func Stay()");
    let gone = dep("v1.10.0", "api/Gone().");
    let case = dep_case("v1.9.0", "v1.10.0");
    load_dep(&case, DEP_NEW, stay.define(&gone, FUNC, "func Gone()"));
    let answer = case.run();
    assert_eq!(repos(&answer, "not_checked"), ["demo/app"], "{answer}");
}

#[test]
fn a_library_the_project_does_not_use_does_not_matter() {
    let mut case = dep_case("v1.9.0", "v1.10.0");
    dep_maps(&case, "v1.9.0", "v1.10.0");
    let mut app = Code::default().uses("demo/app", &[&go("v1", "log/Keep().")]);
    app.batch.between = Some(Vec::new());
    case.batches.insert("demo/app".into(), app.batch);
    let answer = case.run();
    assert_eq!(repos(&answer, "no_break_found"), ["demo/app"], "{answer}");
    assert!(answer["no_break_found"][0].get("also_moves").is_none());
}

#[test]
fn a_library_that_moves_along_is_not_shown_to_those_who_may_not_read_it() {
    let case = dep_case("v1.9.0", "v1.10.0");
    dep_maps(&case, "v1.9.0", "v1.10.0");
    case.publish();
    let allowed = BTreeSet::from(["demo/lib".into(), "demo/app".into()]);
    let answer = case.ask(100, &AuthorizedScope::from_repos(allowed));
    assert_eq!(repos(&answer, "not_checked"), ["demo/app"], "{answer}");
    let shown = answer.to_string();
    for hidden in ["demo/dep", "example.org/dep", DEP_NEW] {
        assert!(!shown.contains(hidden), "{hidden}: {answer}");
    }
}

#[test]
fn outside_go_each_package_keeps_its_own_copy() {
    let ts_dep = |v: &str, name: &str| ts(v, name).replace("@demo/lib", "@demo/dep");
    let lib = |v: &str| Code::default().define(&ts(v, "keep()."), FUNC, "function keep(): void");
    let new = lib("2.0.0").uses("demo/lib", &[&ts_dep("2.0.0", "stay().")]);
    let uses = [ts("1.0.0", "keep()."), ts_dep("1.0.0", "gone().")];
    let app = Code::default().uses("demo/app", &[&uses[0], &uses[1]]);
    let pins = json!({"demo/lib": OLD, "demo/dep": DEP_OLD});
    let mut case = Case::new(lib("1.0.0"), new).pinned("demo/app", app, pins);
    case.targets[0]["pins"] = json!({"demo/dep": DEP_NEW});
    let answer = case.run();
    assert_eq!(repos(&answer, "no_break_found"), ["demo/app"], "{answer}");
}

/// What happens to a project that uses `CounterOpts.Help`, where `CounterOpts` takes its fields from
/// another type and only its signature lists them.
fn borrowed_field(before: &str, after: &str) -> Value {
    let opts = |v: &str, kind: i32, signature: &str| {
        let code = Code::default().define(&go(v, "log/CounterOpts#"), kind, signature);
        code.define(&go(v, "log/Labels#"), TYPE, "type Labels map[string]string")
    };
    let app = Code::default().uses("demo/app", &[&go("v1", "log/CounterOpts#Help.")]);
    let new_kind = if after.contains("struct") {
        STRUCT
    } else {
        TYPE
    };
    Case::new(opts("v1", STRUCT, before), opts("v2", new_kind, after))
        .project("demo/app", app)
        .run()
}

#[test]
fn a_field_that_a_go_type_takes_from_another_is_compared() {
    let old =
        "type CounterOpts struct {\n    Name string\n    Help   string \"json:\\\"help\\\"\"\n}";
    for new in [
        old,
        "type CounterOpts struct {\n    Help string\n    Unit string\n}",
        "type CounterOpts struct {\n    Help string `json:\"h\"`\n}",
    ] {
        let answer = borrowed_field(old, new);
        assert_eq!(repos(&answer, "no_break_found"), ["demo/app"], "{answer}");
        assert_eq!(codes(&answer), Vec::<&str>::new());
    }
    for (new, list, change, after) in [
        (
            "type CounterOpts struct {\n    Name string\n}",
            "breaks",
            "member_removed",
            None,
        ),
        (
            "type CounterOpts struct {\n    Name string\n    base.Opts\n}",
            "may_break",
            "member_removed",
            None,
        ),
        (
            "type CounterOpts struct {\n    Help []string\n}",
            "may_break",
            "signature_changed",
            Some("struct field Help []string"),
        ),
    ] {
        let answer = borrowed_field(old, new);
        let name = "example.org/lib/log.CounterOpts.Help";
        assert_eq!(changes(&answer, list), [pair(name, change)]);
        let shown = &answer[list][0]["names"][0];
        assert_eq!(shown["before"], "struct field Help string");
        assert_eq!(shown["after"].as_str(), after);
    }
}

#[test]
fn a_field_that_cannot_be_read_from_the_signature_is_a_gap() {
    let old = "type CounterOpts struct {\n    Help string\n}";
    for (before, after) in [
        ("type CounterOpts struct {\n    Name string\n}", old),
        ("type CounterOpts struct {\n    Help string", old),
        ("type CounterOpts struct {\n    Help, Name string\n}", old),
        (old, "type CounterOpts int"),
    ] {
        let answer = borrowed_field(before, after);
        assert!(codes(&answer).contains(&"UNINDEXED_SYMBOL"), "{answer}");
        assert_eq!(repos(&answer, "no_break_found"), Vec::<String>::new());
    }
}

const FIELD: i32 = 15;

/// `Config` with this body, and the field `Name` if `named`.
fn config(v: &str, body: &str, named: bool) -> Code {
    let text = format!("type Config struct {{\n{body}\n}}");
    let code = Code::default().define(&go(v, "log/Config#"), STRUCT, &text);
    let code = code.define(&go(v, "log/New()."), FUNC, "func New() *Config");
    match named {
        true => code.define(
            &go(v, "log/Config#Name."),
            FIELD,
            "struct field Name string",
        ),
        false => code,
    }
}

/// The list that a project is in which uses `Config.Name` and what else `code` says.
fn list_of(old: Code, new: Code, code: Code) -> (String, Value) {
    let app = code.uses("demo/app", &[&go("v1", "log/Config#Name.")]);
    let answer = Case::new(old, new).project("demo/app", app).run();
    let lists = ["breaks", "may_break", "not_checked", "no_break_found"];
    let list = lists.into_iter().find(|l| !repos(&answer, l).is_empty());
    (list.unwrap().to_string(), answer)
}

#[test]
fn a_removed_field_breaks_a_project_unless_an_included_type_may_have_it() {
    let named = || config("v1", "    Name string", true);
    let base = |code: Code, body: &str| {
        let text = format!("type Base struct {{\n{body}\n}}");
        code.define(&go("v2", "log/Base#"), STRUCT, &text)
    };
    let label = go("v2", "log/Base#Name.");
    for (new, list) in [
        (config("v2", "    Label string", false), "breaks"),
        // The included type is known, and has no such field either.
        (
            base(config("v2", "    *Base", false), "    A int"),
            "breaks",
        ),
        (
            base(config("v2", "    *Base", false), "    Name string"),
            "may_break",
        ),
        (
            base(config("v2", "    *Base", false), "    A int").define(
                &label,
                METHOD,
                "func (Base).Name() string",
            ),
            "may_break",
        ),
        // Nothing is known about these.
        (config("v2", "    *Base", false), "may_break"),
        (
            config("v2", "    other.Base \"yaml:\\\",inline\\\"\"", false),
            "may_break",
        ),
        (config("v2", "    A, B int", false), "may_break"),
        (
            Code::default().define(&go("v2", "log/New()."), FUNC, "func New() int"),
            "may_break",
        ),
    ] {
        let (found, answer) = list_of(named(), new, Code::default());
        assert_eq!(found, list, "{answer}");
        let name = &answer[list][0]["names"][0];
        assert_eq!(name["change"], "member_removed");
        assert_eq!(name["certain"], list == "breaks");
    }
    let mut cut = config("v2", "    Label string", false);
    cut.batch.symbol_meta[0].sig_truncated = true;
    assert_eq!(list_of(named(), cut, Code::default()).0, "may_break");
}

#[test]
fn a_skipped_library_file_can_give_a_type_a_method_only_if_it_names_both() {
    let certain = |path: &str, package: &str, words: &[&str], flag: &str| {
        let old = config("v1", "    Name string", true);
        let mut new = Code::within("log/").define(&go("v2", "log/"), 35, "package log");
        let body = "type Config struct{ Label string }";
        new = new.define(&go("v2", "log/Config#"), STRUCT, body);
        new = new.define(&go("v2", "log/New()."), FUNC, "func New() *Config");
        new.batch.skipped_files.push(SkippedFileRecord {
            path: path.into(),
            package_name: package.into(),
            identifiers: words.iter().map(|w| w.to_string()).collect(),
            flags: vec![flag.into()],
            ..SkippedFileRecord::default()
        });
        list_of(old, new, Code::default()).0 == "breaks"
    };
    let both = ["Config", "Name"];
    assert!(!certain("log/a_windows.go", "log", &both, ""));
    assert!(certain("log/a_windows.go", "log", &["Name"], ""));
    assert!(certain("log/a_windows.go", "log", &["Config"], ""));
    // A program and a test in the same folder are not part of the package.
    assert!(certain("log/generate.go", "main", &both, ""));
    assert!(certain("log/a_windows_test.go", "log", &both, ""));
    // Not even its package is known.
    assert!(!certain("log/a_windows.go", "", &both, ""));
    assert!(!certain("log/a_windows.go", "", &[], "oversized_or_binary"));
}

#[test]
fn a_removed_method_breaks_a_project_if_its_type_brings_no_others() {
    let answer = |after: &str, kind: i32| {
        let used = go("v1", "log/Time#Add().");
        let old = Code::default()
            .define(&go("v1", "log/Time#"), TYPE, "type Time int64")
            .define(&used, METHOD, "func (Time).Add(d int) Time");
        let new = Code::default().define(&go("v2", "log/Time#"), kind, after);
        let app = Code::default().uses("demo/app", &[&used]);
        Case::new(old, new).project("demo/app", app).run()
    };
    for (after, kind, list) in [
        ("type Time int64", TYPE, "breaks"),
        ("type Time other.Time", TYPE, "may_break"),
        ("type Time interface{ Sub() }", INTERFACE, "breaks"),
        ("type Time interface{ Clock }", INTERFACE, "may_break"),
    ] {
        let answer = answer(after, kind);
        assert_eq!(repos(&answer, list), ["demo/app"], "{answer}");
    }
}

#[test]
fn a_removed_field_may_still_be_there_through_a_type_that_included_it() {
    // `Outer` included `Config`, so `outer.Name` was `Config.Name`. Now it has its own.
    let outer = |v: &str, body: &str, code: Code| {
        let text = format!("type Outer struct {{\n{body}\n}}");
        code.define(&go(v, "log/Outer#"), STRUCT, &text)
    };
    for (after, list) in [("    Name string", "may_break"), ("    *Config", "breaks")] {
        let old = outer("v1", "    *Config", config("v1", "    Name string", true));
        let new = outer("v2", after, config("v2", "    Label string", false));
        let (found, answer) = list_of(old, new, Code::default());
        assert_eq!(found, list, "{answer}");
    }
}

#[test]
fn a_type_of_the_project_can_get_a_removed_field_elsewhere() {
    let own =
        |name: &str| format!("scip:scip-go gomod example.org/app v1 `example.org/app`/{name}#");
    let answer = |types: &[(&str, &str)]| {
        let old = config("v1", "    Name string", true);
        let mut code = Code::default();
        for (name, body) in types {
            let text = format!("type {name} struct {{\n{body}\n}}");
            code = code.define(&own(name), STRUCT, &text);
            let edge = code.batch.edges.last_mut().unwrap();
            edge.dst = "file:demo/app//main.go".into();
            edge.proof["path"] = json!("main.go");
            code.batch.symbol_meta.last_mut().unwrap().def_file = edge.dst.clone();
        }
        list_of(old, config("v2", "    Label string", false), code).0
    };
    for (types, list) in [
        (&[("App", "    log.Config\n    Port int")][..], "breaks"),
        (&[("App", "    Other\n    Third")], "breaks"),
        (&[("App", "    log.Config\n    Other")], "may_break"),
        (
            &[("App", "    Mid\n    Other"), ("Mid", "    *log.Config")],
            "may_break",
        ),
        (&[("App", "    A, B int")], "may_break"),
    ] {
        assert_eq!(answer(types), list, "{types:?}");
    }
}

#[test]
fn a_removed_field_may_not_matter_if_the_project_now_gets_another_type() {
    let now = |signature: &str| {
        let text = "type Config struct {\n    Label string\n}";
        Code::default()
            .define(&go("v2", "log/Config#"), STRUCT, text)
            .define(&go("v2", "log/New()."), FUNC, signature)
    };
    let uses_new = || Code::default().uses("demo/app", &[&go("v1", "log/New().")]);
    for (signature, code, list) in [
        ("func New() *Other", uses_new(), "may_break"),
        // What the function takes makes no difference, or the project doesn't call it.
        ("func New(level int) *Config", uses_new(), "breaks"),
        ("func New() *Other", Code::default(), "breaks"),
        ("var New int", uses_new(), "may_break"),
        ("", uses_new(), "may_break"),
    ] {
        let old = config("v1", "    Name string", true);
        let (found, answer) = list_of(old, now(signature), code);
        assert_eq!(found, list, "{answer}");
    }
}

/// What `demo/app` gets if `log.New` or the method `log.Config.New` changes its signature. The name
/// is used at every `.New` in `source`.
struct Called {
    old: Code,
    new: Code,
    app: Code,
    text: String,
    /// The code of `main_windows.go`, which is not in the map.
    outside: Option<&'static str>,
}

impl Called {
    fn new(symbol: &str, before: &str, after: &str, source: &str) -> Self {
        let text = format!("package app\n\nfunc app() {{\n{source}\n}}\n");
        let mut app = Code::default();
        for (line, code) in text.lines().enumerate() {
            for (column, _) in code.match_indices(".New") {
                app = app.uses("demo/app", &[&go("v1", symbol)]);
                let edge = app.batch.edges.last_mut().unwrap();
                edge.proof["range"] = json!([line, column + 1, line, column + 4]);
            }
        }
        let kind = if symbol.contains('#') { METHOD } else { FUNC };
        let lib = |v: &str, signature: &str| {
            Code::within("log/")
                .define(&go(v, "log/"), 35, "package log")
                .define(&go(v, symbol), kind, signature)
        };
        Self {
            old: lib("v1", before),
            new: lib("v2", after),
            app,
            text,
            outside: None,
        }
    }

    fn list(mut self) -> (&'static str, Value) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("main.go"), &self.text).unwrap();
        if let Some(code) = self.outside {
            std::fs::write(dir.path().join("main_windows.go"), code).unwrap();
            self.app.batch.skipped_files.push(SkippedFileRecord {
                path: "main_windows.go".into(),
                language: "go".into(),
                package_name: "app".into(),
                identifiers: vec!["New".into()],
                imports: vec!["example.org/lib/log".into()],
                ..SkippedFileRecord::default()
            });
        }
        let case = Case::new(self.old, self.new).project("demo/app", self.app);
        case.publish();
        let key = case.store.repos().unwrap().key("demo/app");
        case.store.put_text(&key, APP, dir.path()).unwrap();
        let answer = case.ask(500, &AuthorizedScope::unrestricted_local());
        let lists = ["breaks", "may_break", "not_checked", "no_break_found"];
        let list = lists.into_iter().find(|l| !repos(&answer, l).is_empty());
        (list.unwrap(), answer)
    }
}

#[test]
fn how_a_project_calls_a_function_decides_whether_it_breaks() {
    for (before, after, source, list) in [
        ("(a int)", "(a, b int)", "log.New(1)", "breaks"),
        (
            "(a int)",
            "(a int, o ...Option)",
            "log.New(1)",
            "no_break_found",
        ),
        ("(a int)", "(b int)", "f(log.New)", "no_break_found"),
        ("(a int)", "(a string)", "log.New(1)", "may_break"),
        ("(a int)", "(a int) error", "log.New(1)", "no_break_found"),
        ("() int", "() (int, error)", "x := log.New()", "breaks"),
        // One use that is not a call is enough.
        (
            "(a int)",
            "(a int, o ...Option)",
            "log.New(1); f(log.New)",
            "may_break",
        ),
        ("(a int)", "(a, b int)", "f(log.New)", "may_break"),
        (
            "(a ...int)",
            "(a int)",
            "log.New(1); log.New(1, 2)",
            "breaks",
        ),
        // Not a file that Go accepts.
        ("(a int)", "(a, b int)", "log.New(1", "may_break"),
    ] {
        let signature = |rest: &str| format!("func New{rest}");
        let (before, after) = (signature(before), signature(after));
        let called = Called::new("log/New().", &before, &after, source);
        let (found, answer) = called.list();
        assert_eq!(found, list, "{before} {after} {source}: {answer}");
    }
}

#[test]
fn the_names_of_parameters_make_no_difference() {
    let answer = |before: &str, after: &str| {
        let used = go("v1", "log/File#Read().");
        let old = Code::default().define(&used, METHOD, before);
        let new = Code::default().define(&go("v2", "log/File#Read()."), METHOD, after);
        let app = Code::default().uses("demo/app", &[&used]);
        let answer = Case::new(old, new).project("demo/app", app).run();
        repos(&answer, "no_break_found") == ["demo/app"]
    };
    let before = "func (*File).Read(p []byte) (n int, err error)";
    assert!(answer(before, "func (*File).Read(b []byte) (int, error)"));
    assert!(!answer(
        before,
        "func (*File).Read(p []byte) (n int, err Error)"
    ));
    assert!(!answer(
        before,
        "func (File).Read(p []byte) (n int, err error)"
    ));
}

#[test]
fn only_the_places_that_may_break_are_shown() {
    let (before, after) = ("func New(a ...int)", "func New(a int)");
    let source = "log.New(1)\nlog.New()\nlog.New(2)\nlog.New(1, 2)";
    let (list, answer) = Called::new("log/New().", before, after, source).list();
    assert_eq!(list, "breaks");
    let name = &answer["breaks"][0]["names"][0];
    assert_eq!(name["certain"], true);
    assert_eq!(name["uses"], 2);
    let lines = name["used_at"].as_array().unwrap().iter();
    assert_eq!(lines.map(|l| &l["line"]).collect::<Vec<_>>(), [5, 7]);
}

#[test]
fn a_call_is_not_judged_without_the_text_that_the_map_was_made_from() {
    let called = || {
        let signatures = ("func New(a int)", "func New(a int, o ...Option)");
        Called::new("log/New().", signatures.0, signatures.1, "log.New(1)")
    };
    let mut other = called();
    other.text = other.text.replace("log.New", "logs.New");
    assert_eq!(other.list().0, "may_break");
    // No text at all.
    let Called { old, new, app, .. } = called();
    let answer = Case::new(old, new).project("demo/app", app).run();
    assert_eq!(repos(&answer, "may_break"), ["demo/app"]);
    // A signature that was cut off.
    let mut cut = called();
    cut.new.batch.symbol_meta[1].sig_truncated = true;
    assert_eq!(cut.list().0, "may_break");
}

#[test]
fn a_function_that_takes_a_changed_type_is_not_cleared_by_its_calls() {
    let (before, after) = ("func New(a Level)", "func New(a Level, o ...Option)");
    let list = |level: &str| {
        let mut called = Called::new("log/New().", before, after, "log.New(l)");
        called.old = called
            .old
            .define(&go("v1", "log/Level#"), TYPE, "type Level int");
        called.new = called.new.define(&go("v2", "log/Level#"), TYPE, level);
        called.list().0
    };
    assert_eq!(list("type Level int"), "no_break_found");
    assert_eq!(list("type Level string"), "may_break");
}

#[test]
fn a_changed_method_breaks_its_callers_but_never_clears_them() {
    let list = |after: &str, change: &dyn Fn(&mut Called)| {
        let before = "func (Config).New(a int)";
        let mut called = Called::new("log/Config#New().", before, after, "x.New(1)");
        let ty = |code: Code, v: &str| {
            let base = code.define(&go(v, "log/Config#"), STRUCT, "type Config struct{}");
            base.define(&go(v, "log/Outer#"), STRUCT, "type Outer struct{ Config }")
        };
        called.old = ty(called.old, "v1");
        called.new = ty(called.new, "v2");
        change(&mut called);
        called.list().0
    };
    let more = "func (Config).New(a, b int)";
    assert_eq!(list(more, &|_| {}), "breaks");
    // An interface somewhere may ask for the method as it was.
    let optional = "func (Config).New(a int, o ...Option)";
    assert_eq!(list(optional, &|_| {}), "may_break");

    // `Outer` has a method of its own now, and `x` may be an `Outer`.
    let own = |called: &mut Called| {
        let new = std::mem::take(&mut called.new);
        called.new = new.define(
            &go("v2", "log/Outer#New()."),
            METHOD,
            "func (Outer).New(a int)",
        );
    };
    assert_eq!(list(more, &own), "may_break");
    let field = |called: &mut Called| {
        let new = std::mem::take(&mut called.new);
        let text = "type Other struct{ New func(int) }";
        called.new = new.define(&go("v2", "log/Other#"), STRUCT, text);
    };
    assert_eq!(list(more, &field), "may_break");
    let outer = |called: &mut Called| {
        let mut metas = called.new.batch.symbol_meta.iter_mut();
        let outer = metas.find(|m| m.join_key.ends_with("Outer#")).unwrap();
        outer.signature = "type Outer struct{ Config; Other }".into();
    };
    assert_eq!(list(more, &outer), "may_break");
    // `x` may come from this function.
    let source = |called: &mut Called| {
        let get = |v: &str| go(v, "log/Get().");
        let old = std::mem::take(&mut called.old);
        called.old = old.define(&get("v1"), FUNC, "func Get() Config");
        let new = std::mem::take(&mut called.new);
        called.new = new.define(&get("v2"), FUNC, "func Get() Better");
        let app = std::mem::take(&mut called.app);
        called.app = app.uses("demo/app", &[&get("v1")]);
    };
    assert_eq!(list(more, &source), "may_break");
}

#[test]
fn a_file_outside_the_map_may_call_a_changed_function() {
    let code = "package app\nimport \"example.org/lib/log\"\nvar x = log.New(1)";
    let (before, after) = ("func New(a int)", "func New(a, b int)");
    let mut called = Called::new("log/New().", before, after, "");
    called.app = called.app.uses("demo/app", &[&go("v1", "log/")]);
    called.outside = Some(code);
    let (list, answer) = called.list();
    assert_eq!(list, "not_checked", "{answer}");
}

#[test]
fn a_file_outside_the_map_uses_a_method_only_after_a_dot() {
    let list = |code: &'static str, change: &dyn Fn(&mut Called)| {
        let before = "func (Config).New(a int)";
        let after = "func (Config).New(a, b int)";
        let mut called = Called::new("log/Config#New().", before, after, "");
        called.app = called.app.uses("demo/app", &[&go("v1", "log/")]);
        called.outside = Some(code);
        change(&mut called);
        let (list, answer) = called.list();
        assert_eq!(answer["checked"]["files_outside_maps"], 1, "{answer}");
        list
    };
    let package = "package app\nimport \"example.org/errors\"\nvar x = errors.New(1)";
    let same = |_: &mut Called| {};
    for (code, expected) in [
        (package, "no_break_found"),
        ("package app\nvar New = 1", "no_break_found"),
        ("package app\nvar y = x.New(1)", "not_checked"),
        ("package app\nvar y = errors.New(1)", "not_checked"),
        ("package app\nvar x = New(", "not_checked"),
    ] {
        assert_eq!(list(code, &same), expected, "{code}");
    }
    // Another file of the project has a variable called `errors`.
    let variable = |called: &mut Called| {
        let app = std::mem::take(&mut called.app);
        let own = "scip:scip-go gomod example.org/app v1 `example.org/app`/errors.";
        let mut app = app.define(own, 61, "var errors Config");
        let edge = app.batch.edges.last_mut().unwrap();
        edge.dst = "file:demo/app//main.go".into();
        edge.proof["path"] = json!("main.go");
        app.batch.symbol_meta.last_mut().unwrap().def_file = edge.dst.clone();
        called.app = app;
    };
    assert_eq!(list(package, &variable), "not_checked");
    // These are not variables: a function, a field and a package.
    for own in ["app`/errors().", "app`/State#errors.", "app/errors`/"] {
        let other = |called: &mut Called| {
            let own = format!("scip:scip-go gomod example.org/app v1 `example.org/{own}");
            let app = std::mem::take(&mut called.app);
            let mut app = app.define(&own, 0, "errors");
            let edge = app.batch.edges.last_mut().unwrap();
            edge.dst = "file:demo/app//main.go".into();
            edge.proof["path"] = json!("main.go");
            app.batch.symbol_meta.last_mut().unwrap().def_file = edge.dst.clone();
            called.app = app;
        };
        assert_eq!(list(package, &other), "no_break_found", "{own}");
    }
    // The file can't be read at all.
    let mut called = Called::new(
        "log/Config#New().",
        "func (Config).New(a int)",
        "func (Config).New()",
        "",
    );
    called.app = called.app.uses("demo/app", &[&go("v1", "log/")]);
    called.app.batch.skipped_files.push(SkippedFileRecord {
        path: "big.go".into(),
        flags: vec!["oversized_or_binary".into()],
        ..SkippedFileRecord::default()
    });
    assert_eq!(called.list().0, "not_checked");
}

/// `log.Level` with a method, under any name, and functions that mention it.
fn level(v: &str, name: &str, method: &str) -> Code {
    Code::default()
        .define(&go(v, "log/"), 35, "package log")
        .define(&go(v, "app/"), 35, "package app")
        .define(
            &go(v, &format!("log/{name}#")),
            TYPE,
            &format!("type {name} int"),
        )
        .define(
            &go(v, &format!("log/{name}#Set().")),
            METHOD,
            &format!("func (*{name}).Set({method}) *{name}"),
        )
        .define(
            &go(v, "log/New()."),
            FUNC,
            &format!("func New(l ...{name}) *{name}"),
        )
        .define(
            &go(v, "app/Get()."),
            FUNC,
            &format!("func Get() map[string]log.{name}"),
        )
}

#[test]
fn a_renamed_type_breaks_only_the_projects_that_name_it() {
    let used = ["log/New().", "log/Level#Set().", "app/Get()."].map(|n| go("v1", n));
    let used: Vec<&str> = used.iter().map(String::as_str).collect();
    let ty = go("v1", "log/Level#");
    let answer = |new: Code| {
        Case::new(level("v1", "Level", "s string"), new)
            .project("demo/app", Code::default().uses("demo/app", &used))
            .project("demo/names", Code::default().uses("demo/names", &[&ty]))
            .run()
    };
    let renamed = answer(level("v2", "Severity", "s string"));
    assert_eq!(repos(&renamed, "no_break_found"), ["demo/app"], "{renamed}");
    assert_eq!(repos(&renamed, "breaks"), ["demo/names"], "{renamed}");
    assert_eq!(renamed["coverage"], "indexed_scope");

    let other = |v: &str| go(v, "log/Other#");
    let twin = |code: Code, v: &str| {
        let code = code.define(&other(v), TYPE, "type Other int");
        let set = go(v, "log/Other#Set().");
        code.define(&set, METHOD, "func (*Other).Set(s string) *Other")
    };
    let from = |old: Code| {
        Case::new(old, level("v2", "Severity", "s string"))
            .project("demo/app", Code::default().uses("demo/app", &used))
            .run()
    };
    let mut cut = level("v1", "Level", "s string");
    cut.batch.symbol_meta[2].sig_truncated = true;
    assert_eq!(repos(&from(cut), "may_break"), ["demo/app"]);
    // Either of the two could have the new name.
    let two = from(twin(level("v1", "Level", "s string"), "v1"));
    assert_eq!(repos(&two, "may_break"), ["demo/app"], "{two}");
    // A type that looks the same but is still there has nothing to do with it.
    let new = twin(level("v2", "Severity", "s string"), "v2");
    let both = Case::new(twin(level("v1", "Level", "s string"), "v1"), new)
        .project("demo/app", Code::default().uses("demo/app", &used))
        .run();
    assert_eq!(repos(&both, "no_break_found"), ["demo/app"], "{both}");
    for new in [
        // More changed than the name.
        level("v2", "Severity", "s int"),
        level("v2", "Severity", "s string").define(
            &go("v2", "log/Severity#Get()."),
            METHOD,
            "func (Severity).Get()",
        ),
        // Either of the two could be the old one.
        level("v2", "Severity", "s string")
            .define(&other("v2"), TYPE, "type Other int")
            .define(
                &go("v2", "log/Other#Set()."),
                METHOD,
                "func (*Other).Set(s string) *Other",
            ),
    ] {
        let answer = answer(new);
        assert_eq!(repos(&answer, "may_break"), ["demo/app"], "{answer}");
        assert_eq!(repos(&answer, "breaks"), ["demo/names"], "{answer}");
    }
}

#[test]
fn a_type_can_include_one_that_got_another_name() {
    let file = |v: &str, name: &str| {
        let text = format!("type File struct{{ {name} }}");
        let code = level(v, name, "s string").define(&go(v, "log/File#"), STRUCT, &text);
        code.includes(&go(v, &format!("log/{name}#")))
    };
    let app = Code::default().uses("demo/app", &[&go("v1", "log/File#")]);
    let answer = Case::new(file("v1", "Level"), file("v2", "Severity"))
        .project("demo/app", app)
        .run();
    assert_eq!(repos(&answer, "no_break_found"), ["demo/app"], "{answer}");
}

#[test]
fn a_type_that_moved_or_includes_another_is_not_a_renamed_one() {
    let used = go("v1", "log/New().");
    let answer = |old: Code, new: Code| {
        let get = |code: Code, v: &str, ty: &str| {
            let signature = format!("func New() *{ty}");
            code.define(&go(v, "log/New()."), FUNC, &signature)
        };
        let app = Code::default().uses("demo/app", &[&used]);
        let case = Case::new(get(old, "v1", "Level"), get(new, "v2", "Severity"));
        let answer = case.project("demo/app", app).run();
        repos(&answer, "no_break_found") == ["demo/app"]
    };
    let ty = |v: &str, name: &str, other: &str| {
        let text = format!("type {} struct{{ base.Base }}", &name[4..name.len() - 1]);
        let code = Code::default().define(&go(v, name), STRUCT, &text);
        code.includes(&go(v, other))
    };
    let old = || ty("v1", "log/Level#", "base/Base#");
    assert!(answer(old(), ty("v2", "log/Severity#", "base/Base#")));
    assert!(!answer(old(), ty("v2", "app/Severity#", "base/Base#")));
    // `base` is another package now.
    assert!(!answer(old(), ty("v2", "log/Severity#", "x/Base#")));
}

#[test]
fn a_skipped_library_file_can_give_a_type_a_borrowed_field_as_a_method() {
    let list = |words: &[&str], gaps: Value| {
        let opts = |v: &str, body: &str| {
            let text = format!("type CounterOpts struct{{ {body} }}");
            Code::within("log/").define(&go(v, "log/CounterOpts#"), STRUCT, &text)
        };
        let mut new = opts("v2", "Name string");
        new.batch.skipped_files.push(SkippedFileRecord {
            path: "log/a_windows.go".into(),
            identifiers: words.iter().map(|w| w.to_string()).collect(),
            ..SkippedFileRecord::default()
        });
        let app = Code::default().uses("demo/app", &[&go("v1", "log/CounterOpts#Help.")]);
        let case = Case::new(opts("v1", "Name string; Help string"), new);
        let mut case = case.project("demo/app", app);
        case.targets[0]["gaps"] = gaps;
        let answer = case.run();
        repos(&answer, "breaks") == ["demo/app"]
    };
    assert!(list(&["Help"], json!([])));
    assert!(!list(&["Help", "CounterOpts"], json!([])));
    // Something is missing from the map of the new version.
    let gap = json!([{"code": "MISSING", "target": "demo/lib", "detail": "x"}]);
    assert!(!list(&["Help"], gap));
}

#[test]
fn types_can_include_each_other() {
    let base = |v: &str| {
        let code = config(v, "    *Base", v == "v1");
        code.define(&go(v, "log/Base#"), STRUCT, "type Base struct{ *Config }")
    };
    let (list, answer) = list_of(base("v1"), base("v2"), Code::default());
    assert_eq!(list, "breaks", "{answer}");
}

#[test]
fn an_included_type_can_have_text_after_it() {
    let code = |v: &str| {
        let (file, field) = (go(v, "log/File#"), go(v, "log/File#Base."));
        let text = "type File struct {\n    Base \"yaml:\\\",inline\\\"\"\n}";
        Code::default()
            .define(&go(v, "log/Base#"), STRUCT, "type Base struct{ A int }")
            .define(&file, STRUCT, text)
            .define(&field, FIELD, "struct field Base Base")
    };
    let close = go("v1", "log/Base#Close().");
    let old = code("v1").define(&close, METHOD, "func (Base).Close() error");
    let answer = unnamed_type(old, code("v2"));
    let open = pair("example.org/lib/log.Open", "uses_changed_type");
    assert_eq!(changes(&answer, "may_break"), [open]);
}

#[test]
fn a_borrowed_field_of_a_changed_type_may_break() {
    let opts = |v: &str, labels: &str| {
        let text = "type CounterOpts struct {\n    Const Label_Set\n    Help string\n}";
        let code = Code::default().define(&go(v, "log/CounterOpts#"), STRUCT, text);
        code.define(&go(v, "log/Label_Set#"), TYPE, labels)
    };
    let answer = Case::new(
        opts("v1", "type Label_Set map[string]string"),
        opts("v2", "type Label_Set []string"),
    )
    .project(
        "demo/app",
        Code::default().uses("demo/app", &[&go("v1", "log/CounterOpts#Const.")]),
    )
    .project(
        "demo/safe",
        Code::default().uses("demo/safe", &[&go("v1", "log/CounterOpts#Help.")]),
    )
    .run();
    let name = "example.org/lib/log.CounterOpts.Const";
    assert_eq!(
        changes(&answer, "may_break"),
        [pair(name, "uses_changed_type")]
    );
    assert_eq!(repos(&answer, "no_break_found"), ["demo/safe"], "{answer}");
}

#[test]
fn a_changed_name_in_a_library_that_moves_along_may_break() {
    let mut case = dep_case("v1.9.0", "v1.10.0");
    let names = ["api/Gone().", "api/Other()."];
    let api = |v: &str, signature: &str| {
        let code = Code::default().define(&dep(v, names[0]), FUNC, signature);
        code.define(&dep(v, names[1]), FUNC, signature)
    };
    load_dep(&case, DEP_OLD, api("v1.9.0", "func(int)"));
    load_dep(&case, DEP_NEW, api("v1.10.0", "func(string)"));
    let [gone, other] = names.map(|name| dep("v1.9.0", name));
    let app = Code::default().uses("demo/app", &[&go("v1", "log/Keep()."), &gone, &other]);
    case.batches.insert("demo/app".into(), app.batch);
    let answer = case.run();
    assert_eq!(changes(&answer, "may_break").len(), 2, "{answer}");
    assert_eq!(answer["truncated"], false);

    let answer = case.ask(1, &AuthorizedScope::unrestricted_local());
    assert_eq!(changes(&answer, "may_break").len(), 1, "{answer}");
    assert_eq!(answer["truncated"], true);
}

#[test]
fn only_a_whole_struct_lists_fields() {
    let text = "type CounterOpts struct {\n    Help string\n}";
    let answer = |kind: i32, text: &str, cut: bool| {
        let lib = |v: &str| {
            let mut code = Code::default().define(&go(v, "log/CounterOpts#"), kind, text);
            code.batch.symbol_meta[0].sig_truncated = cut;
            code.batch.symbol_meta[0].ast_hash = "the same".into();
            code
        };
        let app = Code::default().uses("demo/app", &[&go("v1", "log/CounterOpts#Help.")]);
        Case::new(lib("v1"), lib("v2"))
            .project("demo/app", app)
            .run()
    };
    let map = text.replace("struct", "map[string]struct");
    for (kind, text, cut, list) in [
        (STRUCT, text, false, "no_break_found"),
        (STRUCT, text, true, "not_checked"),
        (TYPE, map.as_str(), false, "not_checked"),
    ] {
        let answer = answer(kind, text, cut);
        assert_eq!(repos(&answer, list), ["demo/app"], "{answer}");
    }
}

#[test]
fn an_answer_says_what_it_rests_on() {
    let gone = go("v1", "log/New().");
    let kept = go("v1", "log/Keep().");
    let old = Code::default()
        .define(&gone, FUNC, "func New()")
        .define(&kept, FUNC, "func Keep()");
    let new = Code::default().define(&go("v2", "log/Keep()."), FUNC, "func Keep()");
    let app = |repo: &str, name: Option<&str>| {
        let mut app = Code::default().uses(repo, &[&kept]);
        if let Some(name) = name {
            app.batch.skipped_files.push(SkippedFileRecord {
                path: "main_windows.go".into(),
                language: "go".into(),
                package_name: "main".into(),
                imports: vec!["example.org/lib/log".into()],
                identifiers: vec![name.into()],
                ..SkippedFileRecord::default()
            });
        }
        app
    };
    let case = Case::new(old, new)
        .project("demo/plain", app("demo/plain", None))
        .project("demo/safe", app("demo/safe", Some("Keep")))
        .project("demo/unsure", app("demo/unsure", Some("New")))
        .pinned("demo/current", Code::default(), json!({"demo/lib": NEW}));
    let answer = case.run();
    let checked = &answer["checked"];
    assert_eq!(checked["compared"], 3, "{answer}");
    assert_eq!(checked["files_outside_maps"], 2);
    assert_eq!(checked["may_use_a_changed_name"], 1);
    let note = checked["note"].as_str().unwrap();
    assert!(note.contains("uses now: 3."), "{note}");
    assert!(note.contains("may use it: 1,"), "{note}");

    // Nothing that a caller may not read is counted.
    for (repo, files) in [("demo/plain", 0), ("demo/safe", 1)] {
        let allowed = BTreeSet::from(["demo/lib".into(), repo.into()]);
        let answer = case.ask(100, &AuthorizedScope::from_repos(allowed));
        let checked = &answer["checked"];
        assert_eq!(checked["compared"], 1, "{answer}");
        assert_eq!(checked["files_outside_maps"], files);
        assert_eq!(checked["may_use_a_changed_name"], 0);
        let note = checked["note"].as_str().unwrap();
        assert_eq!(note.contains("left out"), files > 0, "{note}");
    }
}

#[test]
fn a_file_counts_once_even_if_two_libraries_change() {
    let mut case = dep_case("v1.9.0", "v1.10.0");
    dep_maps(&case, "v1.9.0", "v1.10.0");
    let old = Code::default().define(&go("v1", "log/Lost()."), FUNC, "func Lost()");
    let mut case_old = Case::new(old, Code::default());
    std::mem::swap(&mut case.store, &mut case_old.store);
    dep_maps(&case, "v1.9.0", "v1.10.0");
    let mut app = Code::default().uses(
        "demo/app",
        &[&go("v1", "log/Lost()."), &dep("v1.9.0", "api/Stay().")],
    );
    app.batch.skipped_files.push(SkippedFileRecord {
        path: "main_windows.go".into(),
        language: "go".into(),
        package_name: "main".into(),
        imports: vec!["example.org/lib/log".into()],
        identifiers: vec!["Lost".into()],
        ..SkippedFileRecord::default()
    });
    case.batches.insert("demo/app".into(), app.batch);
    let answer = case.run();
    assert_eq!(repos(&answer, "breaks"), ["demo/app"], "{answer}");
    assert!(answer["breaks"][0]["also_moves"].is_array(), "{answer}");
    let checked = &answer["checked"];
    assert_eq!(checked["files_outside_maps"], 1, "{answer}");
    assert_eq!(checked["may_use_a_changed_name"], 1, "{answer}");
}

#[test]
fn only_compiler_maps_count_as_searched() {
    let lib = |v: &str| Code::default().define(&go(v, "log/Keep()."), FUNC, "func Keep()");
    let app = Code::default().uses("demo/app", &[&go("v2", "log/Keep().")]);
    let mut case =
        Case::new(lib("v1"), lib("v2")).pinned("demo/app", app, json!({"demo/lib": NEW}));
    let mut unmapped = row("demo/unmapped", APP, "none", json!({}));
    unmapped["status"] = json!("unindexed");
    unmapped["batch"] = Value::Null;
    case.targets.push(unmapped);
    case.publish();
    let request = linchpin::search::RefsRequest {
        view: "org",
        repo: "demo/lib",
        file: "lib.go",
        line: 2,
        column: 1,
        encoding: Some("utf-8"),
        limit: 50,
        cursor: None,
    };
    let scope = AuthorizedScope::unrestricted_local();
    let answer = linchpin::search::run_refs(&case.store, &request, &scope).unwrap();
    assert_eq!(answer["results"].as_array().unwrap().len(), 1, "{answer}");
    assert_eq!(answer["checked"]["maps"], 2, "{answer}");
    assert_eq!(answer["checked"]["repositories"], 2, "{answer}");
}

/// A package of another library that the project uses. It reaches the changed library.
fn between(library: &str, named: Value, members: Value) -> Between {
    serde_json::from_value(json!({
        "library": library, "version": "v3", "package": format!("{library}/p"),
        "reaches": ["example.org/lib/log"], "named": named, "members": members,
        "loose": {}, "unread": [],
    }))
    .unwrap()
}

fn named(name: &str, sure: bool, call: Value) -> Value {
    json!({
        "package": "example.org/lib/log", "name": name, "sure": sure, "call": call,
        "at": {"file": "w.go", "line": 7},
    })
}

fn called(arguments: Value) -> Value {
    json!({"arguments": arguments, "spread": false, "result": "Dropped"})
}

/// A project that uses only `Keep`, along with these libraries. The new version of the library
/// has no `Gone` and no field `Lost`, `Ask` takes another argument, and `Fit` can take more.
fn through(libraries: Vec<Between>) -> Case {
    let version = |v: &str, ask: &str, fit: &str| {
        Code::default()
            .define(&go(v, "log/Keep()."), FUNC, "func Keep()")
            .define(&go(v, "log/Ask()."), FUNC, ask)
            .define(&go(v, "log/Fit()."), FUNC, fit)
            .define(&go(v, "log/Box#"), STRUCT, "type Box struct")
    };
    let old = version("v1", "func Ask(a int)", "func Fit()")
        .define(&go("v1", "log/Box#Lost."), 15, "struct field Lost int")
        .define(&go("v1", "log/Gone()."), FUNC, "func Gone()")
        .define(&go("v1", "log/gone()."), FUNC, "func gone()");
    let mut app = Code::default().uses("demo/app", &[&go("v1", "log/Keep().")]);
    app.batch.between = Some(libraries);
    let new = version("v2", "func Ask(a int, b int)", "func Fit(more ...int)");
    Case::new(old, new).project("demo/app", app)
}

#[test]
fn how_a_library_in_between_uses_a_name_decides_whether_it_breaks() {
    let one = |used: Value| through(vec![between("ex.org/w", json!([used]), json!({}))]).run();
    for (used, list) in [
        (named("Gone", true, Value::Null), "breaks"),
        (named("Gone", false, Value::Null), "may_break"),
        (named("gone", true, Value::Null), "no_break_found"),
        (named("Keep", true, Value::Null), "no_break_found"),
        (named("Ask", true, called(json!(1))), "breaks"),
        (named("Ask", false, called(json!(1))), "may_break"),
        (named("Fit", true, called(json!(0))), "no_break_found"),
        (named("Fit", false, called(json!(0))), "no_break_found"),
        (named("Fit", true, Value::Null), "may_break"),
        (named("Ask", true, Value::Null), "may_break"),
    ] {
        let answer = one(used.clone());
        assert_eq!(repos(&answer, list), ["demo/app"], "{used}: {answer}");
    }
    let mut elsewhere = named("Gone", true, Value::Null);
    elsewhere["package"] = json!("example.org/lib/other");
    assert_eq!(repos(&one(elsewhere), "no_break_found"), ["demo/app"]);

    // One good call doesn't make up for another use that is in doubt.
    let calls = json!([
        named("Fit", true, called(json!(0))),
        named("Fit", true, Value::Null),
    ]);
    let answer = through(vec![between("ex.org/w", calls, json!({}))]).run();
    assert_eq!(repos(&answer, "may_break"), ["demo/app"], "{answer}");
}

#[test]
fn a_member_or_an_unread_file_in_between_is_only_a_doubt() {
    let members = json!({"Lost": {"file": "w.go", "line": 9}});
    let answer = through(vec![between("ex.org/w", json!([]), members)]).run();
    assert_eq!(
        changes(&answer, "may_break"),
        [pair("example.org/lib/log.Box.Lost", "member_removed")]
    );
    let through_it = &answer["may_break"][0]["names"][0]["through"][0];
    assert_eq!(through_it["used_at"], json!({"file": "w.go", "line": 9}));

    let mut unread = between("ex.org/w", json!([]), json!({}));
    unread.unread.push("w.go".into());
    let answer = through(vec![unread.clone()]).run();
    assert_eq!(repos(&answer, "may_break"), ["demo/app"], "{answer}");
    // It can only matter if it can reach the library.
    unread.reaches = vec!["example.org/lib/other".into()];
    let answer = through(vec![unread.clone()]).run();
    assert_eq!(repos(&answer, "no_break_found"), ["demo/app"], "{answer}");

    // Of a file that can't be understood, the names in it are still known.
    let mut loose = between("ex.org/w", json!([]), json!({}));
    let place = |line| serde_json::from_value(json!({"file": "w.go", "line": line})).unwrap();
    loose.loose = BTreeMap::from([("Keep".into(), place(3))]);
    let answer = through(vec![loose.clone()]).run();
    assert_eq!(repos(&answer, "no_break_found"), ["demo/app"], "{answer}");
    loose.loose.insert("Gone".into(), place(4));
    let answer = through(vec![loose]).run();
    assert_eq!(
        changes(&answer, "may_break"),
        [pair("example.org/lib/log.Gone", "removed")]
    );
}

#[test]
fn the_library_itself_is_not_in_between_and_the_surest_use_is_shown_first() {
    let gone = |sure| json!([named("Gone", sure, Value::Null)]);
    let own = between("example.org/lib", gone(true), json!({}));
    let answer = through(vec![own]).run();
    assert_eq!(repos(&answer, "no_break_found"), ["demo/app"], "{answer}");

    let answer = through(vec![
        between("ex.org/a", gone(false), json!({})),
        between("ex.org/b", gone(false), json!({})),
        between("ex.org/b", gone(true), json!({})),
    ])
    .run();
    let shown = &answer["breaks"][0]["names"][0]["through"];
    let shown: Vec<_> = shown.as_array().unwrap().iter().collect();
    let shown: Vec<_> = shown
        .iter()
        .map(|t| (&t["library"], &t["certain"]))
        .collect();
    assert_eq!(
        shown,
        [
            (&json!("ex.org/b"), &json!(true)),
            (&json!("ex.org/a"), &json!(false))
        ]
    );
}

#[test]
fn many_uses_in_between_count_towards_the_limit() {
    let uses = json!([
        named("Gone", true, Value::Null),
        named("Ask", true, called(json!(1))),
    ]);
    let case = through(vec![between("ex.org/w", uses, json!({}))]);
    case.publish();
    let answer = case.ask(1, &AuthorizedScope::unrestricted_local());
    assert_eq!(changes(&answer, "breaks").len(), 1);
    assert_eq!(answer["truncated"], true);
    let answer = case.ask(2, &AuthorizedScope::unrestricted_local());
    assert_eq!(changes(&answer, "breaks").len(), 2);
    assert_eq!(answer["truncated"], false);
}

#[test]
fn a_library_in_between_that_moves_along_is_only_a_doubt() {
    let stay = |v: &str| Code::default().define(&dep(v, "api/Stay()."), FUNC, "func Stay()");
    let gone = go("v1", "log/Gone().");
    let old = Code::default()
        .define(&go("v1", "log/Keep()."), FUNC, "func Keep()")
        .define(&gone, FUNC, "func Gone()");
    let new = Code::default()
        .define(&go("v2", "log/Keep()."), FUNC, "func Keep()")
        .uses("demo/lib", &[&dep("v1.10.0", "api/Stay().")]);
    let uses = json!([named("Gone", true, Value::Null)]);
    let mut app = Code::default().uses(
        "demo/app",
        &[&go("v1", "log/Keep()."), &dep("v1.9.0", "api/Stay().")],
    );
    app.batch.between = Some(vec![between("example.org/dep", uses, json!({}))]);
    let pins = json!({"demo/lib": OLD, "demo/dep": DEP_OLD});
    let mut case = Case::new(old, new).pinned("demo/app", app, pins);
    case.targets[0]["pins"] = json!({"demo/dep": DEP_NEW});
    load_dep(&case, DEP_OLD, stay("v1.9.0"));
    load_dep(&case, DEP_NEW, stay("v1.10.0"));
    let answer = case.run();
    assert_eq!(repos(&answer, "may_break"), ["demo/app"], "{answer}");
}

#[test]
fn a_library_in_between_is_not_shown_to_those_who_may_not_read_it() {
    let uses = json!([named("Gone", true, Value::Null)]);
    let mut case = through(vec![between("ex.org/secret", uses, json!({}))]);
    let mut secret = row("demo/secret", APP, "secret", json!({}));
    secret["go_module"] = json!("ex.org/secret");
    case.targets.push(secret);
    case.batches.insert("secret".into(), Code::default().batch);
    case.publish();
    let some = BTreeSet::from(["demo/lib".into(), "demo/app".into()]);
    let some = AuthorizedScope::from_repos(some);
    let answer = case.ask(500, &some);
    assert!(!answer.to_string().contains("secret"), "{answer}");
    assert_eq!(repos(&answer, "not_checked"), ["demo/app"], "{answer}");
    assert!(codes(&answer).contains(&"UNVERIFIED_BINDING"), "{answer}");
    let answer = case.ask(500, &AuthorizedScope::unrestricted_local());
    assert_eq!(repos(&answer, "breaks"), ["demo/app"], "{answer}");
}

#[test]
fn a_library_that_comes_through_another_one_can_move_others_along() {
    let mut case = dep_case("v1.9.0", "v1.10.0");
    dep_maps(&case, "v1.9.0", "v1.10.0");
    // It doesn't use the changed library itself, only `Gone` of the one that moves along.
    let mut app = Code::default().uses("demo/app", &[&dep("v1.9.0", "api/Gone().")]);
    app.batch.between = Some(Vec::new());
    case.batches.insert("demo/app".into(), app.batch);
    let answer = case.run();
    assert_eq!(
        changes(&answer, "breaks"),
        [pair("example.org/dep/api.Gone", "removed")]
    );
}
