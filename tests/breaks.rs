//! Which projects break when they move to the version of a library in a view.

use linchpin::auth::AuthorizedScope;
use linchpin::breaks::breaks;
use linchpin::model::{symbol_join_key, Batch, Edge, SkippedFileRecord, SymbolMeta};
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
}

impl Code {
    fn define(mut self, symbol: &str, kind: i32, signature: &str) -> Self {
        self.lines += 1;
        let file = "file:demo/lib//lib.go";
        let at = proof("lib.go", self.lines, 1);
        self.batch
            .edges
            .push(Edge::new(symbol, "defined_in", file, at));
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
            def_file: file.into(),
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
    let file = if repo == "demo/lib" {
        "lib.go"
    } else {
        "main.go"
    };
    json!({
        "repo": repo, "target": "go", "status": "indexed", "batch": batch, "commit": commit,
        "pins": pins, "files": {(format!("file:{repo}//{file}")): SHA}, "gaps": [],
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

    fn pinned(mut self, repo: &str, code: Code, pins: Value) -> Self {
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
        changes(&lost, "may_break"),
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
    let answer = |signature: &str| {
        let lib = |v: &str| {
            Code::default()
                .define(&go(v, "log/"), 35, "package log")
                .define(&go(v, "slog/"), 35, "package slog")
                .define(
                    &go(v, "slog/File#"),
                    STRUCT,
                    "type File struct {\n    A int\n}",
                )
                .define(&go(v, "slog/Open()."), FUNC, signature)
        };
        let old = lib("v1").define(&go("v1", "log/File#"), TYPE, "type File int");
        let new = lib("v2").define(&go("v2", "log/File#"), TYPE, "type File string");
        let used = go("v1", "slog/Open().");
        Case::new(old, new)
            .project("demo/app", Code::default().uses("demo/app", &[&used]))
            .run()
    };
    for other in ["func Open() *File", "func Open(m map[string]File)"] {
        assert_eq!(repos(&answer(other), "no_break_found"), ["demo/app"]);
    }
    for changed in ["func Open() *log.File", "func Open(f ...log.File)"] {
        assert_eq!(repos(&answer(changed), "may_break"), ["demo/app"]);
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
    let mut new = Code::default().define(&go("v2", "log/Keep()."), FUNC, "func Keep()");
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
