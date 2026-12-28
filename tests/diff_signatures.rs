//! `diff` compares what a name is declared as, and not the comment above it.

use linchpin::auth::AuthorizedScope;
use linchpin::engine::diff;
use linchpin::model::{symbol_join_key, Batch, Edge, SymbolMeta};
use linchpin::store::{SQLiteStore, Store};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const NEW: &str = "scip:scip-go gomod example.org/lib v1 `example.org/lib`/New().";
const LIB: &str = "file:demo/lib//lib.go";
const APP: &str = "file:demo/app//main.go";

fn at(path: &str) -> Value {
    json!({
        "path": path, "range": [0, 0, 0, 3], "language": "go",
        "position_encoding": 1, "roles": 0, "indexer": "scip-go", "version": "0.2.10",
    })
}

/// One documented Go function, as scip-go describes it.
struct Version {
    comment: &'static str,
    signature: &'static str,
    body: &'static str,
}

/// How `diff` classifies the change, and the repositories whose build it may break.
fn compare(old: &Version, new: &Version, already_pinned: bool) -> Value {
    let store = SQLiteStore::open_memory().unwrap();
    for (view, version) in [("old", old), ("new", new)] {
        let lib = Batch {
            edges: vec![Edge::new(NEW, "defined_in", LIB, at("lib.go"))],
            symbol_meta: vec![SymbolMeta {
                symbol: NEW.into(),
                join_key: symbol_join_key(NEW),
                kind: 17,
                signature: version.signature.into(),
                doc_sig: version.comment.into(),
                def_file: LIB.into(),
                ast_hash: version.body.into(),
                ..SymbolMeta::default()
            }],
            ..Batch::default()
        };
        let app = Batch {
            edges: vec![Edge::new(APP, "references", NEW, at("main.go"))],
            ..Batch::default()
        };
        // Every version of the library file differs, or `diff` has nothing to compare.
        let sha = if view == "old" { "a" } else { "b" }.repeat(64);
        let row = |repo: &str, file: &str, sha: &str, pins: Value| {
            json!({
                "repo": repo, "target": "go", "status": "indexed", "gaps": [], "pins": pins,
                "batch": format!("{view}-{repo}"), "commit": sha[..40], "files": {(file): sha},
            })
        };
        let pin = if already_pinned {
            "b".repeat(40)
        } else {
            sha[..40].to_owned()
        };
        let mut targets = [
            row("demo/lib", LIB, &sha, json!({})),
            row("demo/app", APP, &"c".repeat(64), json!({"demo/lib": pin})),
        ];
        if already_pinned {
            targets[1]["batch"] = json!("same-app");
        }
        let manifest = json!({"version": 1, "view": view, "targets": targets});
        let batches = [(0, lib), (1, app)]
            .map(|(i, batch)| (targets[i]["batch"].as_str().unwrap().to_owned(), batch));
        store
            .publish(view, &manifest, &BTreeMap::from(batches))
            .unwrap();
    }
    let scope = AuthorizedScope::unrestricted_local();
    diff(&store, "old", "new", "demo/lib", 3, 100, &scope).unwrap()
}

fn classify(old: &Version, new: &Version) -> (Vec<String>, Vec<String>) {
    let answer = compare(old, new, false);
    let list = |key: &str| answer[key].as_array().unwrap().iter();
    let text = |v: &Value| v.as_str().unwrap().to_string();
    (
        list("changed_symbols")
            .map(|c| text(&c["classification"]))
            .collect(),
        list("build_impact").map(text).collect(),
    )
}

const BEFORE: Version = Version {
    comment: "New opens a log.",
    signature: "func New()",
    body: "1",
};

#[test]
fn a_new_parameter_is_found_when_the_comment_stays_the_same() {
    let after = Version {
        signature: "func New(level int)",
        body: "2",
        ..BEFORE
    };
    let (kinds, repos) = classify(&BEFORE, &after);
    assert_eq!(kinds, ["signature_changed"]);
    assert_eq!(repos, ["demo/app"]);
}

#[test]
fn a_new_comment_is_not_a_new_signature() {
    let comment = "New opens a log and returns it.";
    let (kinds, repos) = classify(&BEFORE, &Version { comment, ..BEFORE });
    assert_eq!(kinds, Vec::<String>::new());
    assert_eq!(repos, Vec::<String>::new());

    let body = "2";
    let after = Version {
        comment,
        body,
        ..BEFORE
    };
    assert_eq!(classify(&BEFORE, &after).0, ["behavioral_changed"]);
}

#[test]
fn unchanged_consumer_already_pinned_to_the_destination_is_not_a_build_risk() {
    let after = Version {
        signature: "func New(level int)",
        body: "2",
        ..BEFORE
    };
    let result = compare(&BEFORE, &after, true);
    assert_eq!(result["compatibility"]["up_to_date"][0]["repo"], "demo/app");
    assert_eq!(result["build_impact"], json!([]));
    assert_eq!(result["impacted_repos"], json!(["demo/app"]));
}
