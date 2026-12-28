//! `npm ls --all --json` leaves out package names unless `--long` is given. Every package must
//! still load under its real name, or be named as a gap.
use linchpin::supply::read_supply;
use serde_json::{json, Value};

type Pairs = Vec<(String, String)>;

fn load(tree: Value) -> (Pairs, Pairs) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("npm.json"), tree.to_string()).unwrap();
    let batch = read_supply(&json!({"npm": "npm.json"}), dir.path()).unwrap();
    let mut edges: Vec<_> = batch
        .edges
        .iter()
        .map(|e| {
            assert_eq!(e.kind, "depends_on");
            (e.src.clone(), e.dst.clone())
        })
        .collect();
    edges.sort();
    let mut gaps: Vec<_> = batch
        .gaps
        .iter()
        .map(|g| {
            assert_eq!(g.code, "unresolved_package");
            (g.target.clone(), g.detail.clone())
        })
        .collect();
    gaps.sort();
    (edges, gaps)
}

fn pair(src: &str, dst: &str) -> (String, String) {
    (format!("pkg:npm/{src}"), format!("pkg:npm/{dst}"))
}

/// The shape npm 10 writes without `--long`, including a renamed package and an optional one
/// that isn't installed on this system.
#[test]
fn short_npm_output_loads_every_package_under_its_real_name() {
    let (edges, gaps) = load(json!({
        "name": "app", "version": "1.0.0",
        "dependencies": {
            "@types/ms": {"version": "2.1.0",
                "resolved": "https://registry.npmjs.org/@types/ms/-/ms-2.1.0.tgz"},
            "@acme/ui": {"version": "3.0.0",
                "resolved": "https://npm.acme.example/api/npm/@acme%2fui/-/ui-3.0.0.tgz"},
            "debug": {"version": "4.3.4",
                "resolved": "https://registry.npmjs.org/debug/-/debug-4.3.4.tgz",
                "dependencies": {"ms": {"version": "2.1.2",
                    "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.2.tgz"}}},
            "fsevents": {},
            "ms-alias": {"version": "2.1.3",
                "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz"}
        }
    }));
    assert_eq!(
        edges,
        [
            pair("app@1.0.0", "%40acme/ui@3.0.0"),
            pair("app@1.0.0", "%40types/ms@2.1.0"),
            pair("app@1.0.0", "debug@4.3.4"),
            pair("app@1.0.0", "ms@2.1.3"),
            pair("debug@4.3.4", "ms@2.1.2"),
        ]
    );
    assert_eq!(gaps, []);
}

/// A folder or Git dependency has no registry address, and its label can be an alias.
#[test]
fn a_package_without_a_known_name_is_a_gap_and_its_own_packages_still_load() {
    let (edges, gaps) = load(json!({
        "name": "app", "version": "1.0.0",
        "dependencies": {
            "lib": {"version": "2.0.0", "resolved": "file:../lib",
                "dependencies": {"a": {"name": "a", "version": "1.0.0",
                    "dependencies": {"b": {"name": "b", "version": "1.0.0"}}}}},
            "bundled": {"version": "1.0.0"},
            "odd": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/-/odd.tgz"}
        }
    }));
    assert_eq!(edges, [pair("a@1.0.0", "b@1.0.0")]);
    let hint = "npm gave no package name. Use `npm ls --all --json --long`";
    assert_eq!(
        gaps,
        ["bundled", "lib", "odd"].map(|n| (n.to_string(), hint.to_string()))
    );
}

#[test]
fn a_missing_package_is_a_gap() {
    let (edges, gaps) = load(json!({
        "name": "app", "version": "1.0.0",
        "dependencies": {"ms": {"required": "2.1.2", "missing": true}}
    }));
    assert_eq!(edges, []);
    assert_eq!(gaps, [("ms".into(), "npm lists it as missing".into())]);
}

/// Private apps often have no version, which used to drop the whole file without a word.
#[test]
fn a_project_without_a_version_is_a_gap_and_its_packages_still_load() {
    let (edges, gaps) = load(json!({
        "name": "app",
        "dependencies": {"a": {"name": "a", "version": "1.0.0",
            "dependencies": {"b": {"name": "b", "version": "1.0.0"}}}}
    }));
    assert_eq!(edges, [pair("a@1.0.0", "b@1.0.0")]);
    assert_eq!(gaps, [("app".into(), "npm gave no version".into())]);

    let (edges, gaps) = load(json!({"version": "1.0.0"}));
    assert_eq!(edges, []);
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].0, "npm.json");
}

#[test]
fn an_extraneous_package_is_left_out() {
    let (edges, gaps) = load(json!({
        "name": "app", "version": "1.0.0",
        "dependencies": {"x": {"name": "x", "version": "1.0.0", "extraneous": true}}
    }));
    assert_eq!((edges, gaps), (vec![], vec![]));
}
