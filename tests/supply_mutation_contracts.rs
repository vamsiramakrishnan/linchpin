//! Targeted contract tests killing all 27 killable surviving mutants in `src/supply.rs` (Phase 3D-1).
//! Note: 3 missed mutants are mathematically equivalent (`25:33 <` vs `<=` because code point 32 is
//! `' '`, already caught by `c.is_whitespace()`; `59:9` and `62:49` because line 31 rejects literal
//! `?` and `#` and `packageurl-0.7.1/src/parser.rs:27,57` only parse subpath/qualifiers on literal
//! `#`/`?`, leaving both always empty). 3 mutants (`48:15 += -> -=`, `50:15 += -> *=`, `181:13`)
//! are expected infinite-loop timeouts.

use linchpin::model::{sha256_hex, LinchpinError};
use linchpin::supply::{read_supply, require_purl};
use serde_json::json;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

fn examples_supply() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/supply")
}

#[test]
fn require_purl_validates_chars_percent_encoding_exact_versions_and_fallback() {
    // Valid exact PURL + matching/empty fallback versions.
    assert_eq!(
        require_purl(Some("pkg:npm/a@1.0.0"), Some("1.0.0")).unwrap(),
        "pkg:npm/a@1.0.0"
    );
    assert_eq!(
        require_purl(Some("pkg:npm/a@1.0.0"), Some("")).unwrap(),
        "pkg:npm/a@1.0.0"
    );
    assert!(matches!(
        require_purl(Some("pkg:npm/a@1.0.0"), Some("2.0.0")),
        Err(LinchpinError::Usage(_))
    ));

    // Reject missing pkg: scheme (kills 31:31) and raw bad chars (kills 23:9, 25:33 ==, 25:38).
    for bad in [
        "not-a-pkg",
        "pkg:npm/a@1.0.0?x=1",
        "pkg:npm/a@1.0.0#sub",
        "pkg:npm/a\x01@1.0.0",
        "pkg:npm/a\x7f@1.0.0",
    ] {
        assert!(
            matches!(require_purl(Some(bad), None), Err(LinchpinError::Usage(_))),
            "expected Usage error for {bad:?}"
        );
    }

    // Reject malformed percent-encodings (kills 40:18, 41:17, 42:17, 48:15 += -> *=).
    for bad in [
        "pkg:npm/a@1.0.0%",
        "pkg:npm/a@1.0.0%a",
        "pkg:npm/a@1.0.0%z1",
        "pkg:npm/a@1.0.0%1z",
        "pkg:npm/a%25%zz@1.0.0",
        "pkg:npm/%40a%zz@1.0.0",
    ] {
        assert!(
            matches!(require_purl(Some(bad), None), Err(LinchpinError::Usage(_))),
            "expected malformed percent-encoding rejection for {bad:?}"
        );
    }

    // Reject encoded bad chars in namespace (kills 58:9 via && precedence over ||),
    // version (kills 73:9), and non-exact versions (kills 76:9, 77:9, 78:9).
    for bad in [
        "pkg:npm/%40foo%0a/bar@1.0.0",
        "pkg:npm/a@1.0.0%0a",
        "pkg:npm/a@1.x",
        "pkg:npm/a@x.1",
        "pkg:npm/a@workspace:1.0.0",
        "pkg:npm/a@latest",
    ] {
        assert!(
            matches!(require_purl(Some(bad), None), Err(LinchpinError::Usage(_))),
            "expected non-exact/bad version rejection for {bad:?}"
        );
    }
}

#[test]
fn read_supply_bazel_rejects_malformed_xml_and_records_unindexed_dep_gap() {
    let dir = TempDir::new().unwrap();
    std::fs::write(dir.path().join("bad.xml"), "<query><rule></query>").unwrap();
    let err = read_supply(&json!({"bazel": "bad.xml", "workspace": "ws"}), dir.path()).unwrap_err();
    assert!(
        matches!(err, LinchpinError::Usage(ref msg) if msg.contains("invalid Bazel XML")),
        "expected invalid Bazel XML error, got {err:?}"
    );

    std::fs::write(
        dir.path().join("good.xml"),
        r#"<query>
            <rule class="rust_library" name="//a:lib"/>
            <rule class="rust_binary" name="//a:app">
                <rule-input name="//a:lib"/>
                <rule-input name="//a:missing"/>
            </rule>
        </query>"#,
    )
    .unwrap();
    let batch = read_supply(&json!({"bazel": "good.xml", "workspace": "ws"}), dir.path()).unwrap();
    assert!(
        batch
            .edges
            .iter()
            .any(|e| e.kind == "build_depends_on" && !e.dst.ends_with("missing")),
        "expected edge for indexed dep //a:lib, got {:?}",
        batch.edges
    );
    assert_eq!(batch.edges.len(), 1);
    assert_eq!(batch.gaps.len(), 1);
    assert_eq!(batch.gaps[0].code, "unindexed_build_target");
    assert_eq!(batch.gaps[0].target, "//a:missing");
}

#[test]
fn read_supply_sbom_string_guac_and_osv_unknown_purl_contracts() {
    let dir = TempDir::new().unwrap();
    let spdx_bytes = std::fs::read(examples_supply().join("demo.spdx.json")).unwrap();
    let spdx_sha = sha256_hex(&spdx_bytes);
    std::fs::write(dir.path().join("demo.spdx.json"), &spdx_bytes).unwrap();

    // Single string "sbom" path (kills 512:13).
    let sbom_only = read_supply(&json!({"sbom": "demo.spdx.json"}), dir.path()).unwrap();
    assert!(
        sbom_only.edges.iter().any(|e| e.kind == "depends_on"),
        "expected depends_on edges from string sbom field"
    );

    // GUAC with non-empty HasSBOM AND errors must fail closed (kills 374:5, 377:35).
    std::fs::write(
        dir.path().join("guac_err.json"),
        json!({
            "errors": [{"message": "upstream failure"}],
            "data": {
                "HasSBOM": [{
                    "digest": spdx_sha,
                    "algorithm": "sha256",
                    "includedDependencies": []
                }]
            }
        })
        .to_string(),
    )
    .unwrap();
    assert!(matches!(
        read_supply(
            &json!({"sbom": "demo.spdx.json", "guac": "guac_err.json"}),
            dir.path()
        ),
        Err(LinchpinError::Usage(_))
    ));

    // GUAC with empty HasSBOM and no errors must also fail closed (kills 377:35).
    std::fs::write(
        dir.path().join("guac_empty.json"),
        json!({"data": {"HasSBOM": []}}).to_string(),
    )
    .unwrap();
    assert!(matches!(
        read_supply(
            &json!({"sbom": "demo.spdx.json", "guac": "guac_empty.json"}),
            dir.path()
        ),
        Err(LinchpinError::Usage(_))
    ));

    // OSV referencing a valid PURL absent from pinned inventory emits unresolved_scan (kills 430:26).
    std::fs::write(
        dir.path().join("osv_unknown.json"),
        json!({
            "results": [{
                "packages": [{
                    "package": {
                        "name": "ghost",
                        "version": "9.9.9",
                        "purl": "pkg:npm/ghost@9.9.9"
                    },
                    "vulnerabilities": [{"id": "OSV-GHOST-1"}]
                }]
            }]
        })
        .to_string(),
    )
    .unwrap();
    let osv_batch = read_supply(
        &json!({"sbom": "demo.spdx.json", "osv": "osv_unknown.json"}),
        dir.path(),
    )
    .unwrap();
    assert!(
        osv_batch
            .gaps
            .iter()
            .any(|g| g.code == "unresolved_scan" && g.target == "pkg:npm/ghost@9.9.9"),
        "expected unresolved_scan gap for unknown PURL, got {:?}",
        osv_batch.gaps
    );
    assert!(
        !osv_batch
            .edges
            .iter()
            .any(|e| e.kind == "affected_by" && e.src == "pkg:npm/ghost@9.9.9"),
        "unknown PURL must not produce affected_by edge"
    );
}

#[test]
fn read_supply_multi_build_detects_conflicts_and_preserves_clean_edges() {
    let dir = TempDir::new().unwrap();

    // Empty build array must be rejected (kills 545:44).
    assert!(matches!(
        read_supply(&json!([]), dir.path()),
        Err(LinchpinError::Usage(_))
    ));

    let write_tree = |name: &str, dep_ver: &str| {
        std::fs::write(
            dir.path().join(name),
            json!({
                "name": "root",
                "version": "1.0.0",
                "dependencies": {
                    "app": {
                        "name": "app",
                        "version": "1.0.0",
                        "dependencies": {
                            "dep": {"name": "dep", "version": dep_ver}
                        }
                    },
                    "other": {
                        "name": "other",
                        "version": "1.0.0",
                        "dependencies": {
                            "lib": {"name": "lib", "version": "1.0.0"}
                        }
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
    };
    write_tree("b1.json", "1.0.0");
    write_tree("b1_same.json", "1.0.0");
    write_tree("b2_conflict.json", "2.0.0");

    // Agreeing builds retain all depends_on edges with no ambiguity gap (kills 565:29, 575:8).
    let same = read_supply(
        &json!([{"npm": "b1.json"}, {"npm": "b1_same.json"}]),
        dir.path(),
    )
    .unwrap();
    assert!(
        !same
            .gaps
            .iter()
            .any(|g| g.code == "ambiguous_package_context"),
        "agreeing builds must not report ambiguity: {:?}",
        same.gaps
    );
    assert!(same
        .edges
        .iter()
        .any(|e| e.kind == "depends_on" && e.src == "pkg:npm/app@1.0.0"));

    // Conflicting builds with an OSV affected_by edge on the conflicting package:
    // - emits ambiguous_package_context on pkg:npm/app@1.0.0 (kills 555:23, 565:29, 575:8)
    // - drops depends_on outgoing from pkg:npm/app@1.0.0 (kills 578:51)
    // - keeps affected_by on pkg:npm/app@1.0.0 (kills 578:32, 578:48)
    // - keeps non-conflicting depends_on on pkg:npm/other@1.0.0 (kills 578:48, 578:51)
    std::fs::write(
        dir.path().join("osv_app.json"),
        json!({
            "results": [{
                "packages": [{
                    "package": {
                        "name": "app",
                        "version": "1.0.0",
                        "purl": "pkg:npm/app@1.0.0"
                    },
                    "vulnerabilities": [{"id": "OSV-APP-1"}]
                }]
            }]
        })
        .to_string(),
    )
    .unwrap();
    let conflict = read_supply(
        &json!([
            {"npm": "b1.json", "osv": "osv_app.json"},
            {"npm": "b2_conflict.json", "osv": "osv_app.json"}
        ]),
        dir.path(),
    )
    .unwrap();
    assert!(
        conflict
            .gaps
            .iter()
            .any(|g| g.code == "ambiguous_package_context" && g.target == "pkg:npm/app@1.0.0"),
        "expected ambiguous_package_context gap, got {:?}",
        conflict.gaps
    );
    assert!(
        !conflict
            .edges
            .iter()
            .any(|e| e.kind == "depends_on" && e.src == "pkg:npm/app@1.0.0"),
        "conflicting depends_on edges must be dropped: {:?}",
        conflict.edges
    );
    assert!(
        conflict.edges.iter().any(|e| e.kind == "affected_by"
            && e.src == "pkg:npm/app@1.0.0"
            && e.dst == "advisory:OSV-APP-1"),
        "non-depends_on affected_by edge on conflicting package must be retained: {:?}",
        conflict.edges
    );
    assert!(
        conflict.edges.iter().any(|e| e.kind == "depends_on"
            && e.src == "pkg:npm/other@1.0.0"
            && e.dst == "pkg:npm/lib@1.0.0"),
        "clean depends_on edge on non-conflicting package must be retained: {:?}",
        conflict.edges
    );
}
