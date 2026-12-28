use linchpin::model::{
    canonical, digest, is_valid_edge_kind, part, relative, safe_join, validate_edge_signature,
    validate_sha, ConfinedDir, Edge, EpistemicCoverage, LinchpinError, NodeId, Operation,
    SIGNATURES,
};
use linchpin::scip::utf16_to_utf8_offset;
use proptest::prelude::*;
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Serialize, Serializer};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use tempfile::TempDir;

const MAX_SAFE_INT: i64 = (1i64 << 53) - 1;

#[derive(Debug, Clone)]
enum JsonNode {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Array(Vec<JsonNode>),
    Object(Vec<(String, JsonNode)>),
}

impl Serialize for JsonNode {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Self::Null => serializer.serialize_unit(),
            Self::Bool(b) => serializer.serialize_bool(*b),
            Self::Int(n) => serializer.serialize_i64(*n),
            Self::Str(s) => serializer.serialize_str(s),
            Self::Array(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(item)?;
                }
                seq.end()
            }
            Self::Object(entries) => {
                let mut map = serializer.serialize_map(Some(entries.len()))?;
                for (k, v) in entries {
                    map.serialize_entry(k, v)?;
                }
                map.end()
            }
        }
    }
}

fn next_seed(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

impl JsonNode {
    fn reversed(&self) -> Self {
        match self {
            Self::Array(items) => Self::Array(items.iter().map(Self::reversed).collect()),
            Self::Object(entries) => Self::Object(
                entries
                    .iter()
                    .rev()
                    .map(|(k, v)| (k.clone(), v.reversed()))
                    .collect(),
            ),
            other => other.clone(),
        }
    }

    fn shuffled(&self, state: &mut u64) -> Self {
        match self {
            Self::Array(items) => Self::Array(items.iter().map(|i| i.shuffled(state)).collect()),
            Self::Object(entries) => {
                let mut out: Vec<(String, JsonNode)> = entries
                    .iter()
                    .map(|(k, v)| (k.clone(), v.shuffled(state)))
                    .collect();
                for i in (1..out.len()).rev() {
                    let j = (next_seed(state) as usize) % (i + 1);
                    out.swap(i, j);
                }
                Self::Object(out)
            }
            other => other.clone(),
        }
    }

    fn to_value(&self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Bool(b) => Value::Bool(*b),
            Self::Int(n) => Value::Number((*n).into()),
            Self::Str(s) => Value::String(s.clone()),
            Self::Array(items) => Value::Array(items.iter().map(Self::to_value).collect()),
            Self::Object(entries) => {
                let mut map = Map::new();
                for (k, v) in entries {
                    map.insert(k.clone(), v.to_value());
                }
                Value::Object(map)
            }
        }
    }
}

fn json_string_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-zA-Z0-9_./:-]{0,8}",
        prop::sample::select(vec![
            "".to_string(),
            "a".to_string(),
            "Z".to_string(),
            "a\"b\\c".to_string(),
            "line1\nline2\t\r".to_string(),
            "\u{0000}".to_string(),
            "é".to_string(),
            "€".to_string(),
            "中".to_string(),
            "\u{e000}".to_string(),
            "😀".to_string(),
            "👩\u{200d}💻".to_string(),
        ]),
        ".{0,10}",
    ]
}

fn json_node_strategy() -> impl Strategy<Value = JsonNode> {
    let leaf = prop_oneof![
        Just(JsonNode::Null),
        any::<bool>().prop_map(JsonNode::Bool),
        (-MAX_SAFE_INT..=MAX_SAFE_INT).prop_map(JsonNode::Int),
        json_string_strategy().prop_map(JsonNode::Str),
    ];
    leaf.prop_recursive(3, 64, 5, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..=5).prop_map(JsonNode::Array),
            prop::collection::btree_map(json_string_strategy(), inner, 0..=5)
                .prop_map(|m| JsonNode::Object(m.into_iter().collect())),
        ]
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]
    #[test]
    fn canonical_and_digest_are_invariant_to_object_key_order(
        forward in json_node_strategy(),
        mut seed in any::<u64>(),
    ) {
        let reversed = forward.reversed();
        let shuffled = forward.shuffled(&mut seed);
        let value_fwd = forward.to_value();
        let value_rev = reversed.to_value();
        let value_shuf = shuffled.to_value();

        let c_fwd = canonical(&forward);
        let c_rev = canonical(&reversed);
        let c_shuf = canonical(&shuffled);
        let c_val_fwd = canonical(&value_fwd);
        let c_val_rev = canonical(&value_rev);
        let c_val_shuf = canonical(&value_shuf);

        prop_assert_eq!(&c_rev, &c_fwd);
        prop_assert_eq!(&c_shuf, &c_fwd);
        prop_assert_eq!(&c_val_fwd, &c_fwd);
        prop_assert_eq!(&c_val_rev, &c_fwd);
        prop_assert_eq!(&c_val_shuf, &c_fwd);

        let d_fwd = digest(&forward);
        prop_assert_eq!(digest(&reversed), d_fwd.clone());
        prop_assert_eq!(digest(&shuffled), d_fwd.clone());
        prop_assert_eq!(digest(&value_fwd), d_fwd.clone());
        prop_assert_eq!(digest(&value_rev), d_fwd.clone());
        prop_assert_eq!(digest(&value_shuf), d_fwd);

        let parsed: Value = serde_json::from_str(&c_fwd).expect("canonical JSON parses cleanly");
        prop_assert_eq!(parsed, value_fwd);
    }
}

struct ConfinedFixture {
    _base: TempDir,
    root: PathBuf,
    _outside: PathBuf,
}

impl ConfinedFixture {
    fn new() -> Self {
        let base = TempDir::new().unwrap();
        let root = base.path().join("root");
        let outside = base.path().join("outside");
        fs::create_dir_all(root.join("sub/nested")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(root.join("sub/ok.txt"), b"ok").unwrap();
        fs::write(outside.join("secret.txt"), b"secret").unwrap();

        let outside_canon = outside.canonicalize().unwrap();
        symlink("sub", root.join("in_link")).unwrap();
        symlink("sub/ok.txt", root.join("file_link")).unwrap();
        symlink(&outside_canon, root.join("abs_esc")).unwrap();
        symlink("../outside", root.join("rel_esc")).unwrap();
        symlink("rel_esc", root.join("chain")).unwrap();
        symlink("../missing_outside", root.join("dangling")).unwrap();

        Self {
            _base: base,
            root,
            _outside: outside,
        }
    }
}

fn is_forbidden_or_escaping(rel: &str) -> bool {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\\') || rel.contains('\0') {
        return true;
    }
    let path = Path::new(rel);
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::RootDir))
    {
        return true;
    }
    let first_normal = path.components().find_map(|c| match c {
        Component::CurDir => None,
        Component::Normal(s) => s.to_str(),
        _ => None,
    });
    matches!(
        first_normal,
        Some("abs_esc" | "rel_esc" | "chain" | "dangling")
    )
}

fn path_segment_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        prop::sample::select(vec![
            "sub".to_string(),
            "nested".to_string(),
            "ok.txt".to_string(),
            "new.txt".to_string(),
            "in_link".to_string(),
            "file_link".to_string(),
            "abs_esc".to_string(),
            "rel_esc".to_string(),
            "chain".to_string(),
            "dangling".to_string(),
            "secret.txt".to_string(),
            ".".to_string(),
            "..".to_string(),
        ]),
        "[a-z0-9_.-]{1,6}",
    ]
}

fn candidate_path_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        2 => Just(String::new()),
        3 => prop::collection::vec(path_segment_strategy(), 1..=4).prop_map(|segs| segs.join("/")),
        2 => prop::collection::vec(path_segment_strategy(), 1..=3)
            .prop_map(|segs| format!("/{}", segs.join("/"))),
        2 => prop::collection::vec(path_segment_strategy(), 1..=3)
            .prop_map(|segs| segs.join("\\")),
        2 => prop::collection::vec(path_segment_strategy(), 1..=3)
            .prop_map(|segs| format!("{}\0tail", segs.join("/"))),
        2 => prop::sample::select(vec![
            "../outside".to_string(),
            "sub/../sub/ok.txt".to_string(),
            "abs_esc".to_string(),
            "abs_esc/secret.txt".to_string(),
            "rel_esc".to_string(),
            "rel_esc/secret.txt".to_string(),
            "chain".to_string(),
            "chain/secret.txt".to_string(),
            "dangling".to_string(),
            "dangling/child".to_string(),
            "./rel_esc/secret.txt".to_string(),
            "./chain".to_string(),
            "./dangling".to_string(),
            "in_link".to_string(),
            "in_link/ok.txt".to_string(),
            "in_link/nested".to_string(),
            "file_link".to_string(),
            "file_link/child".to_string(),
            "sub/ok.txt/child".to_string(),
            ".".to_string(),
        ]),
    ]
}

#[test]
fn safe_join_and_resolve_path_maintain_confinement() {
    let fixture = ConfinedFixture::new();
    let confined = ConfinedDir::open(&fixture.root).unwrap();
    let root_canon = fixture.root.canonicalize().unwrap();

    proptest!(ProptestConfig::with_cases(128), |(rel in candidate_path_strategy())| {
        let must_reject = is_forbidden_or_escaping(&rel);
        for (label, res) in [
            ("resolve_path", confined.resolve_path(&rel)),
            ("safe_join", safe_join(&fixture.root, &rel)),
        ] {
            if must_reject {
                prop_assert!(res.is_err(), "{label} accepted forbidden path {rel:?}: {res:?}");
            }
            if let Ok(resolved) = res {
                prop_assert!(
                    resolved.starts_with(&root_canon),
                    "{label} escaped root for {rel:?}: {resolved:?}"
                );
                prop_assert!(
                    !resolved
                        .components()
                        .any(|c| matches!(c, Component::ParentDir)),
                    "{label} retained ParentDir for {rel:?}: {resolved:?}"
                );
                if resolved.exists() {
                    let canon = resolved.canonicalize().unwrap();
                    prop_assert!(
                        canon.starts_with(&root_canon),
                        "{label} canonical path escaped root for {rel:?}: {canon:?}"
                    );
                }
            }
        }
    });
}

#[test]
fn confined_dir_write_refuses_file_symlink() {
    let fixture = ConfinedFixture::new();
    let confined = ConfinedDir::open(&fixture.root).unwrap();

    let err = confined.write("file_link", b"tampered").unwrap_err();
    assert!(
        matches!(err, LinchpinError::Usage(_)),
        "unexpected: {err:?}"
    );
    assert_eq!(
        fs::read_to_string(fixture.root.join("sub/ok.txt")).unwrap(),
        "ok"
    );
}

#[test]
fn node_id_parse_handles_all_variants() {
    assert_eq!(
        NodeId::parse("repo:demo/pricing"),
        NodeId::Repo("repo:demo/pricing".to_string())
    );
    assert_eq!(
        NodeId::parse("file:demo/pricing//index.ts"),
        NodeId::File("file:demo/pricing//index.ts".to_string())
    );
    let scip = "scip:scip-typescript npm @demo/pricing 1.0.0 `index.ts`/quote().";
    assert_eq!(NodeId::parse(scip), NodeId::Scip(scip.to_string()));
    assert_eq!(
        NodeId::parse("pkg:npm/%40demo/pricing@1.0.0"),
        NodeId::Package("pkg:npm/%40demo/pricing@1.0.0".to_string())
    );
    assert_eq!(
        NodeId::parse("service:prod/core/pricing"),
        NodeId::Service("service:prod/core/pricing".to_string())
    );
    let contract = "contract:service%3Aprod%2Fcore%2Fpricing/http/GET/v1/quote";
    assert_eq!(
        NodeId::parse(contract),
        NodeId::Contract {
            provider_service: "service:prod/core/pricing".to_string(),
            full: contract.to_string(),
        }
    );
    assert_eq!(
        NodeId::parse("advisory:OSV-TEST-1"),
        NodeId::Advisory("advisory:OSV-TEST-1".to_string())
    );
    assert_eq!(
        NodeId::parse("sbom:demo/sbom.json"),
        NodeId::Other("sbom:demo/sbom.json".to_string())
    );
    assert_eq!(
        NodeId::parse("bare-node"),
        NodeId::Other("bare-node".to_string())
    );
}

#[test]
fn epistemic_coverage_is_complete_contract() {
    assert!(EpistemicCoverage::IndexedScope.is_complete());
    assert!(!EpistemicCoverage::Partial.is_complete());
    assert!(!EpistemicCoverage::DiscoveryOnly.is_complete());
}

#[test]
fn operation_as_str_predicates_and_from_str() {
    let cases = [
        (Operation::Direct, "direct", true, false),
        (Operation::Deps, "deps", false, false),
        (Operation::Reverse, "reverse", true, true),
        (Operation::Rdeps, "rdeps", false, true),
        (Operation::Path, "path", false, false),
        (Operation::Blast, "blast", false, true),
    ];
    for (op, expected_str, expected_one_hop, expected_reverse) in cases {
        assert_eq!(op.as_str(), expected_str);
        assert_eq!(op.is_one_hop(), expected_one_hop, "{expected_str}");
        assert_eq!(op.is_reverse(), expected_reverse, "{expected_str}");
        assert_eq!(Operation::from_str(expected_str).unwrap(), op);
    }
    for invalid in ["", "unknown", "DIRECT", "direct ", " direct", "edges"] {
        let err = Operation::from_str(invalid).unwrap_err();
        assert!(
            matches!(err, LinchpinError::Usage(_)),
            "expected Usage for {invalid:?}, got {err:?}"
        );
    }
}

#[test]
fn part_validation_and_percent_encoding_contract() {
    for bad in [
        "", "   ", "\t", ".", "..", "\x00", "a\x00b", "\x1f", "a\x1fb", "\x7f", "a\x7fb",
    ] {
        let err = part(bad).unwrap_err();
        assert!(
            matches!(err, LinchpinError::Usage(_)),
            "expected Usage for {bad:?}, got {err:?}"
        );
    }
    assert_eq!(part("hello world").unwrap(), "hello%20world");
    assert_eq!(part("AZaz09-._~").unwrap(), "AZaz09-._~");
    assert_eq!(part("@demo/pricing").unwrap(), "%40demo%2Fpricing");
}

#[test]
fn relative_path_validation_contract() {
    for bad in ["", "/abs", "/", "a\\b"] {
        let err = relative(bad).unwrap_err();
        assert!(
            matches!(err, LinchpinError::Usage(ref msg) if msg.contains("invalid relative path")),
            "expected invalid relative path Usage for {bad:?}, got {err:?}"
        );
    }
    for bad in [
        "../up", "a/../b", "..", ".", "a/./b", "a//b", "a\0b", "a/\x1f/b", "a/\x7f/b",
    ] {
        let err = relative(bad).unwrap_err();
        assert!(
            matches!(err, LinchpinError::Usage(_)),
            "expected Usage for {bad:?}, got {err:?}"
        );
    }
    assert_eq!(relative("index.ts").unwrap(), "index.ts");
    assert_eq!(relative("src/lib.rs").unwrap(), "src/lib.rs");
    assert_eq!(
        relative("pkg/@demo/my file.ts").unwrap(),
        "pkg/%40demo/my%20file.ts"
    );
}

#[test]
fn is_valid_edge_kind_contract() {
    for (kind, _, _) in SIGNATURES {
        assert!(is_valid_edge_kind(kind), "expected valid kind {kind:?}");
    }
    for bad in ["", "unknown", "REFERENCES", "references ", "depends"] {
        assert!(!is_valid_edge_kind(bad), "expected invalid kind {bad:?}");
    }
}

fn sample_node_for_prefix(prefix: &str) -> &'static str {
    match prefix {
        "file" => "file:demo/shop//checkout.ts",
        "scip" => "scip:scip-typescript npm @demo/pricing 1.0.0 `index.ts`/quote().",
        "repo" => "repo:demo/pricing",
        "service" => "service:prod/core/pricing",
        "pkg" => "pkg:npm/%40demo/pricing@1.0.0",
        "build" => "build:demo/pricing/target",
        "sbom" => "sbom:demo/pricing/sbom.json",
        "advisory" => "advisory:OSV-TEST-1",
        "contract" => "contract:service%3Aprod%2Fcore%2Fpricing/http/GET/v1",
        other => panic!("unexpected signature prefix: {other}"),
    }
}

#[test]
fn validate_edge_signature_accepts_valid_and_rejects_invalid() {
    for &(kind, src_prefix, dst_prefix) in SIGNATURES {
        let src = sample_node_for_prefix(src_prefix);
        let dst = sample_node_for_prefix(dst_prefix);
        let edge = Edge::new(src, kind, dst, json!({}));
        if kind == "repo_depends_on" {
            assert!(validate_edge_signature(&edge).is_err());
        } else {
            assert!(
                validate_edge_signature(&edge).is_ok(),
                "expected valid signature for {kind} ({src_prefix} -> {dst_prefix})"
            );
            let wrong_dst = sample_node_for_prefix(if dst_prefix == "advisory" {
                "repo"
            } else {
                "advisory"
            });
            assert!(
                validate_edge_signature(&Edge::new(src, kind, wrong_dst, json!({}))).is_err(),
                "expected wrong dst prefix to fail for {kind}"
            );
            let wrong_src = sample_node_for_prefix(if src_prefix == "advisory" {
                "repo"
            } else {
                "advisory"
            });
            assert!(
                validate_edge_signature(&Edge::new(wrong_src, kind, dst, json!({}))).is_err(),
                "expected wrong src prefix to fail for {kind}"
            );
            if src_prefix != dst_prefix {
                let reversed = Edge::new(dst, kind, src, json!({}));
                assert!(
                    validate_edge_signature(&reversed).is_err(),
                    "expected reversed signature to fail for {kind}"
                );
            }
        }
    }

    assert!(validate_edge_signature(&Edge::new(
        "pkg:npm/a@1.0.0",
        "unknown_kind",
        "pkg:npm/b@1.0.0",
        json!({}),
    ))
    .is_err());
    assert!(validate_edge_signature(&Edge::new(
        "file:",
        "references",
        sample_node_for_prefix("scip"),
        json!({}),
    ))
    .is_err());
    assert!(validate_edge_signature(&Edge::new(
        sample_node_for_prefix("file"),
        "references",
        "scip:",
        json!({}),
    ))
    .is_err());
    assert!(validate_edge_signature(&Edge::new(
        "file",
        "references",
        sample_node_for_prefix("scip"),
        json!({}),
    ))
    .is_err());

    for bad_contract in [
        "contract:bad",
        "contract:service:a/b",
        "contract:service:a//c",
        "contract:service%3Aa%2Fb",
        "contract:service%3Aa%2F%2Fc",
        "contract:service%3Aa%2Fb%2Fc%2Fd",
    ] {
        let edge = Edge::new(
            sample_node_for_prefix("service"),
            "consumes",
            bad_contract,
            json!({}),
        );
        assert!(
            validate_edge_signature(&edge).is_err(),
            "expected malformed contract to fail: {bad_contract}"
        );
    }
}

#[test]
fn validate_sha_contract() {
    let sha64 = "0123456789abcdef".repeat(4);
    let sha40 = "0123456789abcdef0123456789abcdef01234567";

    assert!(validate_sha(&sha64, false).is_ok());
    assert!(validate_sha(&sha64, true).is_ok());

    assert!(validate_sha(sha40, false).is_err());
    assert!(validate_sha(sha40, true).is_ok());

    let upper64 = sha64.to_ascii_uppercase();
    let upper40 = sha40.to_ascii_uppercase();
    let non_hex64 = format!("g{}", &sha64[1..]);
    let non_hex40 = format!("z{}", &sha40[1..]);
    let len39 = "a".repeat(39);
    let len41 = "a".repeat(41);
    let len63 = "a".repeat(63);
    let len65 = "a".repeat(65);

    for bad in [
        upper64.as_str(),
        upper40.as_str(),
        non_hex64.as_str(),
        non_hex40.as_str(),
        len39.as_str(),
        len41.as_str(),
        len63.as_str(),
        len65.as_str(),
    ] {
        assert!(
            validate_sha(bad, false).is_err(),
            "expected allow_40=false failure for {bad:?}"
        );
        assert!(
            validate_sha(bad, true).is_err(),
            "expected allow_40=true failure for {bad:?}"
        );
    }
}

#[test]
fn confined_dir_metadata_and_resolve_path_contracts() {
    let fixture = ConfinedFixture::new();
    let confined = ConfinedDir::open(&fixture.root).unwrap();
    let root_canon = fixture.root.canonicalize().unwrap();

    assert!(confined.is_file("sub/ok.txt"));
    assert!(!confined.is_symlink("sub/ok.txt"));
    assert_eq!(
        confined.resolve_path("sub/ok.txt").unwrap(),
        root_canon.join("sub/ok.txt")
    );

    assert!(!confined.is_file("sub"));
    assert!(!confined.is_symlink("sub"));
    assert!(!confined.is_file("sub/nested"));
    assert_eq!(
        confined.resolve_path("sub/nested").unwrap(),
        root_canon.join("sub/nested")
    );

    assert!(confined.is_symlink("file_link"));
    assert!(confined.is_file("file_link"));
    assert_eq!(
        confined.resolve_path("file_link").unwrap(),
        root_canon.join("sub/ok.txt")
    );

    assert!(confined.is_symlink("in_link"));
    assert!(!confined.is_file("in_link"));
    assert_eq!(
        confined.resolve_path("in_link/ok.txt").unwrap(),
        root_canon.join("sub/ok.txt")
    );

    for esc in ["abs_esc", "rel_esc", "chain", "dangling"] {
        assert!(confined.is_symlink(esc), "{esc} should report symlink");
        assert!(!confined.is_file(esc), "{esc} should not report file");
        assert!(
            confined.resolve_path(esc).is_err(),
            "{esc} must fail resolve_path"
        );
    }

    assert!(!confined.is_file("sub/missing.txt"));
    assert!(!confined.is_symlink("sub/missing.txt"));
    assert_eq!(
        confined.resolve_path("sub/missing.txt").unwrap(),
        root_canon.join("sub/missing.txt")
    );

    for bad in [
        "../outside",
        "sub/../sub/ok.txt",
        "/etc/passwd",
        "sub\\ok.txt",
        "a\0b",
        "",
    ] {
        assert!(!confined.is_file(bad), "{bad:?} should not be file");
        assert!(!confined.is_symlink(bad), "{bad:?} should not be symlink");
        assert!(confined.resolve_path(bad).is_err(), "{bad:?} must fail");
    }

    assert!(!confined.is_file("sub/ok.txt/child"));
    assert!(!confined.is_symlink("sub/ok.txt/child"));
    assert!(confined.resolve_path("sub/ok.txt/child").is_err());
}

fn strip_single_eol(bytes: &[u8]) -> &[u8] {
    bytes
        .strip_suffix(b"\r\n")
        .or_else(|| bytes.strip_suffix(b"\n"))
        .or_else(|| bytes.strip_suffix(b"\r"))
        .unwrap_or(bytes)
}

#[derive(Debug, Clone, Copy)]
enum ColSelector {
    Zero,
    Boundary(usize),
    MidSurrogate(usize),
    PastEnd(usize),
    Max,
    Raw(usize),
}

fn unicode_token_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-zA-Z0-9 _.-]{1,4}",
        prop::sample::select(vec![
            "e\u{0301}".to_string(),
            "é".to_string(),
            "中".to_string(),
            "€".to_string(),
            "😀".to_string(),
            "𝄞".to_string(),
            "🚀".to_string(),
            "👩\u{200d}💻".to_string(),
            "\t".to_string(),
        ]),
    ]
}

fn col_selector_strategy() -> impl Strategy<Value = ColSelector> {
    prop_oneof![
        Just(ColSelector::Zero),
        (0..64usize).prop_map(ColSelector::Boundary),
        (0..64usize).prop_map(ColSelector::MidSurrogate),
        (1..=8usize).prop_map(ColSelector::PastEnd),
        Just(ColSelector::Max),
        (0..=64usize).prop_map(ColSelector::Raw),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn utf16_to_utf8_offset_matches_model_on_valid_unicode(
        tokens in prop::collection::vec(unicode_token_strategy(), 0..=16),
        eol in prop::sample::select(vec!["", "\r\n", "\n", "\r"]),
        selector in col_selector_strategy(),
    ) {
        let mut line = tokens.concat();
        line.push_str(eol);
        let bytes = line.as_bytes();
        let trimmed = std::str::from_utf8(strip_single_eol(bytes)).unwrap();

        let mut valid_offsets = BTreeMap::new();
        let mut boundary_cols = Vec::new();
        let mut mid_surrogates = Vec::new();
        let mut u16_pos = 0usize;
        let mut u8_pos = 0usize;
        valid_offsets.insert(0usize, 0usize);
        boundary_cols.push(0usize);
        for ch in trimmed.chars() {
            if ch.len_utf16() == 2 {
                mid_surrogates.push(u16_pos + 1);
            }
            u16_pos += ch.len_utf16();
            u8_pos += ch.len_utf8();
            valid_offsets.insert(u16_pos, u8_pos);
            boundary_cols.push(u16_pos);
        }
        let trimmed_u16_len = u16_pos;

        let col = match selector {
            ColSelector::Zero => 0,
            ColSelector::Boundary(i) => boundary_cols[i % boundary_cols.len()],
            ColSelector::MidSurrogate(i) => {
                if mid_surrogates.is_empty() {
                    trimmed_u16_len + 1
                } else {
                    mid_surrogates[i % mid_surrogates.len()]
                }
            }
            ColSelector::PastEnd(delta) => trimmed_u16_len.saturating_add(delta),
            ColSelector::Max => usize::MAX,
            ColSelector::Raw(c) => c,
        };

        let result = utf16_to_utf8_offset(bytes, col);
        match result {
            Ok(off) => {
                prop_assert!(col <= trimmed_u16_len);
                prop_assert!(trimmed.is_char_boundary(off));
                prop_assert_eq!(trimmed[..off].encode_utf16().count(), col);
                prop_assert_eq!(valid_offsets.get(&col).copied(), Some(off));
            }
            Err(err) => {
                prop_assert!(matches!(err, LinchpinError::Usage(_)));
                prop_assert!(
                    col > trimmed_u16_len || mid_surrogates.contains(&col),
                    "unexpected Err for valid col {col} in {trimmed:?}: {err:?}"
                );
            }
        }
    }
}

fn invalid_utf8_fragment_strategy() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        Just(vec![0xff]),
        Just(vec![0xfe]),
        Just(vec![0xc0, 0xaf]),
        Just(vec![0xc1, 0xbf]),
        Just(vec![0xf5, 0x80, 0x80, 0x80]),
        Just(vec![0xe2, 0x82]),
        Just(vec![0xf0, 0x9f, 0x98]),
        Just(vec![0xed, 0xa0, 0x80]),
        Just(vec![0x80]),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn utf16_to_utf8_offset_rejects_invalid_utf8(
        prefix in prop::collection::vec(any::<u8>(), 0..=16),
        bad in invalid_utf8_fragment_strategy(),
        suffix in prop::collection::vec(any::<u8>(), 0..=16),
        eol in prop::sample::select(vec![
            b"".as_slice(),
            b"\r\n".as_slice(),
            b"\n".as_slice(),
            b"\r".as_slice(),
        ]),
        col in prop_oneof![Just(0usize), 1..=64usize, Just(usize::MAX)],
    ) {
        let mut bytes = Vec::with_capacity(prefix.len() + bad.len() + suffix.len() + eol.len());
        bytes.extend_from_slice(&prefix);
        bytes.extend_from_slice(&bad);
        bytes.extend_from_slice(&suffix);
        bytes.extend_from_slice(eol);

        prop_assume!(std::str::from_utf8(strip_single_eol(&bytes)).is_err());

        let err = utf16_to_utf8_offset(&bytes, col).unwrap_err();
        prop_assert!(matches!(err, LinchpinError::Usage(_)));
    }
}
