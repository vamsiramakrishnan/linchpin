use hmac::{Hmac, Mac};
use linchpin::auth::AuthorizedScope;
use linchpin::ingestion::ingest;
use linchpin::model::{canonical, digest, sha256_hex, Batch, LinchpinError, Result};
use linchpin::release::{
    compute_candidate_digest, replay, sign_envelope, verify_argo_rollout, verify_pr,
    verify_promotion, verify_signature, verify_signature_checked, ArgoRolloutOptions,
    PromotionOptions, ReplayOptions, VerifyPrOptions,
};
use linchpin::store::{SQLiteStore, Store};
use proptest::prelude::*;
use serde_json::{json, Map, Value};
use sha2::Sha256;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use tempfile::TempDir;

type HmacSha256 = Hmac<Sha256>;

const RELEASE_SECRET: &[u8] = b"contracts-release-secret";
const HEAD_SHA: &str = "962cc0b111111111111111111111111111111111";
const ALT_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DIGEST_A: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const DIGEST_B: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
const POLICY_SHA: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const PLAN_SHA: &str = "4444444444444444444444444444444444444444444444444444444444444444";

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn canonical_without_sig(envelope: &Value) -> String {
    let mut map: Map<String, Value> = envelope.as_object().cloned().unwrap_or_default();
    map.remove("signature_sha256");
    canonical(&Value::Object(map))
}

fn expected_hmac_hex(envelope: &Value, secret: &[u8]) -> String {
    let canon = canonical_without_sig(envelope);
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(canon.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

fn expected_unsigned_hex(envelope: &Value) -> String {
    sha256_hex(canonical_without_sig(envelope).as_bytes())
}

fn resign_hmac(env: &mut Value, secret: &[u8]) {
    env["signature_alg"] = json!("hmac-sha256");
    let sig = expected_hmac_hex(env, secret);
    env["signature_sha256"] = json!(sig);
}

fn resign_unsigned(env: &mut Value) {
    env["signature_alg"] = json!("unsigned-sha256");
    let sig = expected_unsigned_hex(env);
    env["signature_sha256"] = json!(sig);
}

fn assert_usage_contains<T: std::fmt::Debug>(res: Result<T>, needle: &str) {
    match res {
        Err(LinchpinError::Usage(msg)) => assert!(
            msg.contains(needle),
            "expected usage error containing {needle:?}, got {msg:?}"
        ),
        other => panic!("expected Usage error containing {needle:?}, got {other:?}"),
    }
}

fn base_valid_envelope() -> Value {
    let mut env = json!({
        "receipt_id": "rcpt_20261226_962cc0b_deadbeef",
        "candidate_digest": DIGEST_A,
        "base": "demo",
        "head": "demo_complete",
        "repo": "demo/pricing",
        "head_commit": HEAD_SHA,
        "policy_sha256": POLICY_SHA,
        "plan_sha256": PLAN_SHA,
        "policy_path": "presubmit.toml",
        "plan_path": "quality.toml",
        "signature_alg": "hmac-sha256",
        "signature_sha256": "",
        "axes": {
            "execution": {
                "status": "PASS",
                "run_status": "pass"
            },
            "epistemic_coverage": {
                "status": "COMPLETE",
                "coverage": "indexed_scope",
                "fallback_reasons": [],
                "gaps": []
            },
            "behavioral_strength": {
                "status": "MUTATION_VERIFIED",
                "score": "3 / 3"
            }
        },
        "fresh_reviewers": {
            "impact": "PASS",
            "tests": "PASS",
            "security": "NOT_RUN",
            "rules": "PASS"
        },
        "presubmit": {
            "coverage": "indexed_scope",
            "fallback_reasons": [],
            "gap_counts": { "base": 0, "head": 0 },
            "run": { "status": "pass" }
        },
        "reproduce_locally": "linchpin replay rcpt_20261226_962cc0b_deadbeef"
    });
    resign_hmac(&mut env, RELEASE_SECRET);
    env
}

fn base_promo_opts<'a>(secret: Option<&'a [u8]>, allow_unsigned: bool) -> PromotionOptions<'a> {
    PromotionOptions {
        rollout_digest: DIGEST_A,
        pr_head: HEAD_SHA,
        allow_partial_with_approval: false,
        approved_gaps: &[],
        allow_unverified_mutation: false,
        allow_unsigned,
        secret,
    }
}

fn argo_app(sha: &str, image: &str) -> Value {
    json!({
        "kind": "Application",
        "metadata": { "name": "pricing-prod" },
        "spec": {
            "project": "core",
            "source": { "repoURL": "https://example.invalid/gitops" }
        },
        "status": {
            "sync": { "status": "Synced", "revision": sha },
            "health": { "status": "Healthy" },
            "summary": { "images": [image] }
        }
    })
}

fn base_argo_opts<'a>(
    revision: &'a str,
    image: &'a str,
    envelope: Option<&'a Value>,
) -> ArgoRolloutOptions<'a> {
    ArgoRolloutOptions {
        project: "core",
        name: "pricing-prod",
        revision,
        image,
        envelope,
        allow_unverified_mutation: false,
        allow_unsigned: false,
        secret: Some(RELEASE_SECRET),
    }
}

fn setup_store() -> (TempDir, PathBuf, Arc<SQLiteStore>) {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("rel.sqlite");
    let store = Arc::new(SQLiteStore::open(db.to_str().unwrap()).unwrap());
    ingest(store.as_ref(), &root().join("examples/demo.json"), None).unwrap();
    ingest(
        store.as_ref(),
        &root().join("examples/head.json"),
        Some("demo"),
    )
    .unwrap();
    let mut complete: Value =
        serde_json::from_slice(&fs::read(root().join("examples/demo.json")).unwrap()).unwrap();
    let head_doc: Value =
        serde_json::from_slice(&fs::read(root().join("examples/head.json")).unwrap()).unwrap();
    complete["view"] = json!("demo_complete");
    let targets = complete["targets"].as_array_mut().unwrap();
    targets[0]["commit"] = head_doc["targets"][0]["commit"].clone();
    targets[0]["scip"] = head_doc["targets"][0]["scip"].clone();
    targets[0]["sha256"] = head_doc["targets"][0]["sha256"].clone();
    targets[0]["sources"] = head_doc["targets"][0]["sources"].clone();
    targets[0]["checksums"] = head_doc["targets"][0]["checksums"].clone();
    targets[1]["pins"]["demo/pricing"] = head_doc["targets"][0]["commit"].clone();
    complete["runtime"] = Value::Null;
    complete["supply"] = Value::Null;
    let ex_link = dir.path().join("ex_complete");
    for sub in ["pricing-next", "shop"] {
        let dst = ex_link.join(sub);
        fs::create_dir_all(&dst).unwrap();
        for entry in fs::read_dir(root().join("examples").join(sub)).unwrap() {
            let e = entry.unwrap();
            if e.file_type().unwrap().is_file() {
                fs::copy(e.path(), dst.join(e.file_name())).unwrap();
            }
        }
    }
    let complete_path = ex_link.join("demo_complete.json");
    fs::write(&complete_path, serde_json::to_vec(&complete).unwrap()).unwrap();
    ingest(store.as_ref(), &complete_path, None).unwrap();
    (dir, db, store)
}

fn write_configs(dir: &Path, py_code: &str) -> (PathBuf, PathBuf, PathBuf) {
    let receipts = dir.join("receipts");
    let plan = dir.join("quality.toml");
    let policy = dir.join("presubmit.toml");
    let plan_toml = format!(
        "[checks.ok]\nargv = [\"python3\", \"-c\", {}]\ntimeout = 10\n",
        serde_json::to_string(py_code).unwrap()
    );
    fs::write(&plan, plan_toml).unwrap();
    fs::write(
        &policy,
        "mandatory = [\"ok\"]\nfallback = [\"ok\"]\n\n[repos]\n\"demo/pricing\" = [\"ok\"]\n\"demo/shop\" = [\"ok\"]\n",
    )
    .unwrap();
    (receipts, policy, plan)
}

fn write_receipt(receipts: &Path, receipt_id: &str, env: &Value) {
    fs::create_dir_all(receipts).unwrap();
    fs::write(
        receipts.join(format!("{receipt_id}.json")),
        serde_json::to_vec_pretty(env).unwrap(),
    )
    .unwrap();
}

struct ReplayFixture {
    dir: TempDir,
    store: Arc<SQLiteStore>,
    receipts: PathBuf,
    policy: PathBuf,
    plan: PathBuf,
    env: Value,
}

fn setup_replay_fixture(py_code: &str, execute: bool) -> ReplayFixture {
    let (dir, _db, store) = setup_store();
    let (receipts, policy, plan) = write_configs(dir.path(), py_code);
    let scope = AuthorizedScope::unrestricted_local();
    let oracle_pass = json!({ "status": "pass", "discriminating_score": "1 / 1" });
    let env = verify_pr(
        store.as_ref(),
        &VerifyPrOptions {
            base: "demo",
            head: "demo_complete",
            repo: "demo/pricing",
            policy_path: &policy,
            plan_path: &plan,
            execute,
            oracle_result: Some(&oracle_pass),
            fresh_reviewers: None,
            receipts_dir: Some(&receipts),
            secret: Some(RELEASE_SECRET),
            allow_unsigned: false,
        },
        &scope,
    )
    .unwrap();
    ReplayFixture {
        dir,
        store,
        receipts,
        policy,
        plan,
        env,
    }
}

fn run_replay(fixture: &ReplayFixture, execute: bool) -> Value {
    let scope = AuthorizedScope::unrestricted_local();
    let rid = fixture.env["receipt_id"].as_str().unwrap();
    replay(
        fixture.store.as_ref(),
        &ReplayOptions {
            receipt_id: rid,
            receipts_dir: Some(&fixture.receipts),
            workspace_root: Some(fixture.dir.path()),
            policy_override: Some(&fixture.policy),
            plan_override: Some(&fixture.plan),
            execute,
            allow_unsigned: false,
            secret: Some(RELEASE_SECRET),
        },
        &scope,
    )
    .unwrap()
}

fn enumerate_mutations(val: &Value, is_root: bool, path: &str, out: &mut Vec<(String, Value)>) {
    match val {
        Value::Object(map) => {
            if map.is_empty() {
                let mut mutated = Map::new();
                mutated.insert("_m".to_string(), Value::Bool(true));
                out.push((format!("{path}.<empty>"), Value::Object(mutated)));
                return;
            }
            for (k, v) in map {
                if is_root && (k == "signature_sha256" || k == "signature_alg") {
                    continue;
                }
                let child_path = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                // Key-name mutation.
                let mut renamed = map.clone();
                let removed = renamed.remove(k).unwrap();
                let mut new_key = format!("{k}_m");
                while renamed.contains_key(&new_key) {
                    new_key.push('_');
                }
                renamed.insert(new_key, removed);
                out.push((format!("key:{child_path}"), Value::Object(renamed)));

                // Leaf-value mutations beneath this key.
                let mut sub = Vec::new();
                enumerate_mutations(v, false, &child_path, &mut sub);
                for (sp, mv) in sub {
                    let mut cloned = map.clone();
                    cloned.insert(k.clone(), mv);
                    out.push((sp, Value::Object(cloned)));
                }
            }
        }
        Value::Array(arr) => {
            if arr.is_empty() {
                out.push((format!("{path}[]"), json!(["m"])));
                return;
            }
            for (idx, elem) in arr.iter().enumerate() {
                let mut sub = Vec::new();
                enumerate_mutations(elem, false, &format!("{path}[{idx}]"), &mut sub);
                for (sp, mv) in sub {
                    let mut cloned = arr.clone();
                    cloned[idx] = mv;
                    out.push((sp, Value::Array(cloned)));
                }
            }
        }
        Value::Bool(b) => out.push((path.to_string(), Value::Bool(!b))),
        Value::Number(n) => {
            let mutated = if let Some(i) = n.as_i64() {
                json!(i.checked_add(1).unwrap_or(i - 1))
            } else if let Some(u) = n.as_u64() {
                json!(u.checked_add(1).unwrap_or(u - 1))
            } else if let Some(f) = n.as_f64() {
                let next = if f.abs() < 1e100 { f + 1.0 } else { f * 0.5 };
                serde_json::Number::from_f64(next)
                    .map(Value::Number)
                    .unwrap_or(Value::Null)
            } else {
                Value::Null
            };
            out.push((path.to_string(), mutated));
        }
        Value::String(s) => out.push((path.to_string(), Value::String(format!("{s}x")))),
        Value::Null => out.push((path.to_string(), Value::Bool(true))),
    }
}

fn cli_cmd(db: &Path, dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_linchpin"));
    cmd.env_remove("LINCHPIN_HMAC_KEY")
        .env_remove("DEPWALK_HMAC_KEY")
        .env("LINCHPIN_DB", db)
        .env("LINCHPIN_RUNS", dir.join("runs"));
    cmd
}

fn run_cli_verify_pr_unsigned(
    db: &Path,
    dir: &Path,
    policy: &Path,
    plan: &Path,
    receipts: &Path,
) -> Output {
    cli_cmd(db, dir)
        .args([
            "verify-pr",
            "demo",
            "demo_complete",
            "demo/pricing",
            "--policy",
            policy.to_str().unwrap(),
            "--plan",
            plan.to_str().unwrap(),
            "--run",
            "--receipts-dir",
            receipts.to_str().unwrap(),
            "--allow-unsigned-local",
        ])
        .output()
        .unwrap()
}

/// Publish `targets` as they are, however odd, over batches that already exist.
fn publish_synthetic_view(store: &SQLiteStore, view_name: &str, targets: Value) {
    let ids = targets.as_array().unwrap().iter();
    let ids: BTreeSet<&str> = ids.filter_map(|t| t["batch"].as_str()).collect();
    let evidence = |id| json!({"repo": "@supply", "target": id, "status": "evidence", "batch": id});
    let holders: Vec<Value> = ids.iter().map(evidence).collect();
    let batches = ids.iter().map(|id| (id.to_string(), Batch::default()));
    let name = format!("{view_name}_batches");
    let manifest = json!({"view": name, "targets": holders});
    store.publish(&name, &manifest, &batches.collect()).unwrap();
    let manifest = json!({"view": view_name, "targets": targets});
    store
        .publish(view_name, &manifest, &BTreeMap::new())
        .unwrap();
}

// --- 1. Property tests ---

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn prop_changing_any_signed_field_or_key_fails_verification(
        secret in prop::collection::vec(any::<u8>(), 1..=64),
        suffix in "[a-zA-Z0-9_-]{1,12}",
        base_name in "[a-z0-9_-]{1,10}",
        head_name in "[a-z0-9_-]{1,10}",
        repo_org in "[a-z0-9]{1,8}",
        repo_name in "[a-z0-9]{1,8}",
        head_commit in "[0-9a-f]{40}",
        cand_hex in "[0-9a-f]{64}",
        pol_hex in "[0-9a-f]{64}",
        plan_hex in "[0-9a-f]{64}",
        extra_bool in any::<bool>(),
        extra_num in -10_000i64..=10_000i64,
        extra_str in "[a-zA-Z0-9 _-]{0,16}",
        is_partial in any::<bool>(),
        gap_code in "[A-Z_]{3,10}",
        gap_target in "[a-z0-9_/-]{2,12}",
        gap_detail in "[a-zA-Z0-9 ]{0,12}",
        fb_reason in "[a-z_]{3,12}".prop_filter("distinct from incomplete", |s| s != "incomplete"),
    ) {
        let receipt_id = format!("rcpt_{suffix}");
        let cand_digest = format!("sha256:{cand_hex}");
        let repo = format!("{repo_org}/{repo_name}");
        let (epi_status, cov, fallback_reasons, gaps, gap_counts, approved_gaps) = if is_partial {
            (
                "PARTIAL_FALLBACK",
                "partial",
                vec!["incomplete".to_string(), fb_reason.clone()],
                vec![json!({
                    "code": gap_code.clone(),
                    "target": gap_target.clone(),
                    "detail": gap_detail.clone(),
                })],
                json!({ "base": 0, "head": 1 }),
                vec![format!("{gap_code}:{gap_target}"), fb_reason.clone()],
            )
        } else {
            (
                "COMPLETE",
                "indexed_scope",
                Vec::new(),
                Vec::new(),
                json!({ "base": 0, "head": 0 }),
                Vec::new(),
            )
        };

        let template = json!({
            "receipt_id": receipt_id.clone(),
            "candidate_digest": cand_digest.clone(),
            "base": base_name,
            "head": head_name,
            "repo": repo,
            "head_commit": head_commit.clone(),
            "policy_sha256": pol_hex,
            "plan_sha256": plan_hex,
            "policy_path": "presubmit.toml",
            "plan_path": "quality.toml",
            "signature_alg": "hmac-sha256",
            "signature_sha256": "",
            "axes": {
                "execution": {
                    "status": "PASS",
                    "run_status": "pass"
                },
                "epistemic_coverage": {
                    "status": epi_status,
                    "coverage": cov,
                    "fallback_reasons": fallback_reasons.clone(),
                    "gaps": gaps
                },
                "behavioral_strength": {
                    "status": "MUTATION_VERIFIED",
                    "score": { "killed": extra_num, "note": extra_str.clone() }
                }
            },
            "fresh_reviewers": {
                "impact": if is_partial { "PARTIAL" } else { "PASS" },
                "tests": "PASS",
                "security": "NOT_RUN",
                "rules": "PASS",
                "flag": extra_bool,
                "optional": Value::Null,
                "nested_alg": { "signature_alg": "inside-payload" },
                "items": [extra_str.clone(), extra_num, extra_bool, null]
            },
            "presubmit": {
                "coverage": cov,
                "fallback_reasons": fallback_reasons,
                "gap_counts": gap_counts,
                "run": { "status": "pass", "ok": extra_bool, "count": extra_num },
                "empty_obj": {}
            },
            "reproduce_locally": format!("linchpin replay {receipt_id}")
        });

        let mut mutations = Vec::new();
        enumerate_mutations(&template, true, "", &mut mutations);
        prop_assert!(
            mutations.len() > 25,
            "expected comprehensive mutation coverage, got {} mutations",
            mutations.len()
        );

        for use_hmac in [true, false] {
            let mut valid = template.clone();
            let (secret_opt, allow_unsigned) = if use_hmac {
                resign_hmac(&mut valid, &secret);
                (Some(secret.as_slice()), false)
            } else {
                resign_unsigned(&mut valid);
                (None, true)
            };

            let promo_opts = PromotionOptions {
                rollout_digest: &cand_digest,
                pr_head: &head_commit,
                allow_partial_with_approval: is_partial,
                approved_gaps: &approved_gaps,
                allow_unverified_mutation: false,
                allow_unsigned,
                secret: secret_opt,
            };

            prop_assert_eq!(
                verify_signature_checked(&valid, secret_opt, allow_unsigned).unwrap(),
                true
            );
            prop_assert_eq!(verify_signature(&valid, secret_opt), use_hmac);
            prop_assert!(
                verify_promotion(&valid, &promo_opts).is_ok(),
                "baseline valid envelope rejected (use_hmac={use_hmac})"
            );

            for (path, mutated_body) in &mutations {
                let mut mutated = mutated_body.clone();
                if let Some(obj) = mutated.as_object_mut() {
                    obj.insert("signature_sha256".to_string(), valid["signature_sha256"].clone());
                    obj.insert("signature_alg".to_string(), valid["signature_alg"].clone());
                }
                let checked = verify_signature_checked(&mutated, secret_opt, allow_unsigned);
                prop_assert!(
                    !matches!(checked, Ok(true)),
                    "mutated {path} (use_hmac={use_hmac}) unexpectedly verified as Ok(true)"
                );
                prop_assert!(
                    !verify_signature(&mutated, secret_opt),
                    "mutated {path} (use_hmac={use_hmac}) unexpectedly passed verify_signature"
                );
                prop_assert!(
                    verify_promotion(&mutated, &promo_opts).is_err(),
                    "mutated {path} (use_hmac={use_hmac}) unexpectedly passed verify_promotion"
                );
            }
        }
    }

    #[test]
    fn prop_signature_algorithm_downgrade_matrix(
        secret in prop::collection::vec(any::<u8>(), 1..=64),
        unknown_alg in "[a-zA-Z0-9_-]{0,24}"
            .prop_filter("must not match known algorithms", |s| {
                s != "hmac-sha256" && s != "unsigned-sha256"
            }),
        non_string_choice in 0u8..4,
        payload in "[a-zA-Z0-9 _-]{0,24}",
    ) {
        let non_string_alg = match non_string_choice {
            0 => json!(42),
            1 => json!(true),
            2 => json!([]),
            _ => json!({ "alg": "hmac-sha256" }),
        };

        #[derive(Clone)]
        enum AlgSpec {
            HmacSha256,
            UnsignedSha256,
            Absent,
            Null,
            Unknown(Value),
        }

        let algs = [
            AlgSpec::HmacSha256,
            AlgSpec::UnsignedSha256,
            AlgSpec::Absent,
            AlgSpec::Null,
            AlgSpec::Unknown(Value::String(unknown_alg)),
            AlgSpec::Unknown(non_string_alg),
        ];

        for alg in &algs {
            let mut env = json!({
                "receipt_id": "rcpt_matrix",
                "payload": payload.clone(),
                "signature_sha256": ""
            });
            match alg {
                AlgSpec::HmacSha256 => env["signature_alg"] = json!("hmac-sha256"),
                AlgSpec::UnsignedSha256 => env["signature_alg"] = json!("unsigned-sha256"),
                AlgSpec::Absent => {
                    env.as_object_mut().unwrap().remove("signature_alg");
                }
                AlgSpec::Null => env["signature_alg"] = Value::Null,
                AlgSpec::Unknown(v) => env["signature_alg"] = v.clone(),
            }

            let sig_hmac = expected_hmac_hex(&env, &secret);
            let sig_unsigned = expected_unsigned_hex(&env);

            for key_present in [true, false] {
                let key_opt = key_present.then_some(secret.as_slice());
                for allow_unsigned in [false, true] {
                    for sig_is_hmac in [true, false] {
                        env["signature_sha256"] = json!(if sig_is_hmac {
                            &sig_hmac
                        } else {
                            &sig_unsigned
                        });

                        let checked = verify_signature_checked(&env, key_opt, allow_unsigned);
                        if !key_present && !allow_unsigned {
                            prop_assert!(
                                matches!(checked, Err(LinchpinError::Usage(_))),
                                "missing key with allow_unsigned=false must fail closed with Usage error, got {checked:?}"
                            );
                        } else {
                            let expected = match alg {
                                AlgSpec::HmacSha256 => key_present && sig_is_hmac,
                                AlgSpec::UnsignedSha256 => !key_present && allow_unsigned && !sig_is_hmac,
                                AlgSpec::Absent | AlgSpec::Null => {
                                    if key_present {
                                        sig_is_hmac
                                    } else {
                                        allow_unsigned && !sig_is_hmac
                                    }
                                }
                                AlgSpec::Unknown(_) => false,
                            };
                            prop_assert!(
                                matches!(checked, Ok(v) if v == expected),
                                "unexpected checked result for key_present={key_present}, allow_unsigned={allow_unsigned}, sig_is_hmac={sig_is_hmac}: expected Ok({expected}), got {checked:?}"
                            );
                        }

                        let expected_simple = key_present
                            && sig_is_hmac
                            && matches!(
                                alg,
                                AlgSpec::HmacSha256 | AlgSpec::Absent | AlgSpec::Null
                            );
                        prop_assert_eq!(
                            verify_signature(&env, key_opt),
                            expected_simple,
                            "unexpected verify_signature result for key_present={}, sig_is_hmac={}",
                            key_present,
                            sig_is_hmac
                        );
                    }
                }
            }
        }
    }
}

// --- 2. Direct CLI fail-closed tests ---

#[test]
fn cli_verify_pr_requires_hmac_key_unless_allow_unsigned_local() {
    let (dir, db, _store) = setup_store();
    let (receipts, policy, plan) = write_configs(dir.path(), "print('ok')");

    let denied = cli_cmd(&db, dir.path())
        .args([
            "verify-pr",
            "demo",
            "demo_complete",
            "demo/pricing",
            "--policy",
            policy.to_str().unwrap(),
            "--plan",
            plan.to_str().unwrap(),
            "--run",
            "--receipts-dir",
            receipts.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(denied.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&denied.stderr).contains("HMAC key required"),
        "stderr: {}",
        String::from_utf8_lossy(&denied.stderr)
    );
    assert!(!receipts.exists());

    let allowed = run_cli_verify_pr_unsigned(&db, dir.path(), &policy, &plan, &receipts);
    assert_eq!(
        allowed.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&allowed.stderr)
    );
    let doc: Value = serde_json::from_slice(&allowed.stdout).unwrap();
    assert_eq!(doc["signature_alg"], "unsigned-sha256");
    assert_eq!(doc["axes"]["execution"]["status"], "PASS");
    assert_eq!(doc["axes"]["epistemic_coverage"]["status"], "COMPLETE");
    let rid = doc["receipt_id"].as_str().unwrap();
    assert!(receipts.join(format!("{rid}.json")).is_file());
}

#[test]
fn cli_replay_requires_hmac_key_unless_allow_unsigned_local() {
    let (dir, db, _store) = setup_store();
    let (receipts, policy, plan) = write_configs(dir.path(), "print('ok')");

    let created = run_cli_verify_pr_unsigned(&db, dir.path(), &policy, &plan, &receipts);
    assert_eq!(created.status.code(), Some(0));
    let created_doc: Value = serde_json::from_slice(&created.stdout).unwrap();
    let rid = created_doc["receipt_id"].as_str().unwrap();

    let denied = cli_cmd(&db, dir.path())
        .args([
            "replay",
            rid,
            "--receipts-dir",
            receipts.to_str().unwrap(),
            "--policy",
            policy.to_str().unwrap(),
            "--plan",
            plan.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(denied.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&denied.stderr).contains("HMAC key required"),
        "stderr: {}",
        String::from_utf8_lossy(&denied.stderr)
    );

    let allowed = cli_cmd(&db, dir.path())
        .args([
            "replay",
            rid,
            "--receipts-dir",
            receipts.to_str().unwrap(),
            "--policy",
            policy.to_str().unwrap(),
            "--plan",
            plan.to_str().unwrap(),
            "--allow-unsigned-local",
        ])
        .output()
        .unwrap();
    assert_eq!(
        allowed.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&allowed.stderr)
    );
    let doc: Value = serde_json::from_slice(&allowed.stdout).unwrap();
    assert_eq!(doc["signature_valid"], true);
    assert_eq!(doc["isomorphic"], true);
}

#[test]
fn cli_verify_rollout_requires_hmac_key_unless_allow_unsigned_local() {
    let (dir, db, _store) = setup_store();
    let (receipts, policy, plan) = write_configs(dir.path(), "print('ok')");

    let created = run_cli_verify_pr_unsigned(&db, dir.path(), &policy, &plan, &receipts);
    assert_eq!(created.status.code(), Some(0));
    let env_doc: Value = serde_json::from_slice(&created.stdout).unwrap();
    let rid = env_doc["receipt_id"].as_str().unwrap();
    let sha = env_doc["head_commit"].as_str().unwrap();
    let digest_str = env_doc["candidate_digest"].as_str().unwrap();
    let image = format!("registry.invalid/pricing@{digest_str}");
    let app_file = dir.path().join("app.json");
    fs::write(
        &app_file,
        serde_json::to_vec(&argo_app(sha, &image)).unwrap(),
    )
    .unwrap();
    let env_file = receipts.join(format!("{rid}.json"));

    let denied = cli_cmd(&db, dir.path())
        .args([
            "verify-rollout",
            "--project",
            "core",
            "--name",
            "pricing-prod",
            "--revision",
            sha,
            "--image",
            &image,
            "--envelope",
            env_file.to_str().unwrap(),
            "--app-file",
            app_file.to_str().unwrap(),
            "--allow-unverified-mutation",
        ])
        .output()
        .unwrap();
    assert_eq!(denied.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&denied.stderr).contains("HMAC key required"),
        "stderr: {}",
        String::from_utf8_lossy(&denied.stderr)
    );

    let allowed = cli_cmd(&db, dir.path())
        .args([
            "verify-rollout",
            "--project",
            "core",
            "--name",
            "pricing-prod",
            "--revision",
            sha,
            "--image",
            &image,
            "--envelope",
            env_file.to_str().unwrap(),
            "--app-file",
            app_file.to_str().unwrap(),
            "--allow-unverified-mutation",
            "--allow-unsigned-local",
        ])
        .output()
        .unwrap();
    assert_eq!(
        allowed.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&allowed.stderr)
    );
    let doc: Value = serde_json::from_slice(&allowed.stdout).unwrap();
    assert_eq!(doc["evidence"], "argo_summary");
    assert_eq!(doc["promotion"]["admitted"], true);
}

// --- 3. Signing & verification direct contracts ---

#[test]
fn sign_envelope_matches_independent_hmac_is_deterministic_and_secret_sensitive() {
    let mut env = base_valid_envelope();
    let sig_a1 = sign_envelope(&env, Some(b"secret-a"));
    let sig_a2 = sign_envelope(&env, Some(b"secret-a"));
    let sig_b = sign_envelope(&env, Some(b"secret-b"));

    assert_eq!(sig_a1.len(), 64);
    assert!(sig_a1
        .bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    assert_eq!(sig_a1, sig_a2);
    assert_eq!(sig_a1, expected_hmac_hex(&env, b"secret-a"));
    assert_ne!(sig_a1, sig_b);

    // Changing existing signature_sha256 must not affect the computed signature.
    env["signature_sha256"] = json!("0000");
    assert_eq!(sign_envelope(&env, Some(b"secret-a")), sig_a1);

    env["signature_sha256"] = json!(sig_a1);
    assert!(verify_signature_checked(&env, Some(b"secret-a"), false).unwrap());
    assert!(!verify_signature_checked(&env, Some(b"secret-b"), false).unwrap());
}

#[test]
fn verify_signature_contract_matrix() {
    let hmac_env = base_valid_envelope();
    assert!(verify_signature(&hmac_env, Some(RELEASE_SECRET)));
    assert!(!verify_signature(&hmac_env, Some(b"wrong-secret")));
    assert!(!verify_signature(&hmac_env, None));

    let mut tampered = hmac_env.clone();
    tampered["repo"] = json!("demo/other");
    assert!(!verify_signature(&tampered, Some(RELEASE_SECRET)));

    let mut bad_hex = hmac_env.clone();
    bad_hex["signature_sha256"] = json!("not-hex!");
    assert!(!verify_signature(&bad_hex, Some(RELEASE_SECRET)));

    let mut missing_sig = hmac_env.clone();
    missing_sig
        .as_object_mut()
        .unwrap()
        .remove("signature_sha256");
    assert!(!verify_signature(&missing_sig, Some(RELEASE_SECRET)));

    let mut unsigned_env = hmac_env.clone();
    resign_unsigned(&mut unsigned_env);
    assert!(!verify_signature(&unsigned_env, None));
    assert!(!verify_signature(&unsigned_env, Some(RELEASE_SECRET)));
}

// --- 4. verify_promotion contracts ---

#[test]
fn verify_promotion_rejects_mutation_failed_even_with_allow_unverified() {
    let mut env = base_valid_envelope();
    env["axes"]["behavioral_strength"]["status"] = json!("MUTATION_FAILED");
    resign_hmac(&mut env, RELEASE_SECRET);
    let mut opts = base_promo_opts(Some(RELEASE_SECRET), false);
    opts.allow_unverified_mutation = true;
    assert_usage_contains(verify_promotion(&env, &opts), "behavioral_strength");
}

#[test]
fn verify_promotion_admits_not_run_only_when_allow_unverified_mutation_true() {
    let mut env = base_valid_envelope();
    env["axes"]["behavioral_strength"]["status"] = json!("NOT_RUN");
    env["axes"]["behavioral_strength"]["score"] = Value::Null;
    resign_hmac(&mut env, RELEASE_SECRET);

    let mut deny_opts = base_promo_opts(Some(RELEASE_SECRET), false);
    deny_opts.allow_unverified_mutation = false;
    assert_usage_contains(verify_promotion(&env, &deny_opts), "behavioral_strength");

    let mut allow_opts = base_promo_opts(Some(RELEASE_SECRET), false);
    allow_opts.allow_unverified_mutation = true;
    let out = verify_promotion(&env, &allow_opts).unwrap();
    assert!(out.admitted);
}

#[test]
fn verify_promotion_rejects_partial_fallback_with_empty_gaps_and_empty_reasons() {
    let mut env = base_valid_envelope();
    env["axes"]["epistemic_coverage"]["status"] = json!("PARTIAL_FALLBACK");
    env["axes"]["epistemic_coverage"]["coverage"] = json!("partial");
    env["axes"]["epistemic_coverage"]["gaps"] = json!([]);
    env["axes"]["epistemic_coverage"]["fallback_reasons"] = json!([]);
    env["presubmit"]["coverage"] = json!("partial");
    env["presubmit"]["fallback_reasons"] = json!([]);
    env["presubmit"]["gap_counts"] = json!({ "base": 0, "head": 0 });
    resign_hmac(&mut env, RELEASE_SECRET);

    let mut opts = base_promo_opts(Some(RELEASE_SECRET), false);
    opts.allow_partial_with_approval = true;
    assert_usage_contains(
        verify_promotion(&env, &opts),
        "without enumerable gaps or fallback reasons",
    );
}

#[test]
fn verify_promotion_accepts_partial_fallback_with_approved_reason_and_zero_gaps() {
    let mut env = base_valid_envelope();
    env["axes"]["epistemic_coverage"]["status"] = json!("PARTIAL_FALLBACK");
    env["axes"]["epistemic_coverage"]["coverage"] = json!("indexed_scope");
    env["axes"]["epistemic_coverage"]["gaps"] = json!([]);
    env["axes"]["epistemic_coverage"]["fallback_reasons"] = json!(["unmapped:demo/pricing"]);
    env["presubmit"]["coverage"] = json!("indexed_scope");
    env["presubmit"]["fallback_reasons"] = json!(["unmapped:demo/pricing"]);
    env["presubmit"]["gap_counts"] = json!({ "base": 0, "head": 0 });
    resign_hmac(&mut env, RELEASE_SECRET);

    let mut unapproved_opts = base_promo_opts(Some(RELEASE_SECRET), false);
    unapproved_opts.allow_partial_with_approval = true;
    assert_usage_contains(
        verify_promotion(&env, &unapproved_opts),
        "unapproved fallback reason: unmapped:demo/pricing",
    );

    let approved = vec!["unmapped:demo/pricing".to_string()];
    let mut approved_opts = base_promo_opts(Some(RELEASE_SECRET), false);
    approved_opts.allow_partial_with_approval = true;
    approved_opts.approved_gaps = &approved;
    let out = verify_promotion(&env, &approved_opts).unwrap();
    assert!(out.admitted);
}

#[test]
fn verify_promotion_requires_explicit_approval_for_incomplete_when_gaps_empty() {
    let mut env = base_valid_envelope();
    env["axes"]["epistemic_coverage"]["status"] = json!("PARTIAL_FALLBACK");
    env["axes"]["epistemic_coverage"]["coverage"] = json!("partial");
    env["axes"]["epistemic_coverage"]["gaps"] = json!([]);
    env["axes"]["epistemic_coverage"]["fallback_reasons"] = json!(["incomplete"]);
    env["presubmit"]["coverage"] = json!("partial");
    env["presubmit"]["fallback_reasons"] = json!(["incomplete"]);
    env["presubmit"]["gap_counts"] = json!({ "base": 0, "head": 0 });
    resign_hmac(&mut env, RELEASE_SECRET);

    let mut opts = base_promo_opts(Some(RELEASE_SECRET), false);
    opts.allow_partial_with_approval = true;
    assert_usage_contains(
        verify_promotion(&env, &opts),
        "unapproved fallback reason: incomplete",
    );

    let approved = vec!["incomplete".to_string()];
    opts.approved_gaps = &approved;
    assert!(verify_promotion(&env, &opts).unwrap().admitted);
}

#[test]
fn verify_promotion_rejects_malformed_gaps_missing_or_empty_code_or_target() {
    let malformed_cases = [
        json!({ "target": "demo/pricing" }),
        json!({ "code": "", "target": "demo/pricing" }),
        json!({ "code": "UNINDEXED" }),
        json!({ "code": "UNINDEXED", "target": "" }),
    ];
    for gap in malformed_cases {
        let mut env = base_valid_envelope();
        env["axes"]["epistemic_coverage"]["status"] = json!("PARTIAL_FALLBACK");
        env["axes"]["epistemic_coverage"]["coverage"] = json!("partial");
        env["axes"]["epistemic_coverage"]["gaps"] = json!([gap]);
        env["axes"]["epistemic_coverage"]["fallback_reasons"] = json!(["incomplete"]);
        env["presubmit"]["coverage"] = json!("partial");
        env["presubmit"]["fallback_reasons"] = json!(["incomplete"]);
        env["presubmit"]["gap_counts"] = json!({ "base": 0, "head": 1 });
        resign_hmac(&mut env, RELEASE_SECRET);

        let approved = vec!["incomplete".to_string()];
        let mut opts = base_promo_opts(Some(RELEASE_SECRET), false);
        opts.allow_partial_with_approval = true;
        opts.approved_gaps = &approved;
        assert_usage_contains(
            verify_promotion(&env, &opts),
            "malformed gap entry missing code or target",
        );
    }
}

// --- 5. replay isomorphism axis isolation & dry_run handling ---

#[test]
fn replay_single_axis_divergence_candidate_digest() {
    let mut fixture = setup_replay_fixture("print('ok')", true);
    let baseline = run_replay(&fixture, true);
    assert_eq!(baseline["isomorphic"], true);

    fixture.env["candidate_digest"] = json!(DIGEST_B);
    resign_hmac(&mut fixture.env, RELEASE_SECRET);
    let rid = fixture.env["receipt_id"].as_str().unwrap().to_string();
    write_receipt(&fixture.receipts, &rid, &fixture.env);

    let res = run_replay(&fixture, true);
    assert_eq!(res["signature_valid"], true);
    assert_eq!(res["isomorphic"], false);
    assert_ne!(
        res["recorded"]["candidate_digest"],
        res["replayed"]["candidate_digest"]
    );
    assert_eq!(res["recorded"]["coverage"], res["replayed"]["coverage"]);
    assert_eq!(
        res["recorded"]["fallback_reasons"],
        res["replayed"]["fallback_reasons"]
    );
    assert_eq!(res["recorded"]["run_status"], res["replayed"]["run_status"]);
}

#[test]
fn replay_single_axis_divergence_coverage() {
    let mut fixture = setup_replay_fixture("print('ok')", true);
    fixture.env["presubmit"]["coverage"] = json!("partial");
    fixture.env["axes"]["epistemic_coverage"]["status"] = json!("PARTIAL_FALLBACK");
    fixture.env["axes"]["epistemic_coverage"]["coverage"] = json!("partial");
    resign_hmac(&mut fixture.env, RELEASE_SECRET);
    let rid = fixture.env["receipt_id"].as_str().unwrap().to_string();
    write_receipt(&fixture.receipts, &rid, &fixture.env);

    let res = run_replay(&fixture, true);
    assert_eq!(res["signature_valid"], true);
    assert_eq!(res["isomorphic"], false);
    assert_eq!(
        res["recorded"]["candidate_digest"],
        res["replayed"]["candidate_digest"]
    );
    assert_ne!(res["recorded"]["coverage"], res["replayed"]["coverage"]);
    assert_eq!(
        res["recorded"]["fallback_reasons"],
        res["replayed"]["fallback_reasons"]
    );
    assert_eq!(res["recorded"]["run_status"], res["replayed"]["run_status"]);
}

#[test]
fn replay_single_axis_divergence_fallback_reasons() {
    let mut fixture = setup_replay_fixture("print('ok')", true);
    fixture.env["presubmit"]["fallback_reasons"] = json!(["unmapped:demo/pricing"]);
    fixture.env["axes"]["epistemic_coverage"]["status"] = json!("PARTIAL_FALLBACK");
    fixture.env["axes"]["epistemic_coverage"]["fallback_reasons"] =
        json!(["unmapped:demo/pricing"]);
    resign_hmac(&mut fixture.env, RELEASE_SECRET);
    let rid = fixture.env["receipt_id"].as_str().unwrap().to_string();
    write_receipt(&fixture.receipts, &rid, &fixture.env);

    let res = run_replay(&fixture, true);
    assert_eq!(res["signature_valid"], true);
    assert_eq!(res["isomorphic"], false);
    assert_eq!(
        res["recorded"]["candidate_digest"],
        res["replayed"]["candidate_digest"]
    );
    assert_eq!(res["recorded"]["coverage"], res["replayed"]["coverage"]);
    assert_ne!(
        res["recorded"]["fallback_reasons"],
        res["replayed"]["fallback_reasons"]
    );
    assert_eq!(res["recorded"]["run_status"], res["replayed"]["run_status"]);
}

#[test]
fn replay_single_axis_divergence_run_status() {
    let mut fixture = setup_replay_fixture("print('ok')", true);
    fixture.env["presubmit"]["run"]["status"] = json!("fail");
    fixture.env["axes"]["execution"]["status"] = json!("FAIL");
    fixture.env["axes"]["execution"]["run_status"] = json!("fail");
    resign_hmac(&mut fixture.env, RELEASE_SECRET);
    let rid = fixture.env["receipt_id"].as_str().unwrap().to_string();
    write_receipt(&fixture.receipts, &rid, &fixture.env);

    let res = run_replay(&fixture, true);
    assert_eq!(res["signature_valid"], true);
    assert_eq!(res["isomorphic"], false);
    assert_eq!(
        res["recorded"]["candidate_digest"],
        res["replayed"]["candidate_digest"]
    );
    assert_eq!(res["recorded"]["coverage"], res["replayed"]["coverage"]);
    assert_eq!(
        res["recorded"]["fallback_reasons"],
        res["replayed"]["fallback_reasons"]
    );
    assert_eq!(res["recorded"]["run_status"], "fail");
    assert_eq!(res["replayed"]["run_status"], "pass");
}

#[test]
fn replay_dry_run_recorded_with_execute_false_and_true() {
    let pass_fixture = setup_replay_fixture("print('ok')", false);
    assert_eq!(pass_fixture.env["presubmit"]["run"]["status"], "dry_run");

    let no_exec = run_replay(&pass_fixture, false);
    assert_eq!(no_exec["isomorphic"], true);
    assert_eq!(no_exec["recorded"]["run_status"], "dry_run");
    assert_eq!(no_exec["replayed"]["run_status"], "dry_run");

    let exec_pass = run_replay(&pass_fixture, true);
    assert_eq!(exec_pass["isomorphic"], true);
    assert_eq!(exec_pass["recorded"]["run_status"], "dry_run");
    assert_eq!(exec_pass["replayed"]["run_status"], "pass");

    let fail_fixture = setup_replay_fixture("import sys; sys.exit(1)", false);
    assert_eq!(fail_fixture.env["presubmit"]["run"]["status"], "dry_run");

    let fail_no_exec = run_replay(&fail_fixture, false);
    assert_eq!(fail_no_exec["isomorphic"], true);
    assert_eq!(fail_no_exec["replayed"]["run_status"], "dry_run");

    let fail_exec = run_replay(&fail_fixture, true);
    assert_eq!(fail_exec["isomorphic"], false);
    assert_eq!(fail_exec["recorded"]["run_status"], "dry_run");
    assert_eq!(fail_exec["replayed"]["run_status"], "fail");
}

// --- 6. verify_argo_rollout single-field mismatches ---

#[test]
fn verify_argo_rollout_accepts_valid_application_and_envelope() {
    let image = format!("registry.invalid/pricing@{DIGEST_A}");
    let app = argo_app(HEAD_SHA, &image);
    let env = base_valid_envelope();
    let out = verify_argo_rollout(&app, &base_argo_opts(HEAD_SHA, &image, Some(&env))).unwrap();
    assert_eq!(out.evidence, "argo_summary");
    assert!(out.promotion.unwrap().admitted);
}

#[test]
fn verify_argo_rollout_rejects_kind_mismatch() {
    let image = format!("registry.invalid/pricing@{DIGEST_A}");
    let mut app = argo_app(HEAD_SHA, &image);
    app["kind"] = json!("Deployment");
    assert_usage_contains(
        verify_argo_rollout(&app, &base_argo_opts(HEAD_SHA, &image, None)),
        "unexpected application or project",
    );
}

#[test]
fn verify_argo_rollout_rejects_name_mismatch() {
    let image = format!("registry.invalid/pricing@{DIGEST_A}");
    let mut app = argo_app(HEAD_SHA, &image);
    app["metadata"]["name"] = json!("other-app");
    assert_usage_contains(
        verify_argo_rollout(&app, &base_argo_opts(HEAD_SHA, &image, None)),
        "unexpected application or project",
    );
}

#[test]
fn verify_argo_rollout_rejects_project_mismatch() {
    let image = format!("registry.invalid/pricing@{DIGEST_A}");
    let mut app = argo_app(HEAD_SHA, &image);
    app["spec"]["project"] = json!("other-project");
    assert_usage_contains(
        verify_argo_rollout(&app, &base_argo_opts(HEAD_SHA, &image, None)),
        "unexpected application or project",
    );
}

#[test]
fn verify_argo_rollout_rejects_revision_mismatch() {
    let image = format!("registry.invalid/pricing@{DIGEST_A}");
    let mut app = argo_app(HEAD_SHA, &image);
    app["status"]["sync"]["revision"] = json!(ALT_SHA);
    assert_usage_contains(
        verify_argo_rollout(&app, &base_argo_opts(HEAD_SHA, &image, None)),
        "sync status or GitOps revision mismatch",
    );
}

#[test]
fn verify_argo_rollout_rejects_sync_status_not_synced() {
    let image = format!("registry.invalid/pricing@{DIGEST_A}");
    let mut app = argo_app(HEAD_SHA, &image);
    app["status"]["sync"]["status"] = json!("OutOfSync");
    assert_usage_contains(
        verify_argo_rollout(&app, &base_argo_opts(HEAD_SHA, &image, None)),
        "sync status or GitOps revision mismatch",
    );
}

#[test]
fn verify_argo_rollout_rejects_health_status_not_healthy() {
    let image = format!("registry.invalid/pricing@{DIGEST_A}");
    let mut app = argo_app(HEAD_SHA, &image);
    app["status"]["health"]["status"] = json!("Degraded");
    assert_usage_contains(
        verify_argo_rollout(&app, &base_argo_opts(HEAD_SHA, &image, None)),
        "application is not healthy",
    );
}

#[test]
fn verify_argo_rollout_rejects_multi_source_spec_sources() {
    let image = format!("registry.invalid/pricing@{DIGEST_A}");
    let mut app = argo_app(HEAD_SHA, &image);
    app["spec"]["sources"] = json!([{ "repoURL": "https://example.invalid/other" }]);
    assert_usage_contains(
        verify_argo_rollout(&app, &base_argo_opts(HEAD_SHA, &image, None)),
        "only single-source applications with non-empty repoURL are supported",
    );
}

// --- 7. validate_receipt_id (via replay) ---

#[test]
fn replay_validate_receipt_id_rejects_invalid_and_accepts_valid_format() {
    let (dir, _db, store) = setup_store();
    let receipts = dir.path().join("receipts");
    fs::create_dir_all(&receipts).unwrap();
    let scope = AuthorizedScope::unrestricted_local();

    let invalid_ids = [
        "",
        "rcpt_",
        "bad_123",
        "prefix_rcpt_123",
        "rcpt_../evil",
        "rcpt_a/b",
        "rcpt_a\\b",
        "rcpt_a.json",
        "rcpt_a b",
        "rcpt_a\nb",
        "rcpt_a:b",
        "rcpt_abc!",
    ];
    for rid in invalid_ids {
        let res = replay(
            store.as_ref(),
            &ReplayOptions {
                receipt_id: rid,
                receipts_dir: Some(&receipts),
                workspace_root: Some(dir.path()),
                policy_override: None,
                plan_override: None,
                execute: false,
                allow_unsigned: false,
                secret: Some(RELEASE_SECRET),
            },
            &scope,
        );
        assert_usage_contains(res, "invalid receipt_id");
    }

    let valid_missing = replay(
        store.as_ref(),
        &ReplayOptions {
            receipt_id: "rcpt_Az09_-",
            receipts_dir: Some(&receipts),
            workspace_root: Some(dir.path()),
            policy_override: None,
            plan_override: None,
            execute: false,
            allow_unsigned: false,
            secret: Some(RELEASE_SECRET),
        },
        &scope,
    );
    assert!(
        matches!(valid_missing, Err(LinchpinError::NotFound(_))),
        "expected NotFound for syntactically valid receipt_id, got {valid_missing:?}"
    );
}

// --- 8. verify_pr oracle_result & ExecutionAxisStatus::as_str ---

#[test]
fn verify_pr_oracle_fail_and_baseline_fail_yield_mutation_failed() {
    let (dir, _db, store) = setup_store();
    let (receipts, policy, plan) = write_configs(dir.path(), "print('ok')");
    let scope = AuthorizedScope::unrestricted_local();

    for oracle_status in ["fail", "baseline_fail"] {
        let oracle = json!({ "status": oracle_status });
        let env = verify_pr(
            store.as_ref(),
            &VerifyPrOptions {
                base: "demo",
                head: "demo_complete",
                repo: "demo/pricing",
                policy_path: &policy,
                plan_path: &plan,
                execute: true,
                oracle_result: Some(&oracle),
                fresh_reviewers: None,
                receipts_dir: Some(&receipts),
                secret: Some(RELEASE_SECRET),
                allow_unsigned: false,
            },
            &scope,
        )
        .unwrap();
        assert_eq!(
            env["axes"]["behavioral_strength"]["status"], "MUTATION_FAILED",
            "oracle status {oracle_status:?} must map to MUTATION_FAILED"
        );
    }
}

#[test]
fn execution_axis_status_as_str_via_verify_pr() {
    let (dir, _db, store) = setup_store();
    let scope = AuthorizedScope::unrestricted_local();

    let cases = [
        ("print('ok')", true, "PASS"),
        ("print('ok')", false, "DRY_RUN"),
        ("import sys; sys.exit(1)", true, "FAIL"),
    ];
    for (idx, (py_code, execute, expected)) in cases.into_iter().enumerate() {
        let sub = dir.path().join(format!("case_{idx}"));
        fs::create_dir_all(&sub).unwrap();
        let (receipts, policy, plan) = write_configs(&sub, py_code);
        let env = verify_pr(
            store.as_ref(),
            &VerifyPrOptions {
                base: "demo",
                head: "demo_complete",
                repo: "demo/pricing",
                policy_path: &policy,
                plan_path: &plan,
                execute,
                oracle_result: None,
                fresh_reviewers: None,
                receipts_dir: Some(&receipts),
                secret: Some(RELEASE_SECRET),
                allow_unsigned: false,
            },
            &scope,
        )
        .unwrap();

        assert_eq!(env["axes"]["execution"]["status"], expected);
        assert_eq!(env["fresh_reviewers"]["tests"], expected);
        assert_eq!(env["fresh_reviewers"]["rules"], expected);

        let expected_suffix = &digest(&json!([
            env["candidate_digest"],
            env["policy_sha256"],
            env["plan_sha256"],
            expected,
            "COMPLETE",
            "NOT_RUN"
        ]))[..8];
        let rid = env["receipt_id"].as_str().unwrap();
        assert!(
            rid.ends_with(&format!("_{expected_suffix}")),
            "receipt_id {rid} did not end with expected suffix _{expected_suffix}"
        );
    }
}

// --- 9. validate_axes_consistency & EpistemicAxisStatus::from_coverage ---

#[test]
fn validate_axes_consistency_rejects_execution_and_epistemic_mismatches() {
    for (axis_status, run_status) in [
        ("PASS", "fail"),
        ("PASS", "dry_run"),
        ("DRY_RUN", "pass"),
        ("FAIL", "pass"),
    ] {
        let mut env = base_valid_envelope();
        env["axes"]["execution"]["status"] = json!(axis_status);
        env["axes"]["execution"]["run_status"] = json!(run_status);
        env["presubmit"]["run"]["status"] = json!(run_status);
        resign_hmac(&mut env, RELEASE_SECRET);
        assert_usage_contains(
            verify_promotion(&env, &base_promo_opts(Some(RELEASE_SECRET), false)),
            "execution axis disagrees with presubmit run status",
        );
    }

    // Complete axis contradicting populated gaps or fallback_reasons while presubmit claims clean.
    let mut env_gap = base_valid_envelope();
    env_gap["axes"]["epistemic_coverage"]["gaps"] = json!([
        { "code": "G", "target": "t", "detail": "d" }
    ]);
    resign_hmac(&mut env_gap, RELEASE_SECRET);
    assert_usage_contains(
        verify_promotion(&env_gap, &base_promo_opts(Some(RELEASE_SECRET), false)),
        "COMPLETE epistemic axis contradicts",
    );

    let mut env_fb = base_valid_envelope();
    env_fb["axes"]["epistemic_coverage"]["fallback_reasons"] = json!(["unmapped:demo/pricing"]);
    resign_hmac(&mut env_fb, RELEASE_SECRET);
    assert_usage_contains(
        verify_promotion(&env_fb, &base_promo_opts(Some(RELEASE_SECRET), false)),
        "COMPLETE epistemic axis contradicts",
    );
}

#[test]
fn epistemic_axis_from_coverage_matrix_via_verify_promotion() {
    let cases: &[(Option<&str>, &[&str], bool)] = &[
        (Some("indexed_scope"), &[], true),
        (Some("indexed_scope"), &["unmapped:demo/pricing"], false),
        (Some("partial"), &[], false),
        (Some("partial"), &["incomplete"], false),
        (Some("discovery_only"), &[], false),
        (None, &[], false),
    ];

    for (cov, fbs, expect_complete) in cases {
        let mut match_env = base_valid_envelope();
        match *cov {
            Some(c) => {
                match_env["presubmit"]["coverage"] = json!(c);
                match_env["axes"]["epistemic_coverage"]["coverage"] = json!(c);
            }
            None => {
                match_env["presubmit"]
                    .as_object_mut()
                    .unwrap()
                    .remove("coverage");
                match_env["axes"]["epistemic_coverage"]["coverage"] = Value::Null;
            }
        }
        let fb_json = json!(fbs);
        match_env["presubmit"]["fallback_reasons"] = fb_json.clone();
        match_env["axes"]["epistemic_coverage"]["fallback_reasons"] = fb_json;
        match_env["presubmit"]["gap_counts"] = json!({ "base": 0, "head": 0 });

        let (right_status, wrong_status) = if *expect_complete {
            ("COMPLETE", "PARTIAL_FALLBACK")
        } else {
            ("PARTIAL_FALLBACK", "COMPLETE")
        };

        // Opposite status must fail validate_axes_consistency.
        let mut wrong_env = match_env.clone();
        wrong_env["axes"]["epistemic_coverage"]["status"] = json!(wrong_status);
        resign_hmac(&mut wrong_env, RELEASE_SECRET);
        assert_usage_contains(
            verify_promotion(&wrong_env, &base_promo_opts(Some(RELEASE_SECRET), false)),
            "epistemic_coverage axis disagrees with presubmit coverage",
        );

        // Matching status must pass validate_axes_consistency.
        match_env["axes"]["epistemic_coverage"]["status"] = json!(right_status);
        resign_hmac(&mut match_env, RELEASE_SECRET);
        let approved: Vec<String> = fbs.iter().map(|s| (*s).to_string()).collect();
        let mut opts = base_promo_opts(Some(RELEASE_SECRET), false);
        opts.allow_partial_with_approval = !expect_complete;
        opts.approved_gaps = &approved;
        if *expect_complete || !fbs.is_empty() {
            assert!(verify_promotion(&match_env, &opts).unwrap().admitted);
        } else {
            assert_usage_contains(
                verify_promotion(&match_env, &opts),
                "without enumerable gaps or fallback reasons",
            );
        }
    }
}

#[test]
fn epistemic_axis_from_coverage_via_verify_pr_indexed_scope_with_fallback_reason() {
    let (dir, _db, store) = setup_store();
    let (receipts, policy, plan) = write_configs(dir.path(), "print('ok')");
    let scope = AuthorizedScope::unrestricted_local();

    // base == head yields indexed_scope coverage with fallback_reasons=["no_indexed_change"].
    let env = verify_pr(
        store.as_ref(),
        &VerifyPrOptions {
            base: "demo",
            head: "demo",
            repo: "demo/pricing",
            policy_path: &policy,
            plan_path: &plan,
            execute: true,
            oracle_result: None,
            fresh_reviewers: None,
            receipts_dir: Some(&receipts),
            secret: Some(RELEASE_SECRET),
            allow_unsigned: false,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(env["presubmit"]["coverage"], "indexed_scope");
    let fbs = env["presubmit"]["fallback_reasons"].as_array().unwrap();
    assert!(!fbs.is_empty());
    assert_eq!(
        env["axes"]["epistemic_coverage"]["status"],
        "PARTIAL_FALLBACK"
    );
    assert_eq!(env["fresh_reviewers"]["impact"], "PARTIAL");
}

// --- 10. compute_candidate_digest contracts ---

#[test]
fn compute_candidate_digest_matches_exact_repo_first_commit_and_ignores_unrelated() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("digest.sqlite");
    let store = SQLiteStore::open(db.to_str().unwrap()).unwrap();

    let matching_1 = json!({
        "repo": "@demo/pricing",
        "target": "ts",
        "batch": "b1",
        "files": { "index.ts": "aaa" },
        "status": "indexed",
        "commit": HEAD_SHA,
    });
    let matching_2 = json!({
        "repo": "@demo/pricing",
        "target": "py",
        "batch": "b2",
        "files": { "lib.py": "bbb" },
        "status": "indexed",
        "commit": ALT_SHA,
    });
    let unrelated_a = json!({
        "repo": "demo/other",
        "target": "ts",
        "batch": "b3",
        "files": { "other.ts": "ccc" },
        "status": "indexed",
        "commit": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    });
    let unrelated_preencoded = json!({
        "repo": "%40demo/pricing",
        "target": "ts",
        "batch": "b4",
        "files": { "enc.ts": "ddd" },
        "status": "indexed",
        "commit": "cccccccccccccccccccccccccccccccccccccccc",
    });
    let unrelated_invalid = json!({
        "repo": "../escape",
        "target": "ts",
        "batch": "b5",
        "files": {},
        "status": "indexed",
        "commit": "dddddddddddddddddddddddddddddddddddddddd",
    });

    let unrelated_missing_repo = json!({
        "target": "ts",
        "batch": "b6",
        "files": { "norepo.ts": "eee" },
        "status": "indexed",
        "commit": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
    });

    publish_synthetic_view(
        &store,
        "v1",
        json!([
            unrelated_a,
            matching_1.clone(),
            unrelated_preencoded,
            unrelated_invalid,
            unrelated_missing_repo,
            matching_2.clone()
        ]),
    );
    publish_synthetic_view(
        &store,
        "v2",
        json!([matching_1.clone(), matching_2.clone()]),
    );

    let (d1, c1) =
        compute_candidate_digest(&store, "v1", "@demo/pricing", POLICY_SHA, PLAN_SHA).unwrap();
    let expected_targets = json!([
        {
            "target": "ts",
            "batch": "b1",
            "files": { "index.ts": "aaa" },
            "status": "indexed",
        },
        {
            "target": "py",
            "batch": "b2",
            "files": { "lib.py": "bbb" },
            "status": "indexed",
        }
    ]);
    let expected_digest = format!(
        "sha256:{}",
        digest(&json!([
            "v1",
            "@demo/pricing",
            expected_targets,
            POLICY_SHA,
            PLAN_SHA
        ]))
    );
    assert_eq!(d1, expected_digest);
    assert_eq!(c1.as_deref(), Some(HEAD_SHA));

    // Unrelated targets must not affect the computed digest when matching targets are unchanged.
    publish_synthetic_view(
        &store,
        "v1_mut_other",
        json!([
            matching_1,
            matching_2,
            {
                "repo": "demo/other",
                "target": "ts",
                "batch": "b999",
                "files": { "changed.ts": "zzz" },
                "status": "partial",
                "commit": "ffffffffffffffffffffffffffffffffffffffff",
            }
        ]),
    );
    let (d1_no_other, _) = compute_candidate_digest(
        &store,
        "v1_mut_other",
        "@demo/pricing",
        POLICY_SHA,
        PLAN_SHA,
    )
    .unwrap();
    let expected_v1_mut = format!(
        "sha256:{}",
        digest(&json!([
            "v1_mut_other",
            "@demo/pricing",
            expected_targets,
            POLICY_SHA,
            PLAN_SHA
        ]))
    );
    assert_eq!(d1_no_other, expected_v1_mut);

    // Distinct view name changes candidate digest even with identical targets.
    let (d2, c2) =
        compute_candidate_digest(&store, "v2", "@demo/pricing", POLICY_SHA, PLAN_SHA).unwrap();
    assert_ne!(d1, d2);
    assert_eq!(c2.as_deref(), Some(HEAD_SHA));

    // Invalid repo identifier fails closed.
    assert!(compute_candidate_digest(&store, "v1", "../escape", POLICY_SHA, PLAN_SHA).is_err());
}

#[test]
fn verify_pr_and_replay_fail_closed_when_repo_outside_authorized_scope() {
    let fixture = setup_replay_fixture("print('ok')", false);
    let nobody = AuthorizedScope::from_repos(std::collections::BTreeSet::new());
    let empty_receipts = fixture.dir.path().join("nobody-receipts");
    std::fs::create_dir_all(&empty_receipts).unwrap();

    let vp_res = verify_pr(
        fixture.store.as_ref(),
        &VerifyPrOptions {
            base: "demo",
            head: "demo_complete",
            repo: "demo/pricing",
            policy_path: &fixture.policy,
            plan_path: &fixture.plan,
            execute: false,
            oracle_result: None,
            fresh_reviewers: None,
            receipts_dir: Some(&empty_receipts),
            secret: Some(RELEASE_SECRET),
            allow_unsigned: false,
        },
        &nobody,
    );
    assert!(
        matches!(vp_res, Err(LinchpinError::Forbidden(_))),
        "expected Forbidden from verify_pr for out-of-scope repo, got {vp_res:?}"
    );
    assert_eq!(
        std::fs::read_dir(&empty_receipts).unwrap().count(),
        0,
        "out-of-scope verify_pr must not write receipts"
    );

    let receipt_id = fixture.env["receipt_id"].as_str().unwrap();
    let rp_res = replay(
        fixture.store.as_ref(),
        &ReplayOptions {
            receipt_id,
            receipts_dir: Some(&fixture.receipts),
            workspace_root: Some(fixture.dir.path()),
            policy_override: Some(&fixture.policy),
            plan_override: Some(&fixture.plan),
            execute: false,
            allow_unsigned: false,
            secret: Some(RELEASE_SECRET),
        },
        &nobody,
    );
    assert!(
        matches!(rp_res, Err(LinchpinError::Forbidden(_))),
        "expected Forbidden from replay for out-of-scope repo, got {rp_res:?}"
    );

    // Real CLI verify-pr with LINCHPIN_AUTH_POLICY and user=nobody must exit 1 without leaking commit SHA.
    let (dir, db, _store) = setup_store();
    let (receipts, policy, plan) = write_configs(dir.path(), "print('ok')");
    let auth_policy = dir.path().join("auth-policy.json");
    std::fs::write(
        &auth_policy,
        json!({
            "epoch": "ep-1",
            "hmac_secret": "rel-auth-secret",
            "users": { "nobody": [] },
            "workloads": { "ide": ["demo/pricing"] }
        })
        .to_string(),
    )
    .unwrap();
    let out = cli_cmd(&db, dir.path())
        .env("LINCHPIN_AUTH_POLICY", &auth_policy)
        .env("LINCHPIN_USER", "nobody")
        .env("LINCHPIN_WORKLOAD", "ide")
        .env("LINCHPIN_HMAC_KEY", "test-hmac-key")
        .args([
            "verify-pr",
            "demo",
            "demo_complete",
            "demo/pricing",
            "--policy",
            policy.to_str().unwrap(),
            "--plan",
            plan.to_str().unwrap(),
            "--receipts-dir",
            receipts.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !combined.contains("89ab61f4ee611432ab2762797dd8dc69f05f2858"),
        "CLI verify-pr leaked commit SHA to nobody: {combined}"
    );
}
