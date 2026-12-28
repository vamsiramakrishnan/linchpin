#![no_main]

use libfuzzer_sys::fuzz_target;
use linchpin::auth::AuthorizedScope;
use linchpin::model::{Batch, Edge, LinchpinError, Result};
use linchpin::release::{
    replay, sign_envelope, verify_argo_rollout, verify_promotion, verify_signature_checked,
    ArgoRolloutOptions, PromotionOptions, ReplayOptions, VerdictEnvelope,
};
use linchpin::store::{PointerInfo, Store};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::TempDir;

const SHA_REV: &str = "1111111111111111111111111111111111111111";
const SHA_DIG: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct Fixture {
    _tmp: TempDir,
    canary: String,
    canary_path: PathBuf,
    root: PathBuf,
    receipts_dir: PathBuf,
}

fn gen_canary() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("CANARY_{}_{}", std::process::id(), nanos)
}

fn fixture() -> &'static Fixture {
    static FIX: OnceLock<Fixture> = OnceLock::new();
    FIX.get_or_init(|| {
        let tmp = TempDir::new().expect("tempdir");
        let canary = gen_canary();
        let canary_path = tmp.path().join("canary_secret.txt");
        fs::write(&canary_path, &canary).expect("write canary");
        let root = tmp.path().join("root");
        let receipts_dir = tmp.path().join("receipts");
        fs::create_dir_all(&root).expect("mkdir root");
        fs::create_dir_all(&receipts_dir).expect("mkdir receipts");
        fs::write(root.join("presubmit.toml"), "[checks]\n").expect("write presubmit");
        fs::write(
            root.join("quality.toml"),
            "[checks.ok]\nargv = [\"true\"]\n",
        )
        .expect("write quality");
        Fixture {
            _tmp: tmp,
            canary,
            canary_path,
            root,
            receipts_dir,
        }
    })
}

struct NoopStore;

impl Store for NoopStore {
    fn facts(&self, _: &str) -> linchpin::model::Result<std::sync::Arc<linchpin::facts::FactFile>> {
        Ok(Default::default())
    }
    fn publish(&self, _: &str, _: &Value, _: &BTreeMap<String, Batch>) -> Result<()> {
        Ok(())
    }
    fn view(&self, name: &str) -> Result<Value> {
        Err(LinchpinError::NotFound(name.to_string()))
    }
    fn repos(&self) -> Result<linchpin::repos::RepoDirectory> {
        Ok(linchpin::repos::RepoDirectory::default())
    }
    fn list_views(&self) -> Result<Vec<String>> {
        Ok(Vec::new())
    }
    fn resolve_view_name(&self, name: &str) -> Result<String> {
        Ok(name.to_string())
    }
    fn set_pointer(&self, alias: &str, view: &str, _: Option<&str>) -> Result<PointerInfo> {
        Ok(PointerInfo {
            alias: alias.to_string(),
            old_view: None,
            view: view.to_string(),
            updated_at: String::new(),
        })
    }
    fn get_pointer(&self, alias: &str) -> Result<PointerInfo> {
        Err(LinchpinError::NotFound(alias.to_string()))
    }
    fn rollback_pointer(&self, alias: &str, _: Option<&str>) -> Result<PointerInfo> {
        Err(LinchpinError::NotFound(alias.to_string()))
    }
    fn lookup(
        &self,
        _: &[String],
        _: &[String],
        _: bool,
        _: Option<&[&str]>,
        _: usize,
    ) -> Result<Vec<(String, Edge)>> {
        Ok(Vec::new())
    }
}

fn check_canary(fix: &Fixture, text: &str, input_has_canary: bool) {
    assert_eq!(
        fs::read_to_string(&fix.canary_path).expect("read canary"),
        fix.canary,
        "canary file outside root was modified"
    );
    if !input_has_canary {
        assert!(!text.contains(&fix.canary), "canary leaked: {text}");
    }
}

fuzz_target!(|data: &[u8]| {
    let fix = fixture();
    let input_has_canary = String::from_utf8_lossy(data).contains(&fix.canary);
    let _ = serde_json::from_slice::<VerdictEnvelope>(data);
    let secret = b"fuzz-key";
    let digest = format!("sha256:{SHA_DIG}");
    let image = format!("ghcr.io/demo/app@sha256:{SHA_DIG}");

    if let Ok(val) = serde_json::from_slice::<Value>(data) {
        // Missing HMAC key must always fail closed unless allow_unsigned is true.
        assert!(
            verify_signature_checked(&val, None, false).is_err(),
            "verify_signature_checked did not fail closed without key"
        );
        let sig_ok = verify_signature_checked(&val, Some(secret), false).unwrap_or(false);
        if sig_ok {
            assert_eq!(
                val.get("signature_sha256").and_then(Value::as_str),
                Some(sign_envelope(&val, Some(secret)).as_str()),
                "accepted receipt signature did not match canonical lowercase hex"
            );
        }
        let _ = verify_signature_checked(&val, None, true);

        let promo_strict = verify_promotion(
            &val,
            &PromotionOptions {
                rollout_digest: &digest,
                pr_head: SHA_REV,
                allow_partial_with_approval: false,
                approved_gaps: &[],
                allow_unverified_mutation: false,
                allow_unsigned: false,
                secret: Some(secret),
            },
        );
        if promo_strict.is_ok() {
            assert!(sig_ok, "strict verify_promotion admitted invalid signature");
        }
        let _ = verify_promotion(
            &val,
            &PromotionOptions {
                rollout_digest: &digest,
                pr_head: SHA_REV,
                allow_partial_with_approval: true,
                approved_gaps: &[],
                allow_unverified_mutation: true,
                allow_unsigned: false,
                secret: Some(secret),
            },
        );
        let _ = verify_promotion(
            &val,
            &PromotionOptions {
                rollout_digest: &digest,
                pr_head: SHA_REV,
                allow_partial_with_approval: false,
                approved_gaps: &[],
                allow_unverified_mutation: false,
                allow_unsigned: true,
                secret: None,
            },
        );

        let app = json!({
            "kind": "Application",
            "metadata": {"name": "demo-app"},
            "spec": {
                "project": "default",
                "source": {"repoURL": "https://example.com/repo.git"}
            },
            "status": {
                "sync": {"revision": SHA_REV, "status": "Synced"},
                "health": {"status": "Healthy"},
                "summary": {"images": [image]}
            }
        });
        let _ = verify_argo_rollout(
            &app,
            &ArgoRolloutOptions {
                project: "default",
                name: "demo-app",
                revision: SHA_REV,
                image: &image,
                envelope: Some(&val),
                allow_unverified_mutation: false,
                allow_unsigned: false,
                secret: Some(secret),
            },
        );
        let _ = verify_argo_rollout(
            &val,
            &ArgoRolloutOptions {
                project: "default",
                name: "demo-app",
                revision: SHA_REV,
                image: &image,
                envelope: None,
                allow_unverified_mutation: false,
                allow_unsigned: true,
                secret: None,
            },
        );
    }

    let rcpt_path = fix.receipts_dir.join("rcpt_fuzz.json");
    if fs::write(&rcpt_path, data).is_ok() {
        let scope = AuthorizedScope::unrestricted_local();
        let rep = replay(
            &NoopStore,
            &ReplayOptions {
                receipt_id: "rcpt_fuzz",
                receipts_dir: Some(&fix.receipts_dir),
                workspace_root: Some(&fix.root),
                policy_override: None,
                plan_override: None,
                execute: false,
                allow_unsigned: true,
                secret: None,
            },
            &scope,
        );
        match rep {
            Ok(v) => check_canary(fix, &v.to_string(), input_has_canary),
            Err(e) => check_canary(fix, &e.to_string(), input_has_canary),
        }
    }
});
