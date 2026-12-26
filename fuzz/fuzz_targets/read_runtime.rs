#![no_main]

use libfuzzer_sys::fuzz_target;
use linchpin::model::sha256_hex;
use linchpin::runtime::read_runtime;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use tempfile::TempDir;

const CANARY: &str = "TOP_SECRET_CANARY_OUTSIDE_ROOT";

struct Fixture {
    _tmp: TempDir,
    canary_path: PathBuf,
    root: PathBuf,
}

fn copy_dir_all(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("mkdir");
    for entry in fs::read_dir(src).expect("readdir") {
        let entry = entry.expect("entry");
        let ty = entry.file_type().expect("ftype");
        let to = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_all(&entry.path(), &to);
        } else if ty.is_file() {
            fs::copy(entry.path(), to).expect("copy");
        }
    }
}

fn fixture() -> &'static Fixture {
    static FIX: OnceLock<Fixture> = OnceLock::new();
    FIX.get_or_init(|| {
        let tmp = TempDir::new().expect("tempdir");
        let canary_path = tmp.path().join("canary_secret.txt");
        fs::write(&canary_path, CANARY).expect("write canary");
        let root = tmp.path().join("root");
        let examples_rt = Path::new(env!("CARGO_MANIFEST_DIR")).join("../examples/runtime");
        copy_dir_all(&examples_rt, &root);
        Fixture {
            _tmp: tmp,
            canary_path,
            root,
        }
    })
}

fn check_no_canary<T: std::fmt::Debug>(res: &linchpin::model::Result<T>, canary_path: &Path) {
    assert_eq!(
        fs::read_to_string(canary_path).expect("read canary"),
        CANARY,
        "canary file outside root was modified"
    );
    match res {
        Ok(val) => {
            let s = format!("{val:?}");
            assert!(!s.contains(CANARY), "canary leaked in Ok output: {s}");
        }
        Err(e) => {
            let s = e.to_string();
            assert!(!s.contains(CANARY), "canary leaked in Err output: {s}");
        }
    }
}

fn catalog_for(kind: &str, sha: &str) -> Value {
    json!({
        "services": {
            "pricing": {
                "service.name": "pricing",
                "service.namespace": "store",
                "deployment.environment.name": "demo",
                "service.version": "1.0.0"
            },
            "shop": {
                "service.name": "shop",
                "service.namespace": "store",
                "deployment.environment.name": "demo",
                "service.version": "1.0.0"
            }
        },
        "contracts": [{
            "kind": kind,
            "name": "store/pricing",
            "file": "fuzz_in",
            "version": "1.0.0",
            "sha256": sha,
            "provider": "pricing"
        }]
    })
}

fuzz_target!(|data: &[u8]| {
    let fix = fixture();
    if let Ok(val) = serde_json::from_slice::<Value>(data) {
        let res = read_runtime(&val, &fix.root);
        check_no_canary(&res, &fix.canary_path);
    }

    let in_path = fix.root.join("fuzz_in");
    if fs::write(&in_path, data).is_err() {
        return;
    }
    let sha = sha256_hex(data);
    let cfg = match data.first().copied().unwrap_or(0) % 5 {
        0 => json!({"catalog": "fuzz_in", "traces": []}),
        1 => json!({"catalog": "catalog.json", "traces": ["fuzz_in"]}),
        mode => {
            let kind = match mode {
                2 => "openapi",
                3 => "asyncapi",
                _ => "protobuf",
            };
            let cat_name = "fuzz_catalog.json";
            let cat_val = catalog_for(kind, &sha);
            if fs::write(fix.root.join(cat_name), cat_val.to_string()).is_err() {
                return;
            }
            json!({"catalog": cat_name, "traces": []})
        }
    };
    let res = read_runtime(&cfg, &fix.root);
    check_no_canary(&res, &fix.canary_path);
});
