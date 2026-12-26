#![no_main]

use libfuzzer_sys::fuzz_target;
use linchpin::supply::{read_supply, require_purl};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::TempDir;

struct Fixture {
    _tmp: TempDir,
    canary: String,
    canary_path: PathBuf,
    root: PathBuf,
}

fn gen_canary() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("CANARY_{}_{}", std::process::id(), nanos)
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
        let canary = gen_canary();
        let canary_path = tmp.path().join("canary_secret.txt");
        fs::write(&canary_path, &canary).expect("write canary");
        let root = tmp.path().join("root");
        let examples_supply = Path::new(env!("CARGO_MANIFEST_DIR")).join("../examples/supply");
        copy_dir_all(&examples_supply, &root);
        Fixture {
            _tmp: tmp,
            canary,
            canary_path,
            root,
        }
    })
}

fn check_no_canary<T: std::fmt::Debug>(
    res: &linchpin::model::Result<T>,
    fix: &Fixture,
    input_has_canary: bool,
) {
    assert_eq!(
        fs::read_to_string(&fix.canary_path).expect("read canary"),
        fix.canary,
        "canary file outside root was modified"
    );
    if input_has_canary {
        return;
    }
    match res {
        Ok(val) => {
            let s = format!("{val:?}");
            assert!(!s.contains(&fix.canary), "canary leaked in Ok output: {s}");
        }
        Err(e) => {
            let s = e.to_string();
            assert!(!s.contains(&fix.canary), "canary leaked in Err output: {s}");
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let fix = fixture();
    let lossy = String::from_utf8_lossy(data);
    let input_has_canary = lossy.contains(&fix.canary);
    let _ = require_purl(Some(&lossy), None);

    if let Ok(val) = serde_json::from_slice::<Value>(data) {
        let res = read_supply(&val, &fix.root);
        check_no_canary(&res, fix, input_has_canary);
    }

    let in_path = fix.root.join("fuzz_in");
    if fs::write(&in_path, data).is_err() {
        return;
    }
    let cfg = match data.first().copied().unwrap_or(0) % 5 {
        0 => json!({"npm": "fuzz_in"}),
        1 => json!({"bazel": "fuzz_in", "workspace": "ws"}),
        2 => json!({"sbom": "fuzz_in"}),
        3 => json!({"sbom": "demo.spdx.json", "guac": "fuzz_in"}),
        _ => json!({"sbom": "demo.spdx.json", "osv": "fuzz_in"}),
    };
    let res = read_supply(&cfg, &fix.root);
    check_no_canary(&res, fix, input_has_canary);
});
