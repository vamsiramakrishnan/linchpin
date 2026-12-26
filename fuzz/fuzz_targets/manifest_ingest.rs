#![no_main]

use libfuzzer_sys::fuzz_target;
use linchpin::ingestion::ingest;
use linchpin::model::{Batch, Edge, LinchpinError, Result};
use linchpin::store::{ArtifactStore, PointerInfo, Store};
use serde_json::Value;
use std::collections::BTreeMap;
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
        fs::create_dir_all(&root).expect("mkdir root");
        let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../examples");
        for sub in ["pricing", "shop", "supply", "runtime"] {
            copy_dir_all(&examples.join(sub), &root.join(sub));
        }
        Fixture {
            _tmp: tmp,
            canary_path,
            root,
        }
    })
}

#[derive(Default)]
struct NoopMemStore;

impl Store for NoopMemStore {
    fn publish(
        &self,
        name: &str,
        manifest: &Value,
        batches: &BTreeMap<String, Batch>,
    ) -> Result<()> {
        assert!(
            !name.contains(CANARY) && !manifest.to_string().contains(CANARY),
            "canary leaked into published view"
        );
        for b in batches.values() {
            assert!(
                !format!("{b:?}").contains(CANARY),
                "canary leaked into published batch"
            );
        }
        Ok(())
    }
    fn view(&self, name: &str) -> Result<Value> {
        Err(LinchpinError::NotFound(name.to_string()))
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

fn check_no_canary<T: std::fmt::Debug>(res: &Result<T>, canary_path: &Path) {
    assert_eq!(
        fs::read_to_string(canary_path).expect("read canary"),
        CANARY,
        "canary file outside root was modified"
    );
    match res {
        Ok(val) => assert!(!format!("{val:?}").contains(CANARY), "canary leaked in Ok"),
        Err(e) => assert!(!e.to_string().contains(CANARY), "canary leaked in Err"),
    }
}

fuzz_target!(|data: &[u8]| {
    let fix = fixture();
    let manifest_path = fix.root.join("fuzz_manifest.json");
    if fs::write(&manifest_path, data).is_err() {
        return;
    }

    let store = NoopMemStore;
    let ingest_res = ingest(&store, &manifest_path, None);
    check_no_canary(&ingest_res, &fix.canary_path);

    let art_res = ArtifactStore::open(&manifest_path);
    assert_eq!(
        fs::read_to_string(&fix.canary_path).expect("read canary"),
        CANARY,
        "canary file outside root was modified"
    );
    match art_res {
        Ok(art) => {
            if let Ok(views) = art.list_views() {
                for v in views {
                    if let Ok(doc) = art.view(&v) {
                        assert!(
                            !doc.to_string().contains(CANARY),
                            "canary leaked in ArtifactStore view"
                        );
                    }
                }
            }
            assert!(
                !format!("{:?}", art.extra_gaps()).contains(CANARY),
                "canary leaked in ArtifactStore extra_gaps"
            );
        }
        Err(e) => assert!(
            !e.to_string().contains(CANARY),
            "canary leaked in ArtifactStore Err"
        ),
    }
});
