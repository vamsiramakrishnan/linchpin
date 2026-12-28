#![no_main]

use libfuzzer_sys::fuzz_target;
use linchpin::ingestion::ingest;
use linchpin::model::{Batch, Edge, LinchpinError, Result};
use linchpin::artifact_store::ArtifactStore;
use linchpin::store::{PointerInfo, Store};
use serde_json::Value;
use std::collections::BTreeMap;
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
        fs::create_dir_all(&root).expect("mkdir root");
        let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../examples");
        for sub in ["pricing", "shop", "supply", "runtime"] {
            copy_dir_all(&examples.join(sub), &root.join(sub));
        }
        Fixture {
            _tmp: tmp,
            canary,
            canary_path,
            root,
        }
    })
}

struct NoopMemStore<'a> {
    canary: &'a str,
    check_output: bool,
}

impl Store for NoopMemStore<'_> {
    fn facts(&self, _: &str) -> linchpin::model::Result<std::sync::Arc<linchpin::facts::FactFile>> {
        Ok(Default::default())
    }
    fn publish(
        &self,
        name: &str,
        manifest: &Value,
        batches: &BTreeMap<String, Batch>,
    ) -> Result<()> {
        if self.check_output {
            assert!(
                !name.contains(self.canary) && !manifest.to_string().contains(self.canary),
                "canary leaked into published view"
            );
            for b in batches.values() {
                assert!(
                    !format!("{b:?}").contains(self.canary),
                    "canary leaked into published batch"
                );
            }
        }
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

fn check_no_canary<T: std::fmt::Debug>(res: &Result<T>, fix: &Fixture, input_has_canary: bool) {
    assert_eq!(
        fs::read_to_string(&fix.canary_path).expect("read canary"),
        fix.canary,
        "canary file outside root was modified"
    );
    if input_has_canary {
        return;
    }
    match res {
        Ok(val) => assert!(
            !format!("{val:?}").contains(&fix.canary),
            "canary leaked in Ok"
        ),
        Err(e) => assert!(!e.to_string().contains(&fix.canary), "canary leaked in Err"),
    }
}

fuzz_target!(|data: &[u8]| {
    let fix = fixture();
    let input_has_canary = String::from_utf8_lossy(data).contains(&fix.canary);
    let manifest_path = fix.root.join("fuzz_manifest.json");
    if fs::write(&manifest_path, data).is_err() {
        return;
    }

    let store = NoopMemStore {
        canary: &fix.canary,
        check_output: !input_has_canary,
    };
    let ingest_res = ingest(&store, &manifest_path, None);
    check_no_canary(&ingest_res, fix, input_has_canary);

    let art_res = ArtifactStore::open(&manifest_path);
    assert_eq!(
        fs::read_to_string(&fix.canary_path).expect("read canary"),
        fix.canary,
        "canary file outside root was modified"
    );
    match art_res {
        Ok(art) => {
            if !input_has_canary {
                if let Ok(views) = art.list_views() {
                    for v in views {
                        if let Ok(doc) = art.view(&v) {
                            assert!(
                                !doc.to_string().contains(&fix.canary),
                                "canary leaked in ArtifactStore view"
                            );
                        }
                    }
                }
                assert!(
                    !format!("{:?}", art.extra_gaps()).contains(&fix.canary),
                    "canary leaked in ArtifactStore extra_gaps"
                );
            }
        }
        Err(e) => {
            if !input_has_canary {
                assert!(
                    !e.to_string().contains(&fix.canary),
                    "canary leaked in ArtifactStore Err"
                );
            }
        }
    }
});
