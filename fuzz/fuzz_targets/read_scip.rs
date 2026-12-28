#![no_main]

use libfuzzer_sys::fuzz_target;
use linchpin::scip::{documents, read_scip};
use std::fs;
use std::sync::OnceLock;
use tempfile::TempDir;

fn work_dir() -> &'static TempDir {
    static DIR: OnceLock<TempDir> = OnceLock::new();
    DIR.get_or_init(|| TempDir::new().expect("create temp dir"))
}

fuzz_target!(|data: &[u8]| {
    let path = work_dir().path().join("index.scip");
    if fs::write(&path, data).is_err() {
        return;
    }
    if let Ok(docs) = documents(&path) {
        for d in docs {
            assert!(!d.starts_with('/'), "absolute document path leaked: {d:?}");
            assert!(
                !d.split('/').any(|seg| seg == ".."),
                "parent traversal in document path: {d:?}"
            );
        }
    }
    if let Ok(batch) = read_scip(&path, "demo/fuzz") {
        for e in batch.edges {
            for node in [&e.src, &e.dst] {
                if node.starts_with("file:") {
                    assert!(
                        node.starts_with("file:demo/fuzz//"),
                        "file node escaped repo prefix: {node:?}"
                    );
                    assert!(
                        !node.contains("%2E%2E") && !node.contains("/../"),
                        "traversal encoded in file node: {node:?}"
                    );
                }
            }
        }
    }
});
