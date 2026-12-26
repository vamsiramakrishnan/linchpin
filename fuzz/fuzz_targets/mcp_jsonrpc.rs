#![no_main]

use libfuzzer_sys::fuzz_target;
use linchpin::auth::AuthorizedScope;
use linchpin::ingestion::ingest;
use linchpin::mcp::run_mcp_io;
use linchpin::store::SQLiteStore;
use serde_json::Value;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use tempfile::TempDir;
use tokio::runtime::{Builder, Runtime};

const CANARY: &str = "TOP_SECRET_CANARY_OUTSIDE_ROOT";

struct Fixture {
    _tmp: TempDir,
    canary_path: PathBuf,
    root: PathBuf,
    store: SQLiteStore,
    rt: Runtime,
}

fn fixture() -> &'static Fixture {
    static FIX: OnceLock<Fixture> = OnceLock::new();
    FIX.get_or_init(|| {
        let tmp = TempDir::new().expect("tempdir");
        let canary_path = tmp.path().join("canary_secret.txt");
        fs::write(&canary_path, CANARY).expect("write canary");
        let root = tmp.path().join("root");
        fs::create_dir_all(&root).expect("mkdir root");
        let demo_manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../examples/demo.json");
        let store = SQLiteStore::open_memory().expect("open memory sqlite");
        ingest(&store, &demo_manifest, None).expect("ingest demo");
        let rt = Builder::new_current_thread()
            .build()
            .expect("build current-thread tokio rt");
        Fixture {
            _tmp: tmp,
            canary_path,
            root,
            store,
            rt,
        }
    })
}

fuzz_target!(|data: &[u8]| {
    let fix = fixture();
    let scope = AuthorizedScope::unrestricted_local();
    let mut out = Vec::new();
    let res = fix.rt.block_on(run_mcp_io(
        Cursor::new(data),
        &mut out,
        &fix.store,
        &scope,
        Some(&fix.root),
    ));
    assert_eq!(
        fs::read_to_string(&fix.canary_path).expect("read canary"),
        CANARY,
        "canary file outside root was modified"
    );
    let out_str = String::from_utf8_lossy(&out);
    assert!(!out_str.contains(CANARY), "canary leaked in MCP output");
    if let Err(e) = res {
        assert!(
            !e.to_string().contains(CANARY),
            "canary leaked in MCP error"
        );
    }
    for line in out_str.lines() {
        let val: Value = serde_json::from_str(line).expect("MCP output line must be valid JSON");
        assert_eq!(val["jsonrpc"], "2.0", "MCP output missing jsonrpc 2.0");
    }
});
