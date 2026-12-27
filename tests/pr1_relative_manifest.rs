use linchpin::artifact_store::ArtifactStore;
use linchpin::ingestion::ingest;
use linchpin::model::parent_or_dot;
use linchpin::store::SQLiteStore;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn examples_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("examples")
}

#[test]
fn pr1_cli_ingest_accepts_bare_manifest_filename_in_examples() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("pr1.sqlite");
    let out = Command::new(env!("CARGO_BIN_EXE_linchpin"))
        .current_dir(examples_dir())
        .env("LINCHPIN_DB", &db)
        .env_remove("LINCHPIN_MANIFEST")
        .args(["ingest", "demo.json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn pr1_ingest_and_artifact_store_handle_bare_relative_manifest() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("pr1-lib.sqlite");
    let store = SQLiteStore::open(db.to_str().unwrap()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_linchpin"))
        .current_dir(examples_dir())
        .env("LINCHPIN_MANIFEST", "demo.json")
        .env_remove("LINCHPIN_DB")
        .args(["view", "demo"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "LINCHPIN_MANIFEST=demo.json failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(parent_or_dot(Path::new("demo.json")), Path::new("."));
    assert_eq!(parent_or_dot(Path::new("./demo.json")), Path::new("."));
    assert_eq!(parent_or_dot(Path::new("sub/demo.json")), Path::new("sub"));
    assert_eq!(parent_or_dot(Path::new("/demo.json")), Path::new("/"));
    let res = ingest(&store, &examples_dir().join("demo.json"), None);
    assert!(res.is_ok(), "{res:?}");
    let art = ArtifactStore::open(&examples_dir().join("demo.json"));
    assert!(art.is_ok(), "{:?}", art.err());
}
