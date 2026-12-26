//! Minimized regression tests captured from Phase 4 `cargo-fuzz` findings.

use linchpin::auth::verify_cursor;
use linchpin::model::LinchpinError;

#[test]
fn verify_cursor_rejects_uppercase_hex_signature_malleability() {
    // Exact 163-byte minimized crash artifact from cargo-fuzz target `verify_cursor`
    // (crash-6af3aabb026ca90e0d5c309af61d6037fc2becd7).
    let canonical = "eyJlcG9jaCI6ImUxIiwib2Zmc2V0Ijo1LCJzb3J0X2tleSI6ImsxIiwic3ViamVjdCI6ImFsaWNlIiwidmlldyI6ImRlbW8ifQ.202885c5047a1da9c8d9014426b6212560259a663de0b83480259a827fd8e333";
    let malleable = "eyJlcG9jaCI6ImUxIiwib2Zmc2V0Ijo1LCJzb3J0X2tleSI6ImsxIiwic3ViamVjdCI6ImFsaWNlIiwidmlldyI6ImRlbW8ifQ.202885c5047a1da9c8d9014426b6212560259a663de0b83480259a827fd8E333";

    assert!(verify_cursor(b"fuzz-secret", canonical, "alice", "e1", "demo", "k1").is_ok());
    assert!(matches!(
        verify_cursor(b"fuzz-secret", malleable, "alice", "e1", "demo", "k1"),
        Err(LinchpinError::Forbidden(_))
    ));
}
