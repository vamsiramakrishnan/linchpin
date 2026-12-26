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

#[test]
fn verify_signature_rejects_uppercase_hex_receipt_malleability() {
    use linchpin::release::{sign_envelope, verify_signature_checked};
    use serde_json::json;

    let secret = b"receipt-secret";
    let mut env = json!({
        "receipt_id": "rcpt_test",
        "candidate_digest": format!("sha256:{}", "a".repeat(64)),
        "signature_alg": "hmac-sha256",
        "signature_sha256": ""
    });
    let sig = sign_envelope(&env, Some(secret));
    env["signature_sha256"] = json!(sig);
    assert!(verify_signature_checked(&env, Some(secret), false).unwrap());

    // Uppercase the first ASCII alpha hex character in signature_sha256.
    let mut chars: Vec<char> = sig.chars().collect();
    let idx = chars
        .iter()
        .position(|c| c.is_ascii_lowercase())
        .expect("HMAC hex signature contains alpha nibble");
    chars[idx] = chars[idx].to_ascii_uppercase();
    let upper_sig: String = chars.into_iter().collect();
    assert_ne!(upper_sig, sig);
    env["signature_sha256"] = json!(upper_sig);
    assert!(!verify_signature_checked(&env, Some(secret), false).unwrap());
}
