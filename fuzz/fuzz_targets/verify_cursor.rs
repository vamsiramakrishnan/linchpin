#![no_main]

use libfuzzer_sys::fuzz_target;
use linchpin::auth::{sign_cursor, verify_cursor};

fuzz_target!(|data: &[u8]| {
    let s = String::from_utf8_lossy(data);
    let secret = b"fuzz-secret";
    if let Ok(payload) = verify_cursor(secret, &s, "alice", "e1", "demo", "k1") {
        assert_eq!(payload.subject, "alice");
        assert_eq!(payload.epoch, "e1");
        assert_eq!(payload.view, "demo");
        assert_eq!(payload.sort_key, "k1");
        assert_eq!(
            sign_cursor(
                secret,
                &payload.subject,
                &payload.epoch,
                &payload.view,
                &payload.sort_key,
                payload.offset
            ),
            s.as_ref(),
            "accepted cursor did not match canonical signature"
        );
    }

    let mut parts = data.splitn(6, |&b| b == 0);
    let p_secret = parts.next().unwrap_or(b"");
    let p_cursor = String::from_utf8_lossy(parts.next().unwrap_or(b""));
    let p_subject = String::from_utf8_lossy(parts.next().unwrap_or(b""));
    let p_epoch = String::from_utf8_lossy(parts.next().unwrap_or(b""));
    let p_view = String::from_utf8_lossy(parts.next().unwrap_or(b""));
    let p_sort = String::from_utf8_lossy(parts.next().unwrap_or(b""));
    if let Ok(payload) = verify_cursor(p_secret, &p_cursor, &p_subject, &p_epoch, &p_view, &p_sort)
    {
        assert_eq!(payload.subject, p_subject.as_ref());
        assert_eq!(payload.epoch, p_epoch.as_ref());
        assert_eq!(payload.view, p_view.as_ref());
        assert_eq!(payload.sort_key, p_sort.as_ref());
    }
});
