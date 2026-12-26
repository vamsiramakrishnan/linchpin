#![no_main]

use libfuzzer_sys::fuzz_target;
use linchpin::scip::utf16_to_utf8_offset;

fn check_offset(line: &[u8], col: usize) {
    if let Ok(off) = utf16_to_utf8_offset(line, col) {
        let trimmed = line
            .strip_suffix(b"\r\n")
            .or_else(|| line.strip_suffix(b"\n"))
            .or_else(|| line.strip_suffix(b"\r"))
            .unwrap_or(line);
        let text = std::str::from_utf8(trimmed).expect("Ok offset requires valid UTF-8");
        assert!(off <= text.len(), "offset {off} > len {}", text.len());
        assert!(
            text.is_char_boundary(off),
            "offset {off} not on UTF-8 char boundary"
        );
        assert_eq!(
            text[..off].encode_utf16().count(),
            col,
            "round-trip UTF-16 column mismatch"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    let col = u16::from_le_bytes([data[0], data[1]]) as usize;
    let line = &data[2..];
    check_offset(line, col);
    check_offset(line, 0);
    check_offset(line, usize::MAX);
});
