#![no_main]

use libfuzzer_sys::fuzz_target;
use linchpin::syntax::extract_exports;

const PATHS: &[&str] = &["a.ts", "a.tsx", "a.rs", "a.py", "a.go", "a.txt"];

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let path = PATHS[data[0] as usize % PATHS.len()];
    let src = String::from_utf8_lossy(&data[1..]);
    let _ = extract_exports(path, &src);
});
