#![no_main]

use blackshard::archive::inspect_zip;
use blackshard::detection::{DetectionEngine, DetectionReport};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

fuzz_target!(|data: &[u8]| {
    if data.len() > 1024 * 1024 {
        return;
    }
    static CLEAN: OnceLock<DetectionReport> = OnceLock::new();
    let clean = CLEAN.get_or_init(|| {
        DetectionEngine::builtin()
            .expect("built-in engine")
            .scan_bytes(b"plain")
    });
    let _ = inspect_zip(data, |_| clean.clone());
});
