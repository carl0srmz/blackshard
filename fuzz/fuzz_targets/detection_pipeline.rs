#![no_main]

use blackshard::detection::DetectionEngine;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
use std::thread;

const STACK_BYTES: usize = 256 * 1024 * 1024;

fn on_large_stack<T: Send>(work: impl FnOnce() -> T + Send) -> T {
    thread::scope(|scope| {
        thread::Builder::new()
            .stack_size(STACK_BYTES)
            .spawn_scoped(scope, work)
            .expect("could not start the fuzzing thread")
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 1024 * 1024 {
        return;
    }
    static ENGINE: OnceLock<DetectionEngine> = OnceLock::new();
    on_large_stack(|| {
        let engine = ENGINE.get_or_init(|| DetectionEngine::builtin().expect("built-in engine"));
        let _ = engine.scan_amsi_submission(data);
    });
});
