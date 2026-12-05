#![no_main]

use blackshard::pdf;
use libfuzzer_sys::fuzz_target;

// The PDF reader on its own, at libFuzzer's speed rather than the whole pipeline's: objects and
// their values, object streams, every stream filter, and what the document does by itself.
fuzz_target!(|data: &[u8]| {
    if data.len() > 1024 * 1024 {
        return;
    }
    let _ = pdf::activity(data);
    let _ = pdf::is_encrypted(data);
    for object in pdf::objects(data).take(10_000) {
        let mut scripts = Vec::new();
        pdf::scripts(&object.value, &mut scripts, 0);
        if let (Some(stream), Some(dictionary)) = (object.stream, object.dictionary()) {
            let filters = pdf::filters(dictionary);
            if let pdf::Decoded::Bytes(decoded) = pdf::decode(&filters, stream, 4 << 20, 200) {
                let _ = pdf::stream_objects(dictionary, &decoded);
            }
        }
    }
});
