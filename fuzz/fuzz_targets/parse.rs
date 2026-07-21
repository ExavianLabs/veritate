//! Fuzz the whole message read surface on arbitrary bytes: parse, inline-schema
//! decode, `dump_json`, the amplification-bounded `verify`, and a field sweep.
//! The invariant is memory safety — never a panic, hang, or out-of-bounds read;
//! every failure must surface as a typed `Error`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use verit::{dump_json, Budget, Message, Resolver};

fuzz_target!(|data: &[u8]| {
    let Ok(msg) = Message::parse(data) else {
        return;
    };
    let _ = msg.schema_id();
    let _ = msg.root_offset();
    let _ = msg.has_inline_schema();
    let _ = dump_json(data);

    // Read through the message's own inline schema, both bounded and unbounded.
    if let Ok(Some(schema)) = msg.writer_schema() {
        if let Ok(resolver) = Resolver::identity(&schema) {
            for limit in [msg.suggested_budget(), 4] {
                let budget = Budget::new(limit);
                let _ = msg.verify(&resolver, &budget);
            }
            if let Ok(root) = msg.root(&resolver) {
                let ids: Vec<u16> = root.struct_def().fields.iter().map(|f| f.id).collect();
                for id in ids {
                    let _ = root.get(id);
                }
            }
        }
    }
});
