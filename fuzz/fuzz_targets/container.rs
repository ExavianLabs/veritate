//! Fuzz the `.vertc` container reader on arbitrary bytes. A hostile at-rest
//! image (bad index, overlapping or out-of-region records) must only ever
//! return a typed `Error`; each record it does hand back must be a valid
//! in-bounds slice we can parse.
//!
//! Superseded by the `file` target: `.vertc` is deprecated in favour of the
//! `.verit` file (ADR-0002) and this target goes away with it in 0.3.0.
#![no_main]
#![allow(deprecated)]

use libfuzzer_sys::fuzz_target;
use verit::{dump_json, Container, Message};

fuzz_target!(|data: &[u8]| {
    let Ok(container) = Container::parse(data) else {
        return;
    };
    for i in 0..container.len() {
        if let Ok(record) = container.get(i) {
            // The record must lie inside the image (validated at parse).
            assert!(record.as_ptr() as usize >= data.as_ptr() as usize);
            if Message::parse(record).is_ok() {
                let _ = dump_json(record);
            }
        }
    }
});
