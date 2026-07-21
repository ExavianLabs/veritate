//! Fuzz the canonical schema decoder on arbitrary bytes. A hostile inline
//! schema (deep `list<` nesting, bad indices, truncation) must only ever return
//! a typed `Error`, never overflow the stack or read out of bounds.
#![no_main]

use libfuzzer_sys::fuzz_target;
use verit::Schema;

fuzz_target!(|data: &[u8]| {
    if let Ok(schema) = Schema::from_canonical(data) {
        // A decoded schema must re-encode to exactly the bytes it decoded from
        // (canonical round-trip), and its id must be stable.
        let _ = schema.id();
        assert_eq!(schema.canonical_bytes(), data);
    }
});
