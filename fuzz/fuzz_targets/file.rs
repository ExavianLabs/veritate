//! Fuzz the `.verit` file reader on arbitrary bytes. Hostile input here is
//! richer than a single message: a forged footer, an index pointing into the
//! header or past the record region, a schema section that does not cover the
//! ids the index claims, a `record_count` promising four billion entries.
//!
//! The obligations (File Format Specification §10): only ever a typed `Error`,
//! never a panic or an unbounded allocation; and every record handed back must
//! be an in-bounds slice of the input that the message decoder can be pointed
//! at safely.
//!
//! The backward footer scan is the interesting surface — it is the one place
//! the reader searches rather than follows a pointer, so it is where a crafted
//! file gets to steer control flow.
#![no_main]

use libfuzzer_sys::fuzz_target;
use verit::{FileView, Message};

fuzz_target!(|data: &[u8]| {
    let Ok(file) = FileView::open(data) else {
        return;
    };

    // A file that opened must be internally consistent: the footer's committed
    // extent cannot exceed the image, and every index entry was validated.
    assert!(file.file_len() <= data.len() as u64);

    // The id invariants `find_by_id`'s binary search rests on. A hostile file
    // that got past `open` with an unsorted index would make the search return
    // wrong records rather than fail, so this is checked as a hard property.
    let mut prev_id = 0u64;
    for record in file.records() {
        assert!(record.id > prev_id, "index is not strictly ascending by id");
        assert!(file.next_record_id() > record.id);
        prev_id = record.id;
        assert_eq!(file.find_by_id(record.id), Some(
            file.records().position(|r| r.id == record.id).unwrap()
        ));
    }
    assert_eq!(file.records_after(prev_id).count(), 0);

    for i in 0..file.len() {
        let record = file.get(i).expect("open() validated every index entry");

        // The slice must lie inside the image, below the schema section.
        let start = record.as_ptr() as usize - data.as_ptr() as usize;
        assert!(start + record.len() <= data.len());

        // Self-containment (§5): the schema for every record is in the file.
        let schema = file.schema(i).expect("open() proved the schema is present");
        assert_eq!(file.schema_id(i).unwrap(), schema.id());

        if Message::parse(record).is_ok() {
            // Rendering runs the full read surface — resolver, traversal
            // budget, depth guard — over attacker-chosen bytes.
            let _ = file.dump_json(i);
        }
    }

    // Resolving every schema once must never be able to do what resolving per
    // record could not.
    for schema_id in file.schemas().ids().collect::<Vec<_>>() {
        if let Some(schema) = file.schemas().get(schema_id) {
            let resolvers = file.resolvers(schema);
            for i in 0..file.len() {
                let _ = resolvers.for_record(&file, i);
            }
        }
    }
});
