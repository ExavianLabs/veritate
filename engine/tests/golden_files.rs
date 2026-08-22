//! Golden-file conformance: the committed corpus in `tests/files/` is the
//! frozen `.verit` contract (File Format Specification §11). Live tests prove
//! this implementation is self-consistent; these frozen bytes keep it true
//! across refactors and give an outside implementer something concrete to
//! conform to.
//!
//! Three corpora, three obligations:
//!
//! - **`good/`** — opens, and every file-level and per-record fact matches the
//!   manifest: record count, generation, `next_record_id`, each record's id,
//!   its schema id, and the JSON the file yields **from its own bytes alone**.
//! - **`torn/`** — a file truncated mid-commit opens at the *previous*
//!   generation and its records still read. Crash safety as bytes on disk, not
//!   as an in-process assertion.
//! - **`bad/`** — one file per rejection rule, each refused with a typed error
//!   and never a panic.
//!
//! Regenerate intentionally with:
//!   cargo run -p verit --example files -- emit engine/tests/files
//! and review the diff before committing. `FileBuilder` is deterministic, so an
//! unintended change shows up as a diff rather than as a flake.

use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;

use verit::FileView;

fn files_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("files")
}

/// Manifest rows, minus comments and blanks.
fn rows(path: &PathBuf) -> Vec<Vec<String>> {
    let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| l.split('\t').map(str::to_string).collect())
        .collect()
}

#[test]
fn good_corpus_matches_the_manifest_exactly() {
    let dir = files_dir().join("good");
    let manifest = rows(&dir.join("manifest.tsv"));
    assert!(
        !manifest.is_empty(),
        "good corpus is empty — was it emitted?"
    );

    for row in &manifest {
        let name = &row[0];
        let (records, generation, next_id) = (
            row[1].parse::<usize>().unwrap(),
            row[2].parse::<u64>().unwrap(),
            row[3].parse::<u64>().unwrap(),
        );

        let image = fs::read(dir.join(format!("{name}.verit"))).unwrap();
        let f =
            FileView::open(&image).unwrap_or_else(|e| panic!("good/{name} failed to open: {e}"));

        assert_eq!(f.len(), records, "good/{name}: record count");
        assert_eq!(f.generation(), generation, "good/{name}: generation");
        assert_eq!(f.next_record_id(), next_id, "good/{name}: next_record_id");

        let expected = rows(&dir.join(format!("{name}.records.tsv")));
        assert_eq!(expected.len(), records, "good/{name}: manifest row count");

        let mut prev_id = 0u64;
        for (i, r) in expected.iter().enumerate() {
            let id = r[0].parse::<u64>().unwrap();
            let record = f.record(i).unwrap();

            assert_eq!(record.id, id, "good/{name}[{i}]: record id");
            // The id invariant every reader's binary search rests on.
            assert!(record.id > prev_id, "good/{name}[{i}]: ids not ascending");
            prev_id = record.id;
            // Addressed by identity, not position.
            assert_eq!(f.find_by_id(id), Some(i), "good/{name}: find_by_id({id})");
            assert_eq!(
                format!("{:032x}", f.schema_id(i).unwrap()),
                r[1],
                "good/{name}[{i}]: schema id"
            );
            // Self-containment: the JSON comes from the file's own bytes, with
            // no schema supplied from outside.
            assert_eq!(f.dump_json(i).unwrap(), r[2], "good/{name}[{i}]: dump_json");
        }

        // Every record's schema is in the file — the self-containment rule (§5).
        for i in 0..f.len() {
            assert!(
                f.schema(i).is_ok(),
                "good/{name}[{i}]: schema missing from section"
            );
        }
    }
}

#[test]
fn torn_corpus_rolls_back_to_the_previous_generation() {
    let dir = files_dir().join("torn");
    let manifest = rows(&dir.join("manifest.tsv"));
    assert!(
        !manifest.is_empty(),
        "torn corpus is empty — was it emitted?"
    );

    for row in &manifest {
        let name = &row[0];
        let (generation, records) = (
            row[1].parse::<u64>().unwrap(),
            row[2].parse::<usize>().unwrap(),
        );

        let image = fs::read(dir.join(format!("{name}.verit"))).unwrap();
        let f = FileView::open(&image)
            .unwrap_or_else(|e| panic!("torn/{name} must recover, but failed to open: {e}"));

        assert_eq!(
            f.generation(),
            generation,
            "torn/{name}: rolled back to wrong generation"
        );
        assert_eq!(
            f.len(),
            records,
            "torn/{name}: wrong record count after rollback"
        );

        // Not merely structurally valid — the surviving records must still read.
        for i in 0..f.len() {
            assert!(
                f.dump_json(i).is_ok(),
                "torn/{name}[{i}]: rolled-back record does not decode"
            );
        }
    }
}

#[test]
fn bad_corpus_is_rejected_with_typed_errors() {
    let dir = files_dir().join("bad");
    let manifest = rows(&dir.join("manifest.tsv"));
    assert!(
        !manifest.is_empty(),
        "bad corpus is empty — was it emitted?"
    );

    for row in &manifest {
        let (name, rule) = (&row[0], &row[1]);
        let image = fs::read(dir.join(format!("{name}.verit"))).unwrap();

        // A typed error, and no unwinding on the way to it.
        let outcome = catch_unwind(AssertUnwindSafe(|| FileView::open(&image).map(|f| f.len())));
        match outcome {
            Ok(Ok(_)) => panic!("bad/{name} was accepted, but violates: {rule}"),
            Ok(Err(_)) => {}
            Err(_) => panic!("bad/{name} panicked instead of returning an error ({rule})"),
        }
    }
}

#[test]
fn the_corpus_covers_every_shape_a_port_must_handle() {
    // A coverage guard: if someone regenerates the corpus from a trimmed-down
    // generator, this fails rather than silently narrowing what the ports prove.
    let good: Vec<String> = rows(&files_dir().join("good").join("manifest.tsv"))
        .iter()
        .map(|r| r[0].clone())
        .collect();
    for required in [
        "empty",     // zero records
        "single",    // one record
        "many",      // padding between varying-length records
        "mixed",     // several schemas, including two versions of one type
        "inline",    // records carrying their own schema
        "defaults",  // a schema with custom scalar defaults in its section
        "appended",  // generation > 1: superseded footers to scan past
        "removed",   // gaps in the id sequence, dead bytes present
        "compacted", // generation reset, ids and the counter preserved
    ] {
        assert!(
            good.iter().any(|g| g == required),
            "good corpus is missing `{required}`"
        );
    }

    let bad: Vec<String> = rows(&files_dir().join("bad").join("manifest.tsv"))
        .iter()
        .map(|r| r[0].clone())
        .collect();
    for required in [
        "bad-magic",
        "vertc-container",
        "unknown-required-feature",
        "misaligned-index-entry",
        "entry-overlaps-header",
        "entry-past-records",
        "forged-record-count",
        "index-not-at-footer",
        "missing-schema",
        "no-valid-footer",
        "zero-record-id",
        "descending-record-ids",
        "duplicate-record-id",
        "stale-next-record-id",
    ] {
        assert!(
            bad.iter().any(|b| b == required),
            "bad corpus is missing `{required}`"
        );
    }
}

#[test]
fn removed_records_are_unlinked_but_still_present_in_the_bytes() {
    // The corpus must actually demonstrate spec §8.2, or a port could "pass"
    // while having quietly implemented erasure-on-remove.
    let dir = files_dir().join("good");
    let removed = fs::read(dir.join("removed.verit")).unwrap();
    let compacted = fs::read(dir.join("compacted.verit")).unwrap();

    let f = FileView::open(&removed).unwrap();
    assert_eq!(f.len(), 3, "removed.verit should have 3 live records of 5");
    assert_eq!(f.next_record_id(), 6, "5 ids were issued");
    let ids: Vec<u64> = f.records().map(|r| r.id).collect();
    assert_eq!(
        ids,
        vec![1, 3, 5],
        "ids should have gaps where records were removed"
    );

    // Dead bytes: the file is bigger than its live content needs.
    let live: u64 = f.records().map(|r| r.length).sum();
    assert!(
        (removed.len() as u64) > live * 2,
        "removed.verit carries no dead bytes — it cannot demonstrate §8.2"
    );

    let c = FileView::open(&compacted).unwrap();
    assert_eq!(c.generation(), 1, "compaction resets the generation");
    assert_eq!(c.records().map(|r| r.id).collect::<Vec<_>>(), vec![2, 3, 4]);
    assert_eq!(c.next_record_id(), 6, "the id counter survives compaction");
    assert!(
        compacted.len() < removed.len(),
        "compaction should reclaim space"
    );
}
