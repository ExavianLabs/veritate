//! Golden-vector conformance: the committed fixtures in `tests/vectors/` are
//! the frozen wire contract (see the wire spec §7). Live interop proves the five
//! implementations agree *today*; these frozen bytes keep that true across
//! refactors and give outside implementers something concrete to conform to.
//!
//! For each committed case this asserts:
//!   1. the envelope schema id equals the manifest,
//!   2. the inline schema re-derives to the same id,
//!   3. `dump_json` matches the manifest exactly,
//!   4. decode → re-encode reproduces the committed bytes byte-for-byte.
//!
//! Regenerate intentionally with:
//!   cargo run --example interop -- emit tests/vectors
//! and review the diff before committing.

use std::fs;
use std::path::PathBuf;

use verit::{dump_json, encode, Message, Ref, Resolver, SchemaMode, StructReader, Type, Value};

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("vectors")
}

fn materialize_struct(r: &StructReader) -> Value {
    let mut fields = Vec::new();
    for f in &r.struct_def().fields {
        if let Some(v) = r.get(f.id).unwrap() {
            fields.push((f.id, materialize(&f.ty, &v)));
        }
    }
    Value::Struct(fields)
}

fn materialize(ty: &Type, v: &Ref) -> Value {
    match v {
        Ref::Bool(x) => Value::Bool(*x),
        Ref::U8(x) => Value::U8(*x),
        Ref::U16(x) => Value::U16(*x),
        Ref::U32(x) => Value::U32(*x),
        Ref::U64(x) => Value::U64(*x),
        Ref::I8(x) => Value::I8(*x),
        Ref::I16(x) => Value::I16(*x),
        Ref::I32(x) => Value::I32(*x),
        Ref::I64(x) => Value::I64(*x),
        Ref::F32(x) => Value::F32(*x),
        Ref::F64(x) => Value::F64(*x),
        Ref::Str(s) => Value::Str(s.to_string()),
        Ref::Bytes(b) => Value::Bytes(b.to_vec()),
        Ref::Enum(e) => Value::Enum(*e),
        Ref::Struct(s) => materialize_struct(s),
        Ref::List(l) => {
            let elem = match ty {
                Type::List(e) => e.as_ref(),
                _ => panic!("list value with non-list type"),
            };
            let mut items = Vec::new();
            for i in 0..l.len() {
                items.push(materialize(elem, &l.get(i).unwrap()));
            }
            Value::List(items)
        }
        Ref::Map(m) => {
            let (kty, vty) = match ty {
                Type::Map(k, v) => (k.as_ref(), v.as_ref()),
                _ => panic!("map value with non-map type"),
            };
            let mut entries = Vec::new();
            for i in 0..m.len() {
                let (k, v) = m.get(i).unwrap();
                entries.push((materialize(kty, &k), materialize(vty, &v)));
            }
            Value::Map(entries)
        }
        Ref::Union(u) => {
            let variants = match ty {
                Type::Union(vs) => vs,
                _ => panic!("union value with non-union type"),
            };
            let tag = u.tag();
            let inner = materialize(&variants[tag as usize], &u.value().unwrap());
            Value::Union(tag, Box::new(inner))
        }
    }
}

#[test]
fn committed_golden_vectors_conform() {
    let dir = vectors_dir();
    let manifest = fs::read_to_string(dir.join("manifest.tsv"))
        .expect("tests/vectors/manifest.tsv missing — run: cargo run --example interop -- emit tests/vectors");
    let mut cases = 0;
    for line in manifest.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let mut it = line.splitn(3, '\t');
        let name = it.next().unwrap();
        let id_hex = it.next().unwrap();
        let want_dump = it.next().unwrap();
        let expected_id = u128::from_str_radix(id_hex, 16).unwrap();

        let bytes = fs::read(dir.join(format!("{name}.bin")))
            .unwrap_or_else(|_| panic!("{name}.bin missing"));

        let msg = Message::parse(&bytes).unwrap_or_else(|e| panic!("{name}: parse failed: {e}"));
        assert_eq!(
            msg.schema_id(),
            expected_id,
            "{name}: envelope schema id != manifest"
        );

        let schema = msg
            .writer_schema()
            .unwrap_or_else(|e| panic!("{name}: inline schema decode failed: {e}"))
            .unwrap_or_else(|| panic!("{name}: golden vector must carry an inline schema"));
        assert_eq!(
            schema.id(),
            expected_id,
            "{name}: re-derived schema id != manifest"
        );

        let dump = dump_json(&bytes).unwrap_or_else(|e| panic!("{name}: dump_json failed: {e}"));
        assert_eq!(dump, want_dump, "{name}: dump_json mismatch");

        // Transcode: decode → re-encode (ID-ordered) must reproduce the bytes.
        let resolver = Resolver::identity(&schema).unwrap();
        let root = msg.root(&resolver).unwrap();
        let value = materialize_struct(&root);
        let reencoded = encode(&schema, &value, SchemaMode::Inline).unwrap();
        assert_eq!(
            reencoded,
            bytes,
            "{name}: transcode not byte-identical ({} vs {} bytes) — the wire format changed; \
             regenerate vectors intentionally if this was deliberate",
            reencoded.len(),
            bytes.len()
        );
        cases += 1;
    }
    assert!(
        cases >= 5,
        "expected at least 5 golden vectors, found {cases}"
    );
}
