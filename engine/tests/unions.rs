//! `union<T0, …>` conformance (the Rust reference for Phase 3). A union value
//! is a `u32` tag selecting a variant, then that variant's value. The tag is
//! positional, so variant order is part of the type's identity.

use verit::{
    dump_json, encode, Budget, Dt, Error, Message, Ref, Resolver, SchemaBuilder, SchemaMode, Value,
};

fn wrap(field_ty: Dt) -> verit::Schema {
    SchemaBuilder::new()
        .add_struct("Doc", vec![(1, "v", field_ty)])
        .build("Doc")
        .unwrap()
}

fn union_val(tag: u32, inner: Value) -> Value {
    Value::Struct(vec![(1, Value::Union(tag, Box::new(inner)))])
}

fn read_union(schema: &verit::Schema, bytes: &[u8]) -> (u32, String) {
    let resolver = Resolver::identity(schema).unwrap();
    let msg = Message::parse(bytes).unwrap();
    let root = msg.root(&resolver).unwrap();
    let u = root.get_union(1).unwrap().unwrap();
    let inner = match u.value().unwrap() {
        Ref::U32(x) => format!("u32:{x}"),
        Ref::Str(s) => format!("str:{s}"),
        Ref::F64(x) => format!("f64:{x}"),
        Ref::Struct(sr) => format!("struct:x={:?}", sr.get_f64(1).unwrap()),
        other => format!("other:{}", other.kind()),
    };
    (u.tag(), inner)
}

#[test]
fn scalar_variants_round_trip_by_tag() {
    // union<u32, string, f64>
    let schema = wrap(Dt::union(vec![Dt::U32, Dt::Str, Dt::F64]));

    let a = encode(&schema, &union_val(0, Value::U32(42)), SchemaMode::Inline).unwrap();
    assert_eq!(read_union(&schema, &a), (0, "u32:42".into()));
    assert_eq!(dump_json(&a).unwrap(), r#"{"v":{"0":42}}"#);

    let b = encode(&schema, &union_val(1, Value::str("hi")), SchemaMode::Inline).unwrap();
    assert_eq!(read_union(&schema, &b), (1, "str:hi".into()));
    assert_eq!(dump_json(&b).unwrap(), r#"{"v":{"1":"hi"}}"#);

    let c = encode(&schema, &union_val(2, Value::F64(1.5)), SchemaMode::Inline).unwrap();
    assert_eq!(read_union(&schema, &c), (2, "f64:1.5".into()));
    assert_eq!(dump_json(&c).unwrap(), r#"{"v":{"2":1.5}}"#);
}

#[test]
fn struct_variant_round_trips() {
    // union<u32, Point> where the second variant is a heap (struct) value.
    let schema = SchemaBuilder::new()
        .add_dense_struct("Point", vec![(1, "x", Dt::F64), (2, "y", Dt::F64)])
        .add_struct(
            "Doc",
            vec![(1, "v", Dt::union(vec![Dt::U32, Dt::named("Point")]))],
        )
        .build("Doc")
        .unwrap();
    let bytes = encode(
        &schema,
        &union_val(
            1,
            Value::Struct(vec![(1, Value::F64(3.0)), (2, Value::F64(4.0))]),
        ),
        SchemaMode::Inline,
    )
    .unwrap();
    assert_eq!(
        read_union(&schema, &bytes),
        (1, "struct:x=Some(3.0)".into())
    );
    assert_eq!(dump_json(&bytes).unwrap(), r#"{"v":{"1":{"x":3,"y":4}}}"#);

    // The bounded read surface traverses unions cleanly.
    let resolver = Resolver::identity(&schema).unwrap();
    let msg = Message::parse(&bytes).unwrap();
    let budget = Budget::new(msg.suggested_budget());
    msg.verify(&resolver, &budget).unwrap();
}

#[test]
fn variant_value_widens_but_count_change_is_incompatible() {
    // Writer union<u16, string>; reader widened the first variant to u32.
    let writer = wrap(Dt::union(vec![Dt::U16, Dt::Str]));
    let bytes = encode(
        &writer,
        &union_val(0, Value::U16(60000)),
        SchemaMode::HashOnly,
    )
    .unwrap();
    let reader = wrap(Dt::union(vec![Dt::U32, Dt::Str]));
    let resolver = Resolver::new(&writer, &reader).unwrap();
    let msg = Message::parse(&bytes).unwrap();
    let root = msg.root(&resolver).unwrap();
    let u = root.get_union(1).unwrap().unwrap();
    assert_eq!(u.tag(), 0);
    assert!(
        matches!(u.value().unwrap(), Ref::U32(60000)),
        "u16 widened to u32"
    );

    // A different variant count is refused at resolve time.
    let bad = wrap(Dt::union(vec![Dt::U32, Dt::Str, Dt::Bool]));
    assert!(matches!(
        Resolver::new(&writer, &bad),
        Err(Error::Incompatible(_))
    ));
}

#[test]
fn out_of_range_tag_errors_on_encode() {
    let schema = wrap(Dt::union(vec![Dt::U32, Dt::Str]));
    let err = encode(&schema, &union_val(5, Value::U32(1)), SchemaMode::HashOnly).unwrap_err();
    assert!(matches!(err, Error::BadUnionTag(5)));
}

#[test]
fn empty_variant_list_is_rejected_at_build() {
    assert!(SchemaBuilder::new()
        .add_struct("Doc", vec![(1, "v", Dt::union(vec![]))])
        .build("Doc")
        .is_err());
}

#[test]
fn list_of_unions_round_trips() {
    let schema = wrap(Dt::list(Dt::union(vec![Dt::U32, Dt::Str])));
    let bytes = encode(
        &schema,
        &Value::Struct(vec![(
            1,
            Value::List(vec![
                Value::Union(0, Box::new(Value::U32(7))),
                Value::Union(1, Box::new(Value::str("x"))),
            ]),
        )]),
        SchemaMode::Inline,
    )
    .unwrap();
    assert_eq!(dump_json(&bytes).unwrap(), r#"{"v":[{"0":7},{"1":"x"}]}"#);
}

#[test]
fn idl_parses_union_syntax() {
    let schema = verit::idl::parse("struct Doc { 1: v union<u32, string, f64> } root Doc").unwrap();
    let hand = wrap(Dt::union(vec![Dt::U32, Dt::Str, Dt::F64]));
    assert_eq!(schema.id(), hand.id());
}
