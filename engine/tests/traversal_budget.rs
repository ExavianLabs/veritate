//! Traversal-budget guard (the wire spec §5.2): a per-read byte budget that caps
//! total work so a crafted *offset-aliasing* message can't induce a scan
//! super-linear in its own size. Memory safety holds regardless; this is the
//! amplification-DoS guard, opt-in via `Message::root_bounded` / `verify`.

use verit::{encode, Budget, Dt, Error, Message, Resolver, SchemaBuilder, SchemaMode, Value};

fn rd_u32(buf: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(buf[at..at + 4].try_into().unwrap())
}
fn wr_u32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// Schema: one field, a `list<str>`. Encoded value: element 0 is a large
/// string, the rest are empty. Returns (schema, bytes, element-count).
fn list_of_strings(big_len: usize, n: usize) -> (verit::Schema, Vec<u8>) {
    let schema = SchemaBuilder::new()
        .add_struct("S", vec![(1, "items", Dt::list(Dt::Str))])
        .build("S")
        .unwrap();
    let big = "A".repeat(big_len);
    let mut items = vec![Value::str(&big)];
    items.extend((1..n).map(|_| Value::str("")));
    let bytes = encode(
        &schema,
        &Value::Struct(vec![(1, Value::List(items))]),
        SchemaMode::HashOnly,
    )
    .unwrap();
    (schema, bytes)
}

#[test]
fn legit_message_passes_verify_but_tiny_budget_trips() {
    let (schema, bytes) = list_of_strings(4096, 128);
    let resolver = Resolver::identity(&schema).unwrap();
    let msg = Message::parse(&bytes).unwrap();

    // A well-formed message touches ~its own size once, so the suggested
    // budget (64× length) clears it with room to spare.
    assert!(msg
        .verify(&resolver, &Budget::new(msg.suggested_budget()))
        .is_ok());

    // A deliberately tiny budget trips with a typed error — never a panic.
    let err = msg.verify(&resolver, &Budget::new(8)).unwrap_err();
    assert_eq!(err, Error::TraversalBudgetExceeded);
}

#[test]
fn aliasing_amplification_is_caught() {
    // Same bytes, but every list element slot is rewritten to point at element
    // 0's large payload. A full scan then reads the 4 KiB string `n` times —
    // work super-linear in the (unchanged) message size.
    let (schema, mut bytes) = list_of_strings(4096, 128);
    let resolver = Resolver::identity(&schema).unwrap();

    // Locate the list's element-offset slots. Root is a sparse 1-field struct:
    // bitmap at +0, the u32 list-offset slot at +4. The list is `u32 count`
    // then `count` u32 element-offset slots (4-aligned).
    let root = Message::parse(&bytes).unwrap().root_offset() as usize;
    let list_off = rd_u32(&bytes, root + 4) as usize;
    let count = rd_u32(&bytes, list_off) as usize;
    let slots_base = (list_off + 4 + 3) & !3;
    let elem0_payload = rd_u32(&bytes, slots_base);
    assert_eq!(count, 128);
    for i in 1..count {
        wr_u32(&mut bytes, slots_base + i * 4, elem0_payload);
    }

    // The message's own size is unchanged, so the suggested budget is the same
    // — but the aliased scan now blows past it and is refused, not run.
    let msg = Message::parse(&bytes).unwrap();
    let budget = Budget::new(msg.suggested_budget());
    let err = msg.verify(&resolver, &budget).unwrap_err();
    assert_eq!(err, Error::TraversalBudgetExceeded);

    // And it terminated (this test returning is the proof): no hang, no OOM.
    // An unbounded read of the same bytes stays memory-safe (no panic/OOB) —
    // it just does the amplified work; that's why the budget is the guard.
    let unbounded = msg.root(&resolver).unwrap();
    assert!(unbounded.get_list(1).is_ok());
}

#[test]
fn bounded_reads_work_within_budget_and_charge_down() {
    let schema = SchemaBuilder::new()
        .add_struct("P", vec![(1, "name", Dt::Str), (2, "age", Dt::U32)])
        .build("P")
        .unwrap();
    let bytes = encode(
        &schema,
        &Value::Struct(vec![(1, Value::str("Ada")), (2, Value::U32(36))]),
        SchemaMode::HashOnly,
    )
    .unwrap();
    let resolver = Resolver::identity(&schema).unwrap();
    let msg = Message::parse(&bytes).unwrap();

    let budget = Budget::new(msg.suggested_budget());
    let start = budget.remaining();
    let root = msg.root_bounded(&resolver, &budget).unwrap();
    assert_eq!(root.get_str(1).unwrap(), Some("Ada"));
    assert_eq!(root.get_u32(2).unwrap(), Some(36));
    // Reads consumed some budget (bytes touched) but nowhere near the limit.
    assert!(budget.remaining() < start);
    assert!(budget.remaining() > start - 1000);
}
