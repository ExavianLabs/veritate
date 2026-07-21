"""Standalone test suite for the Python Veritate implementation.

Mirrors the Rust proof obligations (round-trip, evolution, self-description,
dense, packed) so the Python port stands on its own. Run:

    python py/test_veritate.py
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import veritate as v  # noqa: E402

# Small aliases to read like the Rust tests.
named = v.named
list_of = v.list_of

_failures = []
_count = 0


def check(cond, msg):
    global _count
    _count += 1
    if not cond:
        _failures.append(msg)
        print("  FAIL:", msg)


def eq(a, b, msg):
    check(a == b, "%s (got %r, want %r)" % (msg, a, b))


# ---------------------------------------------------------------------------


def test_roundtrip():
    schema = (
        v.SchemaBuilder()
        .add_enum("Color", [(0, "Red"), (1, "Green"), (2, "Blue")])
        .add_struct("Point", [(1, "x", "f64"), (2, "y", "f64")])
        .add_struct("Everything", [
            (1, "b", "bool"), (2, "u8v", "u8"), (3, "u16v", "u16"),
            (4, "u32v", "u32"), (5, "u64v", "u64"), (6, "i8v", "i8"),
            (7, "i16v", "i16"), (8, "i32v", "i32"), (9, "i64v", "i64"),
            (10, "f32v", "f32"), (11, "f64v", "f64"), (12, "name", "str"),
            (13, "blob", "bytes"), (14, "color", named("Color")),
            (15, "origin", named("Point")), (16, "nums", list_of("u32")),
            (17, "tags", list_of("str")), (18, "points", list_of(named("Point"))),
            (19, "matrix", list_of(list_of("u8"))),
        ])
        .build("Everything")
    )
    value = {
        1: True, 2: 200, 3: 60000, 4: 4000000000, 5: (1 << 64) - 2,
        6: -100, 7: -30000, 8: -2000000000, 9: -(1 << 63) + 1,
        10: 3.5, 11: -2.25, 12: "héllo wörld 🚀", 13: b"\xde\xad\xbe\xef",
        14: 2, 15: {1: 1.5, 2: -0.5},
        16: [1, 2, 3], 17: ["a", "", "ccc"],
        18: [{1: 1.0, 2: 2.0}, {1: 3.0}],
        19: [[1, 2], []],
    }
    data = v.encode(schema, value, v.HASH_ONLY)
    msg = v.Message.parse(data)
    eq(msg.schema_id, schema.id, "schema id in envelope")
    r = msg.root(v.Resolver.identity(schema))
    eq(r.get(1), True, "bool")
    eq(r.get(5), (1 << 64) - 2, "u64 max-ish")
    eq(r.get(9), -(1 << 63) + 1, "i64 min-ish")
    eq(r.get(12), "héllo wörld 🚀", "utf-8 string")
    eq(r.get(13), b"\xde\xad\xbe\xef", "bytes")
    eq(r.get(14), 2, "enum")
    eq(r.get(15).get(1), 1.5, "nested struct x")
    nums = r.get(16)
    eq([nums.get(i) for i in range(len(nums))], [1, 2, 3], "u32 list")
    tags = r.get(17)
    eq([e for e in tags], ["a", "", "ccc"], "string list")
    pts = r.get(18)
    eq(pts.get(1).get(2), None, "absent field in list element")
    grid = r.get(19)
    eq(len(grid.get(0)), 2, "nested list row0")
    eq(len(grid.get(1)), 0, "nested list row1 empty")


def test_absent_and_transcode():
    schema = (
        v.SchemaBuilder()
        .add_struct("S", [(1, "a", "u32"), (2, "s", "str"), (3, "b", "bool")])
        .build("S")
    )
    data = v.encode(schema, {2: "hi"}, v.HASH_ONLY)
    r = v.Message.parse(data).root(v.Resolver.identity(schema))
    eq(r.get(1), None, "absent u32")
    eq(r.get(2), "hi", "present str")
    eq(r.get(3), None, "absent bool")
    # Transcode: decode -> re-encode reproduces the exact bytes.
    val = r.to_value()
    again = v.encode(schema, val, v.HASH_ONLY)
    eq(again, data, "transcode is byte-identical")


def test_evolution():
    v1 = v.SchemaBuilder().add_struct("Person", [(1, "name", "str"), (2, "age", "u8")]).build("Person")
    v2 = v.SchemaBuilder().add_struct("Person", [
        (1, "full_name", "str"), (2, "age", "u8"), (3, "email", "str")]).build("Person")
    v3 = v.SchemaBuilder().add_struct("Person", [(1, "name", "str"), (2, "age", "u64")]).build("Person")

    data = v.encode(v1, {1: "Ada", 2: 36}, v.HASH_ONLY)
    r = v.Message.parse(data).root(v.Resolver(v1, v2))
    eq(r.get(1), "Ada", "renamed field resolves by id")
    eq(r.get(2), 36, "age")
    eq(r.get(3), None, "added field is None on old data")

    r3 = v.Message.parse(data).root(v.Resolver(v1, v3))
    eq(r3.get(2), 36, "u8 widened to u64")

    try:
        v.Resolver(v3, v1)  # u64 -> u8 narrowing
        check(False, "narrowing should raise")
    except v.VeritateError:
        check(True, "narrowing refused at plan time")


def test_declaration_order_and_id():
    a = (v.SchemaBuilder()
         .add_struct("B", [(1, "x", "u32"), (2, "y", "str")])
         .add_enum("A", [(0, "Off"), (1, "On")]).build("B"))
    b = (v.SchemaBuilder()
         .add_enum("A", [(1, "On"), (0, "Off")])
         .add_struct("B", [(2, "y", "str"), (1, "x", "u32")]).build("B"))
    eq(a.id, b.id, "declaration order does not change id")
    eq(a.canonical, b.canonical, "canonical bytes identical")


def test_noncanonical_default_rejected():
    # A scalar default must be stored in canonical byte form. A bool default has
    # exactly two legal encodings (0x00/0x01); any other byte decodes to True but
    # re-encodes to 0x01, a second byte string for the same schema. from_canonical
    # must reject it (matches the Rust engine and keeps one id <-> one byte string).
    schema = (v.SchemaBuilder()
              .add_struct("R", [(1, "b", "bool")])
              .set_default("R", 1, True)
              .build("R"))
    # Canonical bytes round-trip.
    ok = v.Schema.from_canonical(schema.canonical)
    eq(bytes(ok.canonical), bytes(schema.canonical), "canonical default round-trips")
    # Non-canonical bool default byte must be rejected.
    b = bytearray(schema.canonical)
    check(b[-1] == 0x01, "last byte is the canonical bool default")
    b[-1] = 0x02
    try:
        v.Schema.from_canonical(bytes(b))
        check(False, "non-canonical default byte must be rejected")
    except v.VeritateError:
        check(True, "non-canonical default byte rejected")


def test_self_describing():
    schema = (v.SchemaBuilder()
              .add_enum("Color", [(0, "Red"), (1, "Green"), (2, "Blue")])
              .add_struct("Point", [(1, "x", "f64"), (2, "y", "f64")])
              .add_struct("Shape", [
                  (1, "label", "str"), (2, "color", named("Color")),
                  (3, "center", named("Point")), (4, "corners", list_of(named("Point"))),
                  (5, "checksum", "bytes")])
              .build("Shape"))
    data = v.encode(schema, {
        1: "box", 2: 2, 3: {1: 0.5, 2: -1.0},
        4: [{1: 0.0, 2: 0.0}, {1: 1.0}], 5: b"\xab\xcd",
    }, v.INLINE)
    got = v.dump_json(data)
    want = ('{"label":"box","color":"Blue","center":{"x":0.5,"y":-1},'
            '"corners":[{"x":0,"y":0},{"x":1}],"checksum":"abcd"}')
    eq(got, want, "dump_json from bytes alone")


def test_dense():
    schema = (v.SchemaBuilder()
              .add_dense_struct("Point", [(1, "x", "f64"), (2, "y", "f64")])
              .add_struct("Shape", [(1, "pts", list_of(named("Point")))])
              .build("Shape"))
    sparse = (v.SchemaBuilder()
              .add_struct("Point", [(1, "x", "f64"), (2, "y", "f64")])
              .add_struct("Shape", [(1, "pts", list_of(named("Point")))])
              .build("Shape"))

    def val(n):
        return {1: [{1: float(i), 2: -float(i)} for i in range(n)]}

    d = v.encode(schema, val(10), v.HASH_ONLY)
    s = v.encode(sparse, val(10), v.HASH_ONLY)
    eq(len(s) - len(d), 80, "dense saves 8 bytes/element over 10 elements")
    # Missing dense field is an error.
    try:
        v.encode(schema, {1: [{1: 1.0}]}, v.HASH_ONLY)
        check(False, "dense missing field should raise")
    except v.VeritateError:
        check(True, "dense missing field refused")


def test_packed_all_subsets():
    schema = (v.SchemaBuilder().add_packed_struct("Wide", [
        (1, "a", "u8"), (2, "b", "u64"), (3, "c", "u16"), (4, "d", "str"),
        (5, "e", "u32"), (6, "f", "bool"), (7, "g", "f64"), (8, "h", "u8"),
    ]).build("Wide"))
    vals = {1: 0xAB, 2: 0x1122334455667788, 3: 0xBEEF, 4: "popcount",
            5: 0xDEADBEEF, 6: True, 7: 3.141592653589793, 8: 0xCD}
    resolver = v.Resolver.identity(schema)
    for mask in range(256):
        value = {bit + 1: vals[bit + 1] for bit in range(8) if mask & (1 << bit)}
        data = v.encode(schema, value, v.HASH_ONLY)
        r = v.Message.parse(data).root(resolver)
        for bit in range(8):
            fid = bit + 1
            got = r.get(fid)
            if mask & (1 << bit):
                eq(got, vals[fid], "packed subset %d field %d" % (mask, fid))
            else:
                check(got is None, "packed subset %d field %d absent" % (mask, fid))
    print("  (all 256 packed subsets verified)")


def test_packed_size_win():
    fields = [(i, "f%d" % i, "u64") for i in range(1, 9)]
    packed = v.SchemaBuilder().add_packed_struct("R", fields).build("R")
    sparse = v.SchemaBuilder().add_struct("R", fields).build("R")
    value = {3: 42}
    p = v.encode(packed, value, v.HASH_ONLY)
    s = v.encode(sparse, value, v.HASH_ONLY)
    check(len(s) >= len(p) + 40, "packed far smaller than sparse (%d vs %d)" % (len(p), len(s)))


def _walk(reader, depth, budget):
    """Depth- and work-bounded walk of every field/element. Reads values from
    (possibly hostile) bytes; must never hang or raise anything but VeritateError."""
    if depth > 40 or budget[0] <= 0:
        return
    for f in reader.struct_def().fields:
        if budget[0] <= 0:
            return
        budget[0] -= 1
        val = reader.get(f.id)
        _walk_ref(val, depth, budget)


def _walk_ref(val, depth, budget):
    if isinstance(val, v.StructReader):
        _walk(val, depth + 1, budget)
    elif isinstance(val, v.ListReader):
        n = min(len(val), 128)
        for i in range(n):
            if budget[0] <= 0:
                return
            budget[0] -= 1
            _walk_ref(val.get(i), depth + 1, budget)


def _exercise(buf):
    """Run the whole read surface on one buffer. Any escape that is NOT a
    VeritateError (a raw IndexError, struct.error, UnicodeDecodeError,
    RecursionError, ...) is a hardening bug — 'safe' means every failure is a
    typed error (the wire spec 5)."""
    try:
        msg = v.Message.parse(buf)
        _ = msg.has_inline_schema()
        schema = msg.writer_schema()
        v.dump_json(buf)
        if schema is not None:
            resolver = v.Resolver.identity(schema)
            root = msg.root(resolver)
            _walk(root, 0, [200000])
    except v.VeritateError:
        return True   # clean, typed rejection
    except Exception as e:  # noqa: BLE001 — any other escape is the bug we hunt
        return "%s: %s" % (type(e).__name__, e)
    return True


def test_fuzz_robustness():
    """Throw tens of thousands of mutated and random buffers at the read
    surface; assert none crash, hang, or raise a non-VeritateError. Deterministic
    (fixed seed) so a failure reproduces exactly."""
    import random

    # A small corpus of valid messages to mutate.
    s1 = (v.SchemaBuilder()
          .add_enum("Color", [(0, "Red"), (1, "Green")])
          .add_dense_struct("Point", [(1, "x", "f64"), (2, "y", "f64")])
          .add_struct("Rec", [
              (1, "name", "str"), (2, "n", "u64"), (3, "blob", "bytes"),
              (4, "color", named("Color")), (5, "at", named("Point")),
              (6, "tags", list_of("str")), (7, "path", list_of(named("Point"))),
              (8, "grid", list_of(list_of("u16"))),
          ]).build("Rec"))
    val1 = {1: "hello", 2: 123456, 3: b"\x01\x02\x03", 4: 1,
            5: {1: 1.5, 2: 2.5}, 6: ["a", "bb"],
            7: [{1: 0.0, 2: 1.0}], 8: [[7, 8]]}
    s2 = (v.SchemaBuilder()
          .add_packed_struct("Wide", [
              (1, "a", "u8"), (2, "b", "u64"), (3, "c", "str"),
              (4, "d", "u32"), (5, "e", "bool"), (6, "f", "f64"),
          ]).build("Wide"))
    val2 = {2: 9, 3: "packed", 6: 3.25}
    corpus = []
    for s, val in [(s1, val1), (s2, val2)]:
        for mode in (v.INLINE, v.HASH_ONLY):
            corpus.append(bytearray(v.encode(s, val, mode)))

    rng = random.Random(0x51ED)
    bad = None
    for it in range(30000):
        base = corpus[rng.randrange(len(corpus))]
        b = bytearray(base)
        for _ in range(1 + rng.randrange(6)):
            if b:
                b[rng.randrange(len(b))] = rng.randrange(256)
        r = rng.randrange(8)
        if r == 0 and b:
            del b[rng.randrange(len(b)):]
        elif r == 1:
            b.extend(rng.randrange(256) for _ in range(rng.randrange(32)))
        res = _exercise(bytes(b))
        if res is not True:
            bad = (it, res, bytes(b).hex())
            break
    check(bad is None, "fuzz: non-typed escape %r" % (bad,))

    # Fully random buffers, half with forced magic to reach deeper paths.
    rng2 = random.Random(0xD19ED)
    bad = None
    for it in range(30000):
        n = rng2.randrange(96)
        b = bytearray(rng2.randrange(256) for _ in range(n))
        if len(b) >= 4 and rng2.randrange(2) == 0:
            b[0:4] = b"VRT2"
        res = _exercise(bytes(b))
        if res is not True:
            bad = (it, res, bytes(b).hex())
            break
    check(bad is None, "fuzz(random): non-typed escape %r" % (bad,))


def test_traversal_budget():
    """the wire spec 5.2: the opt-in Budget caps total traversal work so a crafted
    offset-aliasing message can't induce work super-linear in its own size."""
    import struct as _s

    schema = v.SchemaBuilder().add_struct("S", [(1, "items", list_of("str"))]).build("S")
    resolver = v.Resolver.identity(schema)
    big = "A" * 4096
    data = bytearray(v.encode(schema, {1: [big] + [""] * 127}, v.HASH_ONLY))
    msg = v.Message.parse(bytes(data))

    # Legit message: well within the suggested budget; a tiny budget trips
    # with a typed error.
    msg.verify(resolver, v.Budget(msg.suggested_budget()))
    try:
        msg.verify(resolver, v.Budget(8))
        check(False, "tiny budget must trip")
    except v.VeritateError as e:
        check("traversal budget" in str(e), "typed budget error")

    # Alias every element slot at element 0's big payload: same bytes-length,
    # but a full walk now reads the 4 KiB string 128 times.
    root = _s.unpack("<I", data[24:28])[0]
    list_off = _s.unpack("<I", data[root + 4:root + 8])[0]
    slots = (list_off + 4 + 3) & ~3
    elem0 = data[slots:slots + 4]
    for i in range(1, 128):
        data[slots + i * 4:slots + i * 4 + 4] = elem0
    msg2 = v.Message.parse(bytes(data))
    try:
        msg2.verify(resolver, v.Budget(msg2.suggested_budget()))
        check(False, "aliasing amplification must trip the budget")
    except v.VeritateError as e:
        check("traversal budget" in str(e), "amplification caught with typed error")

    # Bounded reads work normally within budget and charge it down.
    b = v.Budget(msg.suggested_budget())
    start = b.remaining
    r = msg.root_bounded(resolver, b)
    check(len(r.get(1)) == 128, "bounded read works")
    check(b.remaining < start, "budget charged")


def test_verit_decorator():
    """@verit turns a dataclass into a native Veritate type; its wire output
    matches the reference dict encoder, and it round-trips nested structs+lists."""
    from dataclasses import dataclass

    @v.verit(mode="dense")
    @dataclass
    class Point:
        x: float = v.verit_field(1, "f64")
        y: float = v.verit_field(2, "f64")

    @v.verit
    @dataclass
    class Order:
        id:     int   = v.verit_field(1, "u64")
        item:   str   = v.verit_field(2, "string")
        tags:   list  = v.verit_field(3, v.verit_list("string"))
        origin: Point = v.verit_field(4, Point)
        path:   list  = v.verit_field(5, v.verit_list(Point))

    o = Order(id=42, item="widget", tags=["a", "bb"],
              origin=Point(1.5, -0.5), path=[Point(0.0, 0.0), Point(1.0, 1.0)])
    b = o.to_verit(v.HASH_ONLY)
    b2 = v.encode(Order._SCHEMA, {1: 42, 2: "widget", 3: ["a", "bb"],
                  4: {1: 1.5, 2: -0.5}, 5: [{1: 0.0, 2: 0.0}, {1: 1.0, 2: 1.0}]}, v.HASH_ONLY)
    check(b == b2, "decorator pack == reference dict encoding")
    check(Order.from_verit(b) == o, "decorator round-trip")
    check(len(Order._SCHEMA_ID) == 32, "schema id exposed")


def main():
    tests = [
        test_roundtrip, test_absent_and_transcode, test_evolution,
        test_declaration_order_and_id, test_noncanonical_default_rejected,
        test_self_describing, test_dense,
        test_packed_all_subsets, test_packed_size_win, test_fuzz_robustness,
        test_traversal_budget, test_verit_decorator,
    ]
    for t in tests:
        print(t.__name__)
        t()
    print()
    if _failures:
        print("FAILED: %d checks" % len(_failures))
        return 1
    print("OK: %d checks passed" % _count)
    return 0


if __name__ == "__main__":
    sys.exit(main())
