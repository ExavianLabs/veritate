// Standalone test suite for the C++ Veritate implementation. Mirrors the Rust
// and Python proof obligations (round-trip, evolution, self-description,
// dense, packed, transcode). Build & run:
//
//   zig c++ -std=c++17 -O2 cpp/test_veritate.cpp -o test.exe && ./test.exe

#include <cstdio>
#include <string>

#include "veritate.hpp"

using namespace veritate;

static int g_count = 0;
static int g_fail = 0;

static void check(bool cond, const std::string& msg) {
    g_count++;
    if (!cond) {
        g_fail++;
        std::printf("  FAIL: %s\n", msg.c_str());
    }
}
template <class A, class B>
static void eq(const A& a, const B& b, const std::string& msg) {
    check(a == b, msg);
}

static Value vstruct(std::vector<std::pair<uint16_t, Value>> f) { return Value::strct(std::move(f)); }

static void test_roundtrip() {
    Schema schema = SchemaBuilder()
        .add_enum("Color", {{0, "Red"}, {1, "Green"}, {2, "Blue"}})
        .add_struct("Point", {{1, "x", "f64"}, {2, "y", "f64"}})
        .add_struct("Everything",
            {{1, "b", "bool"}, {2, "u8v", "u8"}, {3, "u16v", "u16"}, {4, "u32v", "u32"},
             {5, "u64v", "u64"}, {6, "i8v", "i8"}, {7, "i16v", "i16"}, {8, "i32v", "i32"},
             {9, "i64v", "i64"}, {10, "f32v", "f32"}, {11, "f64v", "f64"}, {12, "name", "str"},
             {13, "blob", "bytes"}, {14, "color", named("Color")}, {15, "origin", named("Point")},
             {16, "nums", list_of("u32")}, {17, "tags", list_of("str")},
             {18, "points", list_of(named("Point"))}, {19, "matrix", list_of(list_of("u8"))}})
        .build("Everything");

    Value value = vstruct({
        {1, Value::boolean(true)}, {2, Value::u64(200)}, {3, Value::u64(60000)},
        {4, Value::u64(4000000000ULL)}, {5, Value::u64((~0ULL) - 1)}, {6, Value::i64(-100)},
        {7, Value::i64(-30000)}, {8, Value::i64(-2000000000)}, {9, Value::i64(-9223372036854775807LL)},
        {10, Value::f64(3.5)}, {11, Value::f64(-2.25)}, {12, Value::str("héllo wörld 🚀")},
        {13, Value::of_bytes({0xDE, 0xAD, 0xBE, 0xEF})}, {14, Value::en(2)},
        {15, vstruct({{1, Value::f64(1.5)}, {2, Value::f64(-0.5)}})},
        {16, Value::of_list({Value::u64(1), Value::u64(2), Value::u64(3)})},
        {17, Value::of_list({Value::str("a"), Value::str(""), Value::str("ccc")})},
        {18, Value::of_list({vstruct({{1, Value::f64(1.0)}, {2, Value::f64(2.0)}}),
                             vstruct({{1, Value::f64(3.0)}})})},
        {19, Value::of_list({Value::of_list({Value::u64(1), Value::u64(2)}), Value::of_list({})})},
    });

    auto data = encode(schema, value, SchemaMode::HashOnly);
    Message msg = Message::parse(data);
    eq(msg.schema_id, schema.id, "schema id in envelope");
    Resolver res = Resolver::identity(schema);
    StructReader r = msg.root(res);
    eq(r.get(1)->b, true, "bool");
    eq(r.get(5)->u, (~0ULL) - 1, "u64 max-ish");
    eq(r.get(9)->i, -9223372036854775807LL, "i64 min-ish");
    eq(std::string(r.get(12)->str), std::string("héllo wörld 🚀"), "utf-8 string");
    eq(r.get(14)->e, 2u, "enum");
    eq(r.get(15)->st->get(1)->d, 1.5, "nested struct x");
    auto nums = r.get(16)->ls;
    eq(nums->size(), 3u, "u32 list len");
    eq(nums->get(2).u, 3u, "u32 list[2]");
    auto pts = r.get(18)->ls;
    check(!pts->get(1).st->get(2).has_value(), "absent field in list element");
    auto matrix = r.get(19)->ls;
    eq(matrix->get(0).ls->size(), 2u, "matrix row0 len");
    eq(matrix->get(1).ls->size(), 0u, "matrix row1 empty");
}

static void test_transcode() {
    Schema schema = SchemaBuilder()
        .add_struct("S", {{1, "a", "u32"}, {2, "s", "str"}, {3, "b", "bool"}})
        .build("S");
    auto data = encode(schema, vstruct({{2, Value::str("hi")}}), SchemaMode::HashOnly);
    Resolver res = Resolver::identity(schema);
    StructReader r = Message::parse(data).root(res);
    check(!r.get(1).has_value(), "absent u32");
    eq(std::string(r.get(2)->str), std::string("hi"), "present str");
    auto again = encode(schema, r.to_value(), SchemaMode::HashOnly);
    eq(again == data, true, "transcode byte-identical");
}

static void test_evolution() {
    Schema v1 = SchemaBuilder().add_struct("Person", {{1, "name", "str"}, {2, "age", "u8"}}).build("Person");
    Schema v2 = SchemaBuilder().add_struct("Person",
        {{1, "full_name", "str"}, {2, "age", "u8"}, {3, "email", "str"}}).build("Person");
    Schema v3 = SchemaBuilder().add_struct("Person", {{1, "name", "str"}, {2, "age", "u64"}}).build("Person");

    auto data = encode(v1, vstruct({{1, Value::str("Ada")}, {2, Value::u64(36)}}), SchemaMode::HashOnly);
    Resolver up(v1, v2);
    StructReader r = Message::parse(data).root(up);
    eq(std::string(r.get(1)->str), std::string("Ada"), "renamed resolves by id");
    eq(r.get(2)->u, 36u, "age");
    check(!r.get(3).has_value(), "added field None on old data");

    Resolver widen(v1, v3);
    StructReader r3 = Message::parse(data).root(widen);
    eq(r3.get(2)->u, 36u, "u8 widened to u64");

    bool threw = false;
    try { Resolver bad(v3, v1); } catch (Error&) { threw = true; }
    check(threw, "narrowing refused at plan time");
}

static void test_self_describing() {
    Schema schema = SchemaBuilder()
        .add_enum("Color", {{0, "Red"}, {1, "Green"}, {2, "Blue"}})
        .add_struct("Point", {{1, "x", "f64"}, {2, "y", "f64"}})
        .add_struct("Shape", {{1, "label", "str"}, {2, "color", named("Color")},
            {3, "center", named("Point")}, {4, "corners", list_of(named("Point"))},
            {5, "checksum", "bytes"}})
        .build("Shape");
    auto data = encode(schema, vstruct({
        {1, Value::str("box")}, {2, Value::en(2)},
        {3, vstruct({{1, Value::f64(0.5)}, {2, Value::f64(-1.0)}})},
        {4, Value::of_list({vstruct({{1, Value::f64(0.0)}, {2, Value::f64(0.0)}}),
                           vstruct({{1, Value::f64(1.0)}})})},
        {5, Value::of_bytes({0xAB, 0xCD})},
    }), SchemaMode::Inline);
    std::string want = "{\"label\":\"box\",\"color\":\"Blue\",\"center\":{\"x\":0.5,\"y\":-1},"
                       "\"corners\":[{\"x\":0,\"y\":0},{\"x\":1}],\"checksum\":\"abcd\"}";
    eq(dump_json(data), want, "dump_json from bytes alone");
}

static void test_dense() {
    Schema dense = SchemaBuilder()
        .add_dense_struct("Point", {{1, "x", "f64"}, {2, "y", "f64"}})
        .add_struct("Shape", {{1, "pts", list_of(named("Point"))}}).build("Shape");
    Schema sparse = SchemaBuilder()
        .add_struct("Point", {{1, "x", "f64"}, {2, "y", "f64"}})
        .add_struct("Shape", {{1, "pts", list_of(named("Point"))}}).build("Shape");
    auto val = [](int n) {
        std::vector<Value> pts;
        for (int i = 0; i < n; i++) pts.push_back(vstruct({{1, Value::f64(i)}, {2, Value::f64(-i)}}));
        return vstruct({{1, Value::of_list(pts)}});
    };
    auto d = encode(dense, val(10), SchemaMode::HashOnly);
    auto s = encode(sparse, val(10), SchemaMode::HashOnly);
    eq(s.size() - d.size(), size_t(80), "dense saves 8 bytes/element x10");
    bool threw = false;
    try { encode(dense, vstruct({{1, Value::of_list({vstruct({{1, Value::f64(1.0)}})})}}), SchemaMode::HashOnly); }
    catch (Error&) { threw = true; }
    check(threw, "dense missing field refused");
}

static void test_packed_all_subsets() {
    Schema schema = SchemaBuilder().add_packed_struct("Wide",
        {{1, "a", "u8"}, {2, "b", "u64"}, {3, "c", "u16"}, {4, "d", "str"},
         {5, "e", "u32"}, {6, "f", "bool"}, {7, "g", "f64"}, {8, "h", "u8"}}).build("Wide");
    Resolver res = Resolver::identity(schema);
    for (int mask = 0; mask < 256; mask++) {
        std::vector<std::pair<uint16_t, Value>> fields;
        for (int bit = 0; bit < 8; bit++) {
            if (!(mask & (1 << bit))) continue;
            int id = bit + 1;
            switch (id) {
                case 1: fields.push_back({1, Value::u64(0xAB)}); break;
                case 2: fields.push_back({2, Value::u64(0x1122334455667788ULL)}); break;
                case 3: fields.push_back({3, Value::u64(0xBEEF)}); break;
                case 4: fields.push_back({4, Value::str("popcount")}); break;
                case 5: fields.push_back({5, Value::u64(0xDEADBEEF)}); break;
                case 6: fields.push_back({6, Value::boolean(true)}); break;
                case 7: fields.push_back({7, Value::f64(3.141592653589793)}); break;
                case 8: fields.push_back({8, Value::u64(0xCD)}); break;
            }
        }
        auto data = encode(schema, Value::strct(fields), SchemaMode::HashOnly);
        StructReader r = Message::parse(data).root(res);
        for (int bit = 0; bit < 8; bit++) {
            auto v = r.get(uint16_t(bit + 1));
            if (mask & (1 << bit)) check(v.has_value(), "packed present");
            else check(!v.has_value(), "packed absent");
        }
    }
    std::printf("  (all 256 packed subsets verified)\n");
}

// ---------------------------------------------------------------------------
// Fuzz-style robustness (mirrors tests/robustness.rs). Untrusted bytes are the
// threat model: on ANY input the read surface must never crash, read out of
// bounds, recurse unboundedly, or hang — every failure is a typed Error.
// Deterministic (fixed seed) so a failure reproduces exactly. See the wire spec 5.
// ---------------------------------------------------------------------------

struct FuzzRng {
    uint64_t s;
    uint64_t next() {
        uint64_t x = s;
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        return s = x;
    }
    size_t below(size_t n) { return size_t(next() % n); }
    uint8_t byte() { return uint8_t(next() & 0xff); }
};

static void fuzz_walk(const StructReader& sr, int depth, int& budget) {
    if (depth > 40 || budget <= 0) return;
    for (auto& f : sr.struct_def().fields) {
        if (budget <= 0) return;
        budget--;
        auto v = sr.get(f.id);
        if (!v) continue;
        if (v->tag == Ref::Struct && v->st) fuzz_walk(*v->st, depth + 1, budget);
        else if (v->tag == Ref::List && v->ls) {
            uint32_t n = v->ls->size(); if (n > 128) n = 128;
            for (uint32_t i = 0; i < n; i++) {
                if (budget <= 0) return;
                budget--;
                Ref e = v->ls->get(i);
                if (e.tag == Ref::Struct && e.st) fuzz_walk(*e.st, depth + 1, budget);
                else if (e.tag == Ref::List && e.ls) {
                    uint32_t m = e.ls->size(); if (m > 128) m = 128;
                    for (uint32_t j = 0; j < m; j++) { if (budget <= 0) return; budget--; (void)e.ls->get(j); }
                }
            }
        }
    }
}

// Returns true if the buffer was handled safely (clean decode or a typed
// Error). Any other C++ exception — or a crash, which zig c++'s UBSan-clean
// build would trap — is a hardening bug.
static bool fuzz_exercise(const std::vector<uint8_t>& buf) {
    try {
        Message msg = Message::parse(buf);
        (void)msg.has_inline_schema();
        auto schema = msg.writer_schema();
        (void)dump_json(buf);
        if (schema) {
            Resolver r = Resolver::identity(*schema);
            StructReader root = msg.root(r);
            int budget = 200000;
            fuzz_walk(root, 0, budget);
        }
        return true;
    } catch (const Error&) {
        return true;  // typed rejection — safe
    }
}

static void test_fuzz_robustness() {
    // Corpus: a kitchen-sink message and a packed wide record, inline + hash-only.
    Schema s1 = SchemaBuilder()
        .add_enum("Color", {{0, "Red"}, {1, "Green"}})
        .add_dense_struct("Point", {{1, "x", "f64"}, {2, "y", "f64"}})
        .add_struct("Rec",
            {{1, "name", "str"}, {2, "n", "u64"}, {3, "blob", "bytes"},
             {4, "color", named("Color")}, {5, "at", named("Point")},
             {6, "tags", list_of("str")}, {7, "path", list_of(named("Point"))},
             {8, "grid", list_of(list_of("u16"))}})
        .build("Rec");
    Value v1 = vstruct({
        {1, Value::str("hello")}, {2, Value::u64(123456)}, {3, Value::of_bytes({1, 2, 3})},
        {4, Value::en(1)}, {5, vstruct({{1, Value::f64(1.5)}, {2, Value::f64(2.5)}})},
        {6, Value::of_list({Value::str("a"), Value::str("bb")})},
        {7, Value::of_list({vstruct({{1, Value::f64(0.0)}, {2, Value::f64(1.0)}})})},
        {8, Value::of_list({Value::of_list({Value::u64(7), Value::u64(8)})})}});
    Schema s2 = SchemaBuilder()
        .add_packed_struct("Wide",
            {{1, "a", "u8"}, {2, "b", "u64"}, {3, "c", "str"},
             {4, "d", "u32"}, {5, "e", "bool"}, {6, "f", "f64"}})
        .build("Wide");
    Value v2 = vstruct({{2, Value::u64(9)}, {3, Value::str("packed")}, {6, Value::f64(3.25)}});
    std::vector<std::vector<uint8_t>> corpus;
    for (auto sm : {SchemaMode::Inline, SchemaMode::HashOnly}) {
        corpus.push_back(encode(s1, v1, sm));
        corpus.push_back(encode(s2, v2, sm));
    }

    FuzzRng rng{0x9E3779B97F4A7C15ULL};
    bool ok = true;
    for (int it = 0; it < 40000 && ok; it++) {
        std::vector<uint8_t> b = corpus[rng.below(corpus.size())];
        size_t muts = 1 + rng.below(6);
        for (size_t m = 0; m < muts && !b.empty(); m++) b[rng.below(b.size())] = rng.byte();
        size_t r = rng.below(8);
        if (r == 0 && !b.empty()) b.resize(rng.below(b.size()));
        else if (r == 1) { size_t k = rng.below(32); for (size_t j = 0; j < k; j++) b.push_back(rng.byte()); }
        ok = fuzz_exercise(b);
    }
    check(ok, "fuzz: mutated messages all handled safely");

    FuzzRng rng2{0xD1B54A32D192ED03ULL};
    ok = true;
    for (int it = 0; it < 40000 && ok; it++) {
        size_t n = rng2.below(96);
        std::vector<uint8_t> b(n);
        for (size_t i = 0; i < n; i++) b[i] = rng2.byte();
        if (n >= 4 && rng2.below(2) == 0) { b[0] = 'V'; b[1] = 'R'; b[2] = 'T'; b[3] = '2'; }
        // Feed the schema decoder directly too.
        try { (void)Schema::from_canonical(b); } catch (const Error&) {}
        ok = fuzz_exercise(b);
    }
    check(ok, "fuzz: random buffers all handled safely");
    std::printf("  (80k hostile buffers survived)\n");
}

// the wire spec 5.2: the opt-in Budget caps total read work so a crafted
// offset-aliasing message can't induce work super-linear in its own size.
static void test_traversal_budget() {
    Schema schema = SchemaBuilder()
        .add_struct("S", {{1, "items", list_of("str")}})
        .build("S");
    Resolver resolver = Resolver::identity(schema);

    std::vector<Value> items;
    items.push_back(Value::str(std::string(4096, 'A')));
    for (int i = 1; i < 128; i++) items.push_back(Value::str(""));
    auto data = encode(schema, vstruct({{1, Value::of_list(items)}}), SchemaMode::HashOnly);
    Message msg = Message::parse(data);

    // Legit message passes the suggested budget; a tiny budget trips typed.
    {
        Budget b(msg.suggested_budget());
        msg.verify(resolver, &b);
        check(true, "legit message verifies");
    }
    {
        Budget b(8);
        bool tripped = false;
        try { msg.verify(resolver, &b); } catch (const Error& e) {
            tripped = std::string(e.what()).find("traversal budget") != std::string::npos;
        }
        check(tripped, "tiny budget trips with typed error");
    }

    // Alias every element slot at element 0's big payload: same byte length,
    // but a full walk now reads the 4 KiB string 128 times.
    auto rd = [&](size_t at) {
        return uint32_t(data[at]) | uint32_t(data[at + 1]) << 8 |
               uint32_t(data[at + 2]) << 16 | uint32_t(data[at + 3]) << 24;
    };
    size_t root = rd(24);
    size_t list_off = rd(root + 4);
    size_t slots = (list_off + 4 + 3) & ~size_t(3);
    for (int i = 1; i < 128; i++)
        for (int k = 0; k < 4; k++) data[slots + i * 4 + k] = data[slots + k];
    Message msg2 = Message::parse(data);
    {
        Budget b(msg2.suggested_budget());
        bool caught = false;
        try { msg2.verify(resolver, &b); } catch (const Error& e) {
            caught = std::string(e.what()).find("traversal budget") != std::string::npos;
        }
        check(caught, "aliasing amplification caught with typed error");
    }

    // Bounded reads work within budget and charge it down (fresh bytes).
    auto clean = encode(schema, vstruct({{1, Value::of_list(items)}}), SchemaMode::HashOnly);
    Message msg3 = Message::parse(clean);
    Budget b(msg3.suggested_budget());
    uint64_t start = b.remaining;
    StructReader r = msg3.root_bounded(resolver, &b);
    check(r.get(1)->ls->size() == 128, "bounded read works");
    check(b.remaining < start, "budget charged");
}

int main() {
    test_roundtrip();
    std::printf("test_roundtrip\n");
    test_transcode();
    std::printf("test_transcode\n");
    test_evolution();
    std::printf("test_evolution\n");
    test_self_describing();
    std::printf("test_self_describing\n");
    test_dense();
    std::printf("test_dense\n");
    test_packed_all_subsets();
    std::printf("test_packed_all_subsets\n");
    test_fuzz_robustness();
    std::printf("test_fuzz_robustness\n");
    test_traversal_budget();
    std::printf("test_traversal_budget\n");

    std::printf("\n");
    if (g_fail) {
        std::printf("FAILED: %d of %d checks\n", g_fail, g_count);
        return 1;
    }
    std::printf("OK: %d checks passed\n", g_count);
    return 0;
}
