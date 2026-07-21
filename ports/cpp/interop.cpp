// Cross-language interop harness (C++ side). Mirrors examples/interop.rs and
// py/interop.py — same corpus, same field order, so encodings are byte-identical.
//
//   zig c++ -std=c++17 -O2 cpp/interop.cpp -o interop.exe
//   ./interop.exe emit   <dir>
//   ./interop.exe verify <dir>

#include <cstdint>
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include "veritate.hpp"

using namespace veritate;

static Value vs(std::vector<std::pair<uint16_t, Value>> f) { return Value::strct(std::move(f)); }

struct Case {
    std::string name;
    Schema schema;
    Value value;
};

static std::vector<Case> corpus() {
    std::vector<Case> cases;

    Schema scalars = SchemaBuilder().add_struct("Rec",
        {{1, "flag", "bool"}, {2, "n", "u32"}, {3, "big", "u64"}, {4, "sign", "i32"},
         {5, "ratio", "f64"}, {6, "name", "str"}, {7, "blob", "bytes"}}).build("Rec");
    cases.push_back({"scalars", scalars, vs({
        {1, Value::boolean(true)}, {2, Value::u64(42)}, {3, Value::u64(0xFFFFFFFF0000ULL)},
        {4, Value::i64(-12345)}, {5, Value::f64(2.5)}, {6, Value::str("veritate")},
        {7, Value::of_bytes({0xDE, 0xAD})}})});

    Schema nested = SchemaBuilder()
        .add_enum("Level", {{0, "Debug"}, {1, "Info"}, {2, "Error"}})
        .add_dense_struct("Point", {{1, "x", "f64"}, {2, "y", "f64"}})
        .add_struct("Doc", {{1, "title", "str"}, {2, "level", named("Level")},
            {3, "origin", named("Point")}, {4, "path", list_of(named("Point"))},
            {5, "tags", list_of("str")}}).build("Doc");
    cases.push_back({"nested", nested, vs({
        {1, Value::str("doc")}, {2, Value::en(2)},
        {3, vs({{1, Value::f64(1.5)}, {2, Value::f64(-2.5)}})},
        {4, Value::of_list({vs({{1, Value::f64(0.0)}, {2, Value::f64(0.0)}}),
                           vs({{1, Value::f64(1.0)}, {2, Value::f64(1.0)}})})},
        {5, Value::of_list({Value::str("a"), Value::str("bb")})}})});

    Schema packed = SchemaBuilder().add_packed_struct("Wide",
        {{1, "a", "u8"}, {2, "b", "u64"}, {3, "c", "str"}, {4, "d", "u32"},
         {5, "e", "bool"}, {6, "f", "f64"}}).build("Wide");
    cases.push_back({"packed", packed, vs({
        {2, Value::u64(9)}, {3, Value::str("packed")}, {6, Value::f64(3.25)}})});

    Schema nestedlists = SchemaBuilder().add_struct("M",
        {{1, "grid", list_of(list_of("u16"))}, {2, "words", list_of("str")}}).build("M");
    cases.push_back({"nestedlists", nestedlists, vs({
        {1, Value::of_list({Value::of_list({Value::u64(1), Value::u64(2), Value::u64(3)}),
                           Value::of_list({}), Value::of_list({Value::u64(9)})})},
        {2, Value::of_list({Value::str("x"), Value::str("yy"), Value::str("zzz")})}})});

    Schema maps = SchemaBuilder().add_struct("Maps",
        {{1, "labels", map_of("u32", "string")}, {2, "ratios", map_of("string", "f64")}}).build("Maps");
    cases.push_back({"maps", maps, vs({
        {1, Value::of_map({{Value::u64(10), Value::str("ten")}, {Value::u64(2), Value::str("two")},
                           {Value::u64(7), Value::str("seven")}})},
        {2, Value::of_map({{Value::str("half"), Value::f64(0.5)},
                           {Value::str("quarter"), Value::f64(0.25)}})}})});

    Schema unions = SchemaBuilder()
        .add_dense_struct("Point", {{1, "x", "f64"}, {2, "y", "f64"}})
        .add_struct("Variants", {{1, "a", union_of({"u32", "string"})},
                                 {2, "b", union_of({named("Point"), "bool"})}}).build("Variants");
    cases.push_back({"unions", unions, vs({
        {1, Value::of_union(1, Value::str("hi"))},
        {2, Value::of_union(0, vs({{1, Value::f64(1.5)}, {2, Value::f64(-2.5)}}))}})});

    Schema defaults = SchemaBuilder()
        .add_struct("Cfg", {{1, "retries", "u32"}, {2, "name", "str"}})
        .set_default("Cfg", 1, Value::u64(3)).build("Cfg");
    cases.push_back({"defaults", defaults, vs({{2, Value::str("svc")}})});

    Schema empty = SchemaBuilder().add_struct("E", {{1, "a", "u32"}, {2, "b", "str"}}).build("E");
    cases.push_back({"empty", empty, vs({})});

    return cases;
}

static std::vector<uint8_t> read_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

static int emit(const std::string& dir) {
    std::string manifest;
    auto cases = corpus();
    for (auto& c : cases) {
        auto bytes = encode(c.schema, c.value, SchemaMode::Inline);
        std::ofstream(dir + "/" + c.name + ".bin", std::ios::binary)
            .write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        manifest += c.name + "\t" + id_hex(c.schema.id) + "\t" + dump_json(bytes) + "\n";
    }
    std::ofstream(dir + "/manifest.tsv", std::ios::binary) << manifest;
    std::printf("cpp: emitted %zu cases to %s\n", cases.size(), dir.c_str());
    return 0;
}

static int verify(const std::string& dir) {
    std::ifstream mf(dir + "/manifest.tsv");
    std::string line;
    int npass = 0, nfail = 0;
    while (std::getline(mf, line)) {
        if (line.empty()) continue;
        size_t t1 = line.find('\t'), t2 = line.find('\t', t1 + 1);
        std::string name = line.substr(0, t1);
        std::string id_h = line.substr(t1 + 1, t2 - t1 - 1);
        std::string want_dump = line.substr(t2 + 1);
        auto bytes = read_file(dir + "/" + name + ".bin");

        std::vector<std::string> errs;
        try {
            Id expected = id_from_hex(id_h);
            Message msg = Message::parse(bytes);
            if (msg.schema_id != expected) errs.push_back("envelope id != manifest");
            auto schema = msg.writer_schema();
            if (!schema) {
                errs.push_back("no inline schema");
            } else {
                if (schema->id != expected) errs.push_back("re-derived id != manifest");
                Resolver res = Resolver::identity(*schema);
                StructReader root = msg.root(res);
                Value value = root.to_value();
                auto reenc = encode(*schema, value, SchemaMode::Inline);
                if (reenc != bytes)
                    errs.push_back("transcode not byte-identical (" +
                                   std::to_string(reenc.size()) + " vs " +
                                   std::to_string(bytes.size()) + ")");
                std::string d = dump_json(bytes);
                if (d != want_dump) errs.push_back("dump mismatch: " + d + " != " + want_dump);
            }
        } catch (Error& e) {
            errs.push_back(std::string("error: ") + e.what());
        }

        if (errs.empty()) {
            npass++;
            std::printf("cpp verify: %-12s PASS\n", name.c_str());
        } else {
            nfail++;
            std::string joined;
            for (size_t i = 0; i < errs.size(); i++) joined += (i ? "; " : "") + errs[i];
            std::printf("cpp verify: %-12s FAIL — %s\n", name.c_str(), joined.c_str());
        }
    }
    std::printf("cpp verify: %d passed, %d failed\n", npass, nfail);
    return nfail == 0 ? 0 : 1;
}

int main(int argc, char** argv) {
    if (argc != 3) {
        std::fprintf(stderr, "usage: interop <emit|verify> <dir>\n");
        return 2;
    }
    std::string cmd = argv[1], dir = argv[2];
    if (cmd == "emit") return emit(dir);
    if (cmd == "verify") return verify(dir);
    std::fprintf(stderr, "unknown command\n");
    return 2;
}
