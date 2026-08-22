// `.verit` file conformance harness (C++ side).
//
//   zig c++ -std=c++17 -O2 cpp/files.cpp -o files && ./files verify <corpus-dir>
//
// Runs the committed corpus — the three obligations every port's reader must
// satisfy (File Format Specification §11), plus the writer's byte-identity
// obligation (§11.5).

#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include "veritate.hpp"
#include "veritate_file_io.hpp"

using namespace veritate;

static int passed = 0, failed = 0;

static void check(bool ok, const std::string& what, const std::string& detail = "") {
    std::string pad = what;
    pad.resize(28, ' ');
    if (ok) {
        passed++;
        std::cout << "files verify: " << pad << " PASS\n";
    } else {
        failed++;
        std::cout << "files verify: " << pad << " FAIL  " << detail << "\n";
    }
}

static std::vector<std::vector<std::string>> rows(const std::string& path) {
    std::ifstream in(path);
    if (!in) {
        std::cerr << path << ": cannot open\n";
        std::exit(2);
    }
    std::vector<std::vector<std::string>> out;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty() || line[0] == '#') continue;
        std::vector<std::string> cols;
        std::stringstream ss(line);
        std::string cell;
        while (std::getline(ss, cell, '\t')) cols.push_back(cell);
        if (!cols.empty()) out.push_back(cols);
    }
    return out;
}

static std::vector<uint8_t> slurp(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

static void verify_good(const std::string& dir) {
    for (auto& row : rows(dir + "/manifest.tsv")) {
        const std::string& name = row[0];
        size_t records = std::stoul(row[1]);
        uint64_t generation = std::stoull(row[2]), next_id = std::stoull(row[3]);
        std::vector<uint8_t> img = slurp(dir + "/" + name + ".verit");
        try {
            FileView f = FileView::open(img);
            bool ok = true;
            std::string detail;
            if (f.size() != records) { ok = false; detail = "record count"; }
            else if (f.generation() != generation) { ok = false; detail = "generation"; }
            else if (f.next_record_id() != next_id) { ok = false; detail = "next_record_id"; }
            if (ok) {
                auto expected = rows(dir + "/" + name + ".records.tsv");
                for (size_t i = 0; i < expected.size(); i++) {
                    uint64_t want_id = std::stoull(expected[i][0]);
                    FileRecord r = f.record(i);
                    if (r.id != want_id) { ok = false; detail = "record id"; break; }
                    // Addressed by identity, not position.
                    if (f.find_by_id(want_id) != i) { ok = false; detail = "find_by_id"; break; }
                    if (id_hex(f.schema_id_of(i)) != expected[i][1]) { ok = false; detail = "schema id"; break; }
                    std::string got = f.dump_json_at(i);
                    if (got != expected[i][2]) {
                        ok = false;
                        detail = "dump:\n    got  " + got + "\n    want " + expected[i][2];
                        break;
                    }
                }
            }
            check(ok, "good/" + name, detail);
        } catch (const std::exception& e) {
            check(false, "good/" + name, std::string("open failed: ") + e.what());
        }
    }
}

// The writer obligation (spec §11.5): rebuilding a generation-1 file from its
// own records must reproduce it byte-for-byte. Files at generation > 1 are
// excluded — rebuilding one produces a generation-1 file by definition.
static void verify_transcode(const std::string& dir) {
    for (auto& row : rows(dir + "/manifest.tsv")) {
        const std::string& name = row[0];
        if (row[2] != "1") continue;
        std::vector<uint8_t> src = slurp(dir + "/" + name + ".verit");
        try {
            FileView f = FileView::open(src);
            FileBuilder b;
            for (size_t i = 0; i < f.size(); i++) {
                FileRecord r = f.record(i);
                auto [p, n] = f.get(i);
                b.append_message_with_id(f.schema_of(i), p, n, r.id);
            }
            b.reserve_next_record_id(f.next_record_id());
            std::vector<uint8_t> out = b.finish();
            bool same = out.size() == src.size() && std::memcmp(out.data(), src.data(), out.size()) == 0;
            check(same, "transcode/" + name,
                  same ? "" : "rebuilt " + std::to_string(out.size()) + " B vs " + std::to_string(src.size()) + " B");
        } catch (const std::exception& e) {
            check(false, "transcode/" + name, e.what());
        }
    }
}

static void verify_torn(const std::string& dir) {
    for (auto& row : rows(dir + "/manifest.tsv")) {
        const std::string& name = row[0];
        uint64_t generation = std::stoull(row[1]);
        size_t records = std::stoul(row[2]);
        std::vector<uint8_t> img = slurp(dir + "/" + name + ".verit");
        try {
            FileView f = FileView::open(img);
            bool ok = f.generation() == generation && f.size() == records;
            std::string detail;
            if (!ok) {
                detail = "generation " + std::to_string(f.generation()) + "/" + std::to_string(generation);
            } else {
                // Not merely openable — the rolled-back records must still read.
                for (size_t i = 0; i < f.size(); i++) f.dump_json_at(i);
            }
            check(ok, "torn/" + name, detail);
        } catch (const std::exception& e) {
            check(false, "torn/" + name, std::string("must recover, but failed: ") + e.what());
        }
    }
}

static void verify_bad(const std::string& dir) {
    for (auto& row : rows(dir + "/manifest.tsv")) {
        const std::string& name = row[0];
        std::vector<uint8_t> img = slurp(dir + "/" + name + ".verit");
        try {
            FileView f = FileView::open(img);
            for (size_t i = 0; i < f.size(); i++) (void)f.get(i);
            check(false, "bad/" + name, "accepted, but violates: " + row[1]);
        } catch (const Error&) {
            check(true, "bad/" + name);
        } catch (const std::exception& e) {
            check(false, "bad/" + name, std::string("threw a non-Veritate exception: ") + e.what());
        }
    }
}

// The on-disk writer: incremental commits, id stability, and crash safety.
static void verify_writer() {
    std::string dir = "/tmp/verit-cpp-writer";
    std::string path = dir + ".verit";
    std::string torn = dir + "-torn.verit";
    std::remove(path.c_str());
    std::remove(torn.c_str());

    Schema schema = SchemaBuilder().add_struct("R", {{1, "n", "i32"}}).build("R");

    FileWriter w = FileWriter::create(path);
    std::vector<uint64_t> ids;
    for (int i = 0; i < 5; i++)
        ids.push_back(w.append(schema, Value::strct({{1, Value::i64(i)}})));
    w.commit();
    check(w.generation() == 2 && w.size() == 5, "writer/append",
          "generation " + std::to_string(w.generation()));

    // Removal unlinks but does not erase (spec 8.2).
    w.remove_ids({ids[0], ids[4]});
    w.commit();
    {
        std::vector<uint8_t> img = slurp(path);
        FileView v = FileView::open(img);
        check(v.size() == 3 && v.record(0).id == ids[1], "writer/remove",
              std::to_string(v.size()) + " records");
    }

    // Compaction preserves ids AND the counter, so a checkpoint stays valid.
    w.compact();
    {
        std::vector<uint8_t> img = slurp(path);
        FileView v = FileView::open(img);
        check(v.generation() == 1 && v.next_record_id() == 6 &&
                  v.record(0).id == 2 && v.record(2).id == 4,
              "writer/compact",
              "gen " + std::to_string(v.generation()) + ", next " +
                  std::to_string(v.next_record_id()));
    }

    // Crash safety: truncate the last commit at every byte and roll back.
    FileWriter w2 = FileWriter::create(torn);
    w2.append(schema, Value::strct({{1, Value::i64(1)}}));
    w2.append(schema, Value::strct({{1, Value::i64(2)}}));
    w2.commit();
    std::vector<uint8_t> good = slurp(torn);
    for (int i = 0; i < 8; i++)
        w2.append(schema, Value::strct({{1, Value::i64(100 + i)}}));
    w2.commit();
    std::vector<uint8_t> full = slurp(torn);

    std::string bad;
    size_t rollbacks = 0;
    for (size_t cut = good.size(); cut < full.size(); cut++) {
        try {
            FileView v = FileView::open(full.data(), cut);
            if (v.generation() != 2 || v.size() != 2) {
                bad = "cut " + std::to_string(cut) + ": generation " +
                      std::to_string(v.generation());
                break;
            }
            rollbacks++;
        } catch (const std::exception& e) {
            bad = "cut " + std::to_string(cut) + " unopenable: " + e.what();
            break;
        }
    }
    check(bad.empty() && rollbacks > 0, "writer/torn-commit",
          bad.empty() ? std::to_string(rollbacks) + " truncations rolled back" : bad);

    std::remove(path.c_str());
    std::remove(torn.c_str());
}

int main(int argc, char** argv) {
    if (argc != 3 || std::string(argv[1]) != "verify") {
        std::cerr << "usage: files verify <corpus-dir>\n";
        return 2;
    }
    std::string root = argv[2];
    verify_good(root + "/good");
    verify_transcode(root + "/good");
    verify_torn(root + "/torn");
    verify_bad(root + "/bad");
    verify_writer();
    std::cout << "files verify: " << passed << " passed, " << failed << " failed\n";
    return failed == 0 ? 0 : 1;
}
