// Veritate — on-disk `.verit` writing for C++.
//
//   #include "veritate.hpp"          // format: read, and build a whole file
//   #include "veritate_file_io.hpp"  // + incremental, crash-safe mutation
//
// **A separate header on purpose.** `veritate.hpp` is standard library only,
// and stays that way: it is the part that must compile anywhere, including
// freestanding targets with no filesystem. Crash safety needs `fsync`, which
// C++17 does not have — `std::ofstream::flush()` pushes bytes to the OS but
// does *not* force them to disk, so a writer built on it would claim a
// durability guarantee it cannot keep. Rather than weaken that claim or
// contaminate the core header with platform includes, the platform-coupled
// half lives here and is opt-in.
//
// Requires POSIX (`unistd.h`) or Windows (`io.h`). Nothing else changes: the
// format, the layout, and the tail bytes all come from `veritate.hpp`, so this
// writer and `FileBuilder` cannot disagree.

#pragma once

#include <cstdio>
#include <string>

#include "veritate.hpp"

#if defined(_WIN32)
#include <io.h>
#define VERITATE_FILENO(f) _fileno(f)
#define VERITATE_FSYNC(fd) _commit(fd)
#define VERITATE_FTRUNCATE(fd, n) _chsize_s(fd, static_cast<__int64>(n))
#else
#include <unistd.h>
#define VERITATE_FILENO(f) ::fileno(f)
#define VERITATE_FSYNC(fd) ::fsync(fd)
#define VERITATE_FTRUNCATE(fd, n) ::ftruncate(fd, static_cast<off_t>(n))
#endif

namespace veritate {

// A `.verit` file on disk, mutated by crash-safe append-only commits.
//
// `append` and the removal methods stage changes; `commit` makes them durable
// and atomic. A crash mid-commit rolls the file back to the previous
// generation, so a batch of appends and removals is a transaction.
//
// Records are addressed by **id**, not position: `append` returns the id it
// assigned, and `remove_id` is the safe removal. Positions shift; ids do not.
//
// One writer at a time. Concurrent readers need no coordination at all.
class FileWriter {
public:
    // Create a new file, truncating any existing one, and commit an empty
    // generation 1 so the path is immediately a valid `.verit` file.
    static FileWriter create(const std::string& path) {
        FILE* f = std::fopen(path.c_str(), "wb");
        if (!f) throw Error("cannot create " + path);
        std::vector<uint8_t> header = file_header_bytes();
        if (std::fwrite(header.data(), 1, header.size(), f) != header.size()) {
            std::fclose(f);
            throw Error("cannot write " + path);
        }
        std::fclose(f);

        FileWriter w;
        w.path_ = path;
        w.committed_len_ = FILE_HEADER_LEN;
        w.next_record_id_ = FIRST_RECORD_ID;
        w.commit();
        return w;
    }

    // Open an existing file, recovering the newest valid commit. Any
    // uncommitted tail from a crash is left in place until the next commit
    // truncates it, so opening never destroys evidence.
    static FileWriter open(const std::string& path) {
        std::vector<uint8_t> image = read_all(path);
        FileView view = FileView::open(image);

        FileWriter w;
        w.path_ = path;
        w.generation_ = view.generation();
        w.committed_len_ = view.file_len();
        w.next_record_id_ = view.next_record_id();
        w.schemas_ = view.schemas;
        for (size_t i = 0; i < view.size(); i++) {
            Slot s;
            FileRecord r = view.record(i);
            s.id = r.id;
            s.offset = r.offset;
            s.length = r.length;
            s.schema_id = r.schema_id;
            s.staged = -1;
            w.slots_.push_back(s);
        }
        return w;
    }

    static FileWriter open_or_create(const std::string& path) {
        if (FILE* f = std::fopen(path.c_str(), "rb")) {
            std::fclose(f);
            return open(path);
        }
        return create(path);
    }

    // Stage a record, returning the id it was assigned. The id is stable from
    // this moment — it is what a consumer should checkpoint against.
    uint64_t append(const Schema& schema, const Value& value) {
        return append_message(schema, encode(schema, value, SchemaMode::HashOnly));
    }

    uint64_t append_message(const Schema& schema, const std::vector<uint8_t>& data) {
        Message msg = Message::parse(data.data(), data.size());
        if (msg.schema_id != schema.id) throw Error("schema id mismatch");
        schemas_.emplace(schema.id, schema);
        return stage(data, schema.id);
    }

    // Stage the removal of a record by id — the safe removal, since an id does
    // not shift when its neighbours go away.
    //
    // Removal UNLINKS; it does not erase. The bytes stay in the file and remain
    // recoverable until `compact` rewrites it (spec 8.2). Use `purge_ids` when
    // the data genuinely has to go.
    void remove_id(uint64_t id) {
        for (auto it = slots_.begin(); it != slots_.end(); ++it) {
            if (it->id == id) {
                slots_.erase(it);
                return;
            }
        }
        throw Error("list index out of bounds");
    }

    // Stage removal of every listed id, returning how many were live. Unknown
    // ids are ignored, so this is idempotent and safe to retry.
    size_t remove_ids(const std::vector<uint64_t>& ids) {
        size_t before = slots_.size();
        std::vector<Slot> kept;
        kept.reserve(slots_.size());
        for (const auto& s : slots_) {
            bool doomed = false;
            for (uint64_t id : ids) {
                if (s.id == id) {
                    doomed = true;
                    break;
                }
            }
            if (!doomed) kept.push_back(s);
        }
        slots_ = std::move(kept);
        return before - slots_.size();
    }

    // Keep only records for which `keep(id, schema_id)` is true.
    template <typename F>
    size_t retain(F keep) {
        size_t before = slots_.size();
        std::vector<Slot> kept;
        for (const auto& s : slots_) {
            if (keep(s.id, s.schema_id)) kept.push_back(s);
        }
        slots_ = std::move(kept);
        return before - slots_.size();
    }

    // Remove every listed id AND erase it — one commit, then one compaction.
    // The call to reach for when the data has to actually go.
    size_t purge_ids(const std::vector<uint64_t>& ids) {
        size_t removed = remove_ids(ids);
        commit();
        compact();
        return removed;
    }

    size_t size() const { return slots_.size(); }
    bool empty() const { return slots_.empty(); }
    uint64_t generation() const { return generation_; }
    uint64_t next_record_id() const { return next_record_id_; }
    const std::string& path() const { return path_; }

    std::vector<uint64_t> ids() const {
        std::vector<uint64_t> out;
        out.reserve(slots_.size());
        for (const auto& s : slots_) out.push_back(s.id);
        return out;
    }

    // Make every staged change durable and atomic (spec 7.1).
    //
    // Truncate the uncommitted tail, append the new records, append the schema
    // section and index, **synchronise**, then append the footer and
    // synchronise again. The intermediate sync is load-bearing: it guarantees a
    // durable footer never points at records that never reached the disk.
    uint64_t commit() {
        FILE* f = std::fopen(path_.c_str(), "r+b");
        if (!f) throw Error("cannot open " + path_ + " for writing");
        int fd = VERITATE_FILENO(f);

        // 1. Discard any uncommitted tail from an earlier crash.
        if (VERITATE_FTRUNCATE(fd, committed_len_) != 0) {
            std::fclose(f);
            throw Error("cannot truncate " + path_);
        }
        if (std::fseek(f, long(committed_len_), SEEK_SET) != 0) {
            std::fclose(f);
            throw Error("cannot seek in " + path_);
        }

        // 2. Place staged records, 8-aligned, after the last committed byte.
        uint64_t cursor = committed_len_;
        std::vector<uint8_t> body;
        std::vector<FileRecord> index;
        index.reserve(slots_.size());
        for (const auto& s : slots_) {
            if (s.staged < 0) {
                FileRecord r;
                r.id = s.id;
                r.offset = s.offset;
                r.length = s.length;
                r.schema_id = s.schema_id;
                index.push_back(r);
                continue;
            }
            const std::vector<uint8_t>& data = staged_[size_t(s.staged)];
            uint64_t offset = file_align_up(cursor);
            body.resize(size_t(offset - committed_len_), 0);
            body.insert(body.end(), data.begin(), data.end());
            cursor = offset + data.size();
            FileRecord r;
            r.id = s.id;
            r.offset = offset;
            r.length = data.size();
            r.schema_id = s.schema_id;
            index.push_back(r);
        }

        // 3-4. Schema section and index, both rewritten in full.
        uint64_t tail_start = file_align_up(cursor);
        body.resize(size_t(tail_start - committed_len_), 0);
        uint64_t generation = generation_ + 1;
        CommitTail tail;
        try {
            tail = commit_tail(index, schemas_, tail_start, generation, next_record_id_);
        } catch (...) {
            std::fclose(f);
            throw;
        }
        body.insert(body.end(), tail.body.begin(), tail.body.end());

        if (!write_and_sync(f, fd, body)) {
            std::fclose(f);
            throw Error("cannot write " + path_);
        }
        // 5-7. The footer is the commit point, and only after the body is durable.
        if (!write_and_sync(f, fd, tail.footer)) {
            std::fclose(f);
            throw Error("cannot write " + path_);
        }
        std::fclose(f);

        slots_.clear();
        for (const auto& r : index) {
            Slot s;
            s.id = r.id;
            s.offset = r.offset;
            s.length = r.length;
            s.schema_id = r.schema_id;
            s.staged = -1;
            slots_.push_back(s);
        }
        staged_.clear();
        generation_ = generation;
        committed_len_ = tail.file_len;
        return generation_;
    }

    // Rewrite the file with only its live records, at generation 1 — the only
    // operation that reclaims space, and the only one that ERASES removed
    // records (spec 8.3).
    //
    // Record ids and the id counter are preserved, so a consumer's checkpoint
    // stays valid; positions are not. Performed out of place then renamed, so a
    // crash during compaction leaves the original intact and readable.
    void compact() {
        if (!staged_.empty()) commit();
        std::vector<uint8_t> image = read_all(path_);
        FileView view = FileView::open(image);

        FileBuilder b;
        for (size_t i = 0; i < view.size(); i++) {
            FileRecord r = view.record(i);
            auto [p, n] = view.get(i);
            b.append_message_with_id(view.schema_of(i), p, n, r.id);
        }
        b.reserve_next_record_id(next_record_id_);
        std::vector<uint8_t> out = b.finish();

        std::string tmp = path_ + ".compact";
        FILE* f = std::fopen(tmp.c_str(), "wb");
        if (!f) throw Error("cannot create " + tmp);
        int fd = VERITATE_FILENO(f);
        if (!write_and_sync(f, fd, out)) {
            std::fclose(f);
            throw Error("cannot write " + tmp);
        }
        std::fclose(f);
        if (std::rename(tmp.c_str(), path_.c_str()) != 0)
            throw Error("cannot replace " + path_);

        *this = FileWriter::open(path_);
    }

private:
    // Where a record's bytes are: committed at a known offset, or staged in
    // memory awaiting the next commit.
    struct Slot {
        uint64_t id = 0;
        uint64_t offset = 0;
        uint64_t length = 0;
        Id schema_id{};
        int staged = -1;  // index into staged_, or -1 when committed
    };

    FileWriter() = default;

    uint64_t stage(const std::vector<uint8_t>& data, const Id& schema_id) {
        uint64_t id = next_record_id_++;
        staged_.push_back(data);
        Slot s;
        s.id = id;
        s.schema_id = schema_id;
        s.staged = int(staged_.size()) - 1;
        slots_.push_back(s);
        return id;
    }

    // Write, flush the C buffer, then force the OS to disk. Both steps are
    // required: fflush alone leaves the bytes in the page cache.
    static bool write_and_sync(FILE* f, int fd, const std::vector<uint8_t>& bytes) {
        if (!bytes.empty() && std::fwrite(bytes.data(), 1, bytes.size(), f) != bytes.size())
            return false;
        if (std::fflush(f) != 0) return false;
        return VERITATE_FSYNC(fd) == 0;
    }

    static std::vector<uint8_t> read_all(const std::string& path) {
        FILE* f = std::fopen(path.c_str(), "rb");
        if (!f) throw Error("cannot open " + path);
        std::vector<uint8_t> out;
        uint8_t chunk[65536];
        size_t n;
        while ((n = std::fread(chunk, 1, sizeof(chunk), f)) > 0)
            out.insert(out.end(), chunk, chunk + n);
        std::fclose(f);
        return out;
    }

    std::string path_;
    uint64_t generation_ = 0;
    uint64_t committed_len_ = 0;
    uint64_t next_record_id_ = FIRST_RECORD_ID;
    std::vector<Slot> slots_;
    std::vector<std::vector<uint8_t>> staged_;
    std::map<Id, Schema> schemas_;
};

}  // namespace veritate
