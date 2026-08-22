# Changelog

All notable changes to Veritate are recorded here, following
[Keep a Changelog](https://keepachangelog.com/). The crates follow semantic
versioning; the **wire format** is versioned independently in its magic bytes
(`VRT2`) and evolves additively within a major (see the
[Wire Specification](docs/Architecture/VERIT%20-%20Wire%20Specification.md)).

## [Unreleased]

## [0.2.0] — The `.verit` file

Veritate gets a file. `.verit` (magic `VRTF`) holds many messages plus the
schemas to read them: self-contained, `mmap`-able, crash-safe to append to, and
readable by **all six** implementations. The wire format is unchanged — every
0.1.0 message is still valid, and the golden vectors are byte-identical — so
this release adds a layer rather than moving one.

See [ADR-0002](docs/decisions/ADR-0002%20-%20The%20verit%20File%20Format.md) for
the reasoning and the
[File Format Specification](docs/Architecture/VERIT%20-%20File%20Format%20Specification.md)
for the normative bytes.

### Added
- **The `.verit` file format** (magic `VRTF`, version 1) — one self-contained,
  `mmap`-able file holding many messages, with its schemas stored once and
  crash-safe appends. Normative:
  [File Format Specification](docs/Architecture/VERIT%20-%20File%20Format%20Specification.md);
  rationale: [ADR-0002](docs/decisions/ADR-0002%20-%20The%20verit%20File%20Format.md).
  - `FileView` — zero-copy reader over a file image (`&[u8]`, so `mmap` or
    `std::fs::read` both work). Validates the header, footer, schema section and
    every index entry up front, so record access is bounds-free afterwards.
  - `FileBuilder` — deterministic in-memory writer producing a generation-1
    file; the reference encoding the ports are checked against.
  - `FileWriter` — on-disk writer with `append`, `remove`, `commit`, and
    `compact`. A commit is atomic: appends and removals either all take effect
    or none do, and a crash mid-commit rolls back to the previous generation.
  - **Stable record ids.** Every record carries a monotonic `u64` id, assigned
    by the writer, never reused, and preserved across removal *and* compaction —
    a position is not an identity, since it shifts under both. `append` returns
    the id it assigned. Because ids ascend with the index, `FileView::find_by_id`
    is a binary search over bytes already loaded and `FileView::records_after`
    gives a tailing consumer "everything since my checkpoint" in log time, with
    no secondary index. The `next_record_id` counter lives in the footer so
    removing the highest-id record cannot cause an id to be reissued.
  - Removal is id-addressed: `remove_id`, `remove_ids`, and `retain` for bulk;
    positional `remove` remains but renumbers. `purge_ids` removes **and
    compacts in one pass**, so the path that actually erases data is also the
    convenient one.
  - Schemas are stored **once per file** in a `VRSB` section and records are
    written hash-only, so a file stays self-contained without duplicating the
    schema per record. Records of different schemas may be freely mixed, and an
    old record still resolves into today's reader schema via
    `FileView::resolver_for`.
  - Header **feature bits** split critical from non-critical: an unknown
    *required* bit is refused, an unknown *optional* bit is ignored, so the
    format can grow without stranding readers built today.
- `dump_json_with(schema, bytes)` — render a hash-only message using a schema
  supplied from outside it (a registry, or a file's schema section).
- `hash::crc32` — CRC-32 (IEEE), used by the `.verit` footer to prove a commit
  was not torn by a crash.
- `deploy/mime/` — `file(1)` magic identifying all four artifacts by content
  (`VRTF`, `VRT2` with inline/hash-only, `VRSB`, deprecated `VRTC`), and
  freedesktop MIME types (`application/vnd.veritate` for `*.verit`,
  `text/vnd.veritate.schema` for `*.vsc`).
- **Per-record checksums** — `OPT_RECORD_CRC`, optional-feature bit 0. One
  CRC-32 per record, stored in the space between the schema section and the
  index that a reader without the feature already skips, so it needs no new
  footer field and costs unaware readers nothing. `FileBuilder::with_record_checksums`,
  `FileWriter::create_checksummed`, `FileView::verify_checksums` /
  `record_checksum` / `has_record_checksums`. The footer's CRC only ever proved
  a *commit* was not torn; this closes the gap for files meant to be read years
  later.
- **`FileWriter::open_locked` / `open_or_create_locked`** — an advisory
  `<path>.lock` for the one-writer-many-readers model (spec §7.3), released on
  drop and held across a compaction. Opt-in: the existing constructors are
  unchanged and create no lock file.
- **Directory fsync after compaction** on Unix, so the atomic rename itself
  survives a power loss.
- **`.verit` file benchmarks** — `engine/examples/filebench.rs` and
  [File Format Benchmarks](docs/Benchmarks/VERIT%20-%20File%20Format%20Benchmarks.md):
  open latency, the append/batch-size curve, and where the index rewrite
  overtakes fsync.
- **A shared torn-write procedure** (spec §11.1) that every writer runs against
  its own output, under the same four names in each port's harness.
- **TypeScript and C++ on-disk `.verit` writers** —
  `ports/ts/veritfile_node.ts` and `ports/cpp/veritate_file_io.hpp`: `FileWriter`
  with append, `removeId`/`removeIds`/`retain`, `commit` following the spec's
  fsync ordering, `compact`, and `purgeIds`. Added as **optional second files**
  so each port's core keeps its defining property — `veritate.ts` still runs in
  a browser, `veritate.hpp` is still standard library only. (C++17 has no
  `fsync`, and `flush()` is not a substitute; the guarantee and the platform
  dependency live together rather than weakening the core.) A shared
  `buildCommitTail` / `commit_tail` was extracted in each core so the in-memory
  and incremental writers cannot drift — verified byte-neutral. The two writers
  produce byte-identical files through a full create/append/commit/purge/compact
  cycle, and both harnesses now cover it (46/46).
- **COBOL `.verit` reader** (`ports/cobol/veritdump.cob`) — the sixth and final
  implementation, completing "one file, any language". New `fileinfo` and
  `filerec <i>` modes reuse the port's existing schema decoder and dump
  machinery by pointing `ENV-SCHEMA-P` at a schema from the file's own `VRSB`
  section instead of an inline region. New COBOL: a bitwise CRC-32 over the
  existing `XOR32` helper, the backward footer scan, bundle parsing that
  recomputes every schema id from scratch, and index validation with the
  ascending-id rule. `ports/cobol/conformance.sh` now covers the file corpus
  too — **45/45**. Read-only by design (ADR-0002 §6); the mainframe write path
  is the Cobol Suite's Veritate bridge.
- **TypeScript and C++ `.verit` readers** (`ports/ts/veritate.ts`,
  `ports/cpp/veritate.hpp`) — the fourth and fifth implementations, each with a
  `FileBuilder` that writes a complete file in one shot. Both passed the
  committed corpus 42/42 on the first run, byte-identity rebuilds included, and
  the two produce byte-identical files for the same input. TS stays pure
  `Uint8Array` (browser-safe); C++ reads are `(ptr,len)` views into the image.
  Incremental on-disk mutation is deferred for both per ADR-0002 §6.
- **Go `.verit` reader and writer** (`ports/go/veritfile.go`) — the third
  implementation of the file format. `FileView` (zero-copy sub-slice reads,
  backward footer scan, binary-search `FindByID` / `RecordsAfter`),
  `FileBuilder`, and `FileWriter` (append, `RemoveID` / `RemoveIDs` / `Retain`,
  `Commit` with the spec's fsync ordering, `Compact`, `PurgeIDs`). Proven by
  `ports/go/cmd/files` against the committed corpus — 42/42, byte-identical
  rebuilds included — plus `veritfile_test.go` in `go test`, and wired into
  `deploy/ci/run_all.ps1`. A Go-written file reads identically in Rust and
  Python.
- **Python `.verit` reader and writer** (`ports/python/veritate.py`) — the
  second implementation of the file format, and the first port. `FileView`
  (zero-copy reads over `memoryview`, backward footer scan, binary-search
  `find_by_id` / `records_after`), `FileBuilder`, and `FileWriter` (append,
  `remove_id` / `remove_ids` / `retain`, `commit` with the spec's fsync
  ordering, `compact`, `purge_ids`). Proven by `ports/python/files.py` against
  the committed corpus — 42/42, including byte-identical rebuilds of every
  generation-1 golden file — and wired into `deploy/ci/run_all.ps1`.
- **Bulk scalar list reads** — the read-side peer of the bulk list *writer*
  (ADR-0010), which the format had been missing. `ListReader::copy_f32` /
  `to_vec_f32` (and every other numeric type) take **one** range check and
  budget charge for the whole run, then decode in a loop the optimiser can
  vectorize, instead of dispatching through a `Ref` per element.
  `as_u8_slice()` borrows a `list<u8>` outright — the one element type with no
  endianness or alignment to satisfy. Widening still works: a `list<u16>` read
  by a schema that widened to `u32` falls back to the per-element path.
- **`FileView::resolvers`** — resolve every schema a file uses **once**, then
  ask the returned `Resolvers` per record. `resolver_for` builds a resolver on
  every call, so using it in a loop turned a per-schema-pair cost into a
  per-record one; that is now documented on the method and this is the shape to
  reach for. Records whose schema does not resolve into the reader are reported
  as incompatible rather than failing the whole call, so a reader can walk a
  mixed-schema file and skip what is not for it.
- **`FileReader`** — a `.verit` file read into memory, owning its bytes.
  `FileView` borrows its image and so cannot live beside the buffer it points
  into; every caller was writing the same wrapper.
- **`Value::Scalars`** (with `Value::f32_list` / `f64_list`) — a list of scalars
  in native form, so building a 1,536-float vector no longer allocates 1,536
  `Value` enums first. Encodes **byte-identically** to the equivalent
  `Value::List`, asserted per element type, so it is purely a cost choice.
- **`verit` CLI file commands.** `ls` (generation, record ids, schemas, and a
  live/format/dead space breakdown that names the remedy when compaction is
  actually worth it), `dump` (JSON Lines, `--record N` / `--id N`), `verify`,
  `pack`, `unpack`, and `compact`. `dump`, `id`, and `verify` accept a `.verit`
  file *or* a bare message and dispatch on **magic**, not filename — the same
  discipline the format follows. A `.vertc` container is refused with an
  explanation rather than a bad-magic error.
  - `verify` reports a rolled-back commit **loudly**: recovery from a torn write
    is silent in the format by design, so the tool is what tells an operator it
    happened.
  - `compact` states that it erases previously removed records, and that
    backups taken beforehand are not covered.
- **The `.verit` conformance corpus** at `engine/tests/files/` — the frozen
  contract every port's reader is written against: `good/` (8 files, from the
  empty file to a compacted one with id gaps), `torn/` (8 commits truncated at
  each region, which must roll back to the previous generation), and `bad/`
  (20 files, one per rejection rule). Generated by
  `cargo run -p verit --example files -- emit engine/tests/files`, deterministic
  so it reviews as a diff, and checked on every `cargo test` by
  `engine/tests/golden_files.rs`.
- A `file` fuzz target (including the id invariants a binary search depends on),
  and a torn-write test harness that truncates a committed
  file at **every** byte offset of the final commit and asserts the previous
  generation still opens and reads correctly.

### Changed
- **`FileBuilder` uses one verb: `append`.** `add` / `add_message` /
  `add_self_describing` / `add_message_with_id` are now `append*`, matching
  `FileWriter`. Same concept, one name.
- **The `.verit` extension now names the binary data file.** The text schema IDL
  that `verit build` compiles moves to **`.vsc`** (echoing the `VSC1`
  canonical-schema magic). One extension cannot name both a text source file and
  a binary data file — see
  [ADR-0002 §10](docs/decisions/ADR-0002%20-%20The%20verit%20File%20Format.md).
  The IDL parser is unchanged and the CLI never validated the extension, so an
  existing `.verit` schema file still compiles; rename at your convenience.
  `engine/examples/order.verit` is now `engine/examples/order.vsc`.

### Fixed
- **COBOL port: three conformance gaps**, found by a five-way differential audit
  over 314 mutated files and fixed before publication. None were introduced by
  the `.verit` work; two predate it.
  - The message envelope was never validated. Wire Specification §1.1/§1.3
    require rejecting a bad magic, an unimplemented version digit, an undefined
    flag bit, and a nonzero reserved field; the port checked none of them.
  - **No bounds checking on the value arena at all.** `MSG-LEN` appeared in no
    read path, so a forged heap offset read zero-fill and rendered wrong data
    instead of raising a typed error (Wire Specification §5). Every primitive
    read now passes through a bounds guard, and string/bytes extents are proven
    before their byte loops. Memory safety was never at risk — a COBOL fixed
    buffer — but the typed-error guarantee was not being kept.
  - The `.verit` reader bounded its defaults decode with the *record's* envelope
    length, which is `0` for a hash-only record, so it skipped every schema's
    defaults section — and then failed the schema-id check, because the id was
    recomputed from a schema missing them. It could not read any file whose
    schema carried defaults.
- **Corpus gap:** `good/defaults.verit` added — a schema with custom scalar
  defaults, whose records omit the defaulted fields. Nothing else in the corpus
  exercised the defaults path through a file's schema section, which is what let
  the COBOL bug above go unnoticed.
- **`deploy/ci/run_all.ps1` now runs on Linux and macOS.** It built every path
  with Windows `\` separators and hardcoded `.exe` suffixes, so the
  five-language interop proof had only ever run on Windows — and would have
  failed on its first CI run, since the workflow targets `ubuntu-latest`. Paths
  now use `/` (which Windows accepts) and the executable suffix is derived from
  `$IsWindows`. Verified: five unit suites, the full 5×5 interop matrix, and the
  byte-identity check across all eight golden cases, green on Linux.

### Deprecated
- `Container` / `ContainerWriter` (the `.vertc` container) are superseded by the
  `.verit` file and will be **removed in 0.3.0**. A `.vertc` image carries no
  schema section, so it cannot be read without an out-of-band registry — the one
  property a file format exists to provide. Migrate to `FileBuilder` (in memory)
  or `FileWriter` (on disk).

### Note on deletion
- Removing a record from a `.verit` file **unlinks it; it does not erase it**.
  The bytes stay in the file, recoverable with a hex editor, until `compact()`
  rewrites it. A `.verit` file is not a safe place to delete personal or
  regulated data by removal alone.

## [0.1.0] — Alpha

Initial release. The wire format and its safety guarantees are stable and proven;
the public API may still evolve before 1.0 (see
[ADR-0001](docs/decisions/ADR-0001%20-%20Foundational%20Decisions.md)).

### Format
- Wire format **`VRT2`**: zero-copy, self-describing, and schema-evolvable at once
  — a 32-byte envelope carrying a 128-bit content-hash schema id, an optional
  inline canonical (`VSC1`) schema, and absolute-offset payload arena.
- Type system: `bool`, `u8..u64`, `i8..i64`, `f32`/`f64`, `string`, `bytes`,
  open `enum`, nested `struct` (sparse / dense / packed layouts), `list`, `map`,
  `union`, and custom scalar field defaults.
- Schema evolution resolved **once per (writer, reader) schema pair** into a
  cached access plan; every read is then a bounds-checked indexed load.

### Implementations
- **Six** independent implementations proven byte-identical against committed
  golden vectors: Rust (`verit`), and ports in Python, C++, Go, TypeScript, and
  a GnuCOBOL reader **and** writer for mainframe integration.

### Safety
- No `unsafe` in the Rust library (compiler-enforced with `#![forbid(unsafe_code)]`),
  zero runtime dependencies, bounds/depth/resolution limits so hostile input
  yields typed errors (never a crash), and an opt-in amplification-DoS traversal
  budget. Fuzzed.
- Schema decode is strictly canonical: a decoded schema must re-encode to
  exactly its input bytes, so one schema id corresponds to exactly one byte
  string. Non-canonical encodings — e.g. a `bool` default byte other than
  `0`/`1`, or defaults-section entries out of order or duplicated — are rejected
  rather than accepted as a second encoding of the same id. Enforced identically
  in all six implementations (the GnuCOBOL reader verifies the envelope id
  against the id re-derived from its inline schema).

### Tooling
- The `verit` CLI (`dump` / `id` / `verify` / `gen` / `build`), the `.verit`
  schema IDL, `#[derive(Verit)]`, a content-addressed schema registry +
  distribution bundle, and the `.vertc` mmap container.

### License
- Apache-2.0.

[Unreleased]: https://github.com/exavianlabs/veritate/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/exavianlabs/veritate/releases/tag/v0.1.0
