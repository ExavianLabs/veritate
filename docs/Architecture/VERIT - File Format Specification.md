# Exavian Veritate: File Format Specification

**Author:** Exavian Labs Team  
**Date:** 2026-08-19  
**Status:** Official  
**Scope:** Exavian Veritate — normative `.verit` file format

---
---


**Version: 1 (`VRTF`). Status: stable prototype.**

This is the normative specification of the **`.verit` file**: the at-rest
container an independent implementation is written against. It defines the byte
layout, the commit and recovery protocol, the mutation semantics, and what a
conforming reader and writer MUST do.

A `.verit` file holds an ordered sequence of Veritate **messages** together with
the schemas needed to interpret them. It is **self-contained** — a `.verit` file
plus nothing else is fully readable — **`mmap`-able and read in place**, and
**appendable and crash-safe** without a journal.

The message format itself is defined by
[VERIT - Wire Specification.md](VERIT%20-%20Wire%20Specification.md); this document
governs only the file around them. Where the two disagree about a message's
bytes, the wire specification wins. The reasoning behind the design is
[ADR-0002](../decisions/ADR-0002%20-%20The%20verit%20File%20Format.md).

All multi-byte integers are **little-endian**. All offsets are absolute byte
positions from the start of the file, as unsigned 64-bit values.

---

## 1. Design constraints

Three properties the layout exists to serve. An implementation choice that
violates one of these is a bug even if it round-trips.

1. **Self-contained.** Every schema referenced by a live record is stored in the
   file. No registry, sidecar, or network lookup is ever required to read one.
2. **Zero-copy.** A record's bytes are handed to the message decoder as a
   sub-slice of the mapped file, with no copy and no allocation. Every record
   starts on an 8-byte boundary so a message's own 8-aligned loads stay aligned
   once the file is mapped (a memory map begins on a page boundary, itself a
   multiple of 8).
3. **Committed bytes are immutable.** No byte below a committed footer is ever
   rewritten. This is what makes crash safety and lock-free concurrent reads fall
   out of the layout rather than out of a protocol.
4. **Records have stable identity.** Every record carries a monotonic `u64`
   **record id** that is never reused and survives removal and compaction. A
   position is not an identity — it shifts under both — so anything that
   remembers a record across commits must remember its id.

---

## 2. File layout

```text
┌─ header (32 B, offset 0, written once at creation) ─────────────────────┐
│ "VRTF" magic · version · feature bits                                   │
├─ generation 1 ──────────────────────────────────────────────────────────┤
│   records          message bytes, each 8-byte aligned                   │
│   schema section   VRSB bundle: every schema the index references       │
│   index            record_count × 40 B entries                          │
│   footer           64 B, commits everything above it                    │
├─ generation 2 (an append or a removal) ─────────────────────────────────┤
│   new records      appended after generation 1's footer                 │
│   schema section   rewritten in full                                    │
│   index            rewritten in full                                    │
│   footer           64 B, now the authoritative state                    │
├─ … ─────────────────────────────────────────────────────────────────────┤
└─ EOF (the last valid footer ends exactly here) ─────────────────────────┘
```

Generation 1's schema section, index, and footer become **dead bytes** once
generation 2 commits. They are never read again and are reclaimed by compaction
(§8). Its *records* remain live — later generations' indexes point straight at
them, which is why an append does not rewrite record data.

Every region begins at an 8-byte-aligned offset, so a valid file's length is
always a multiple of 8.

---

## 3. Header

32 bytes at offset 0. Written when the file is created and **never modified**
thereafter.

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 4 | magic | ASCII `VRTF` (`56 52 54 46`) |
| 4 | 1 | version | `1` |
| 5 | 1 | reserved | `0` |
| 6 | 2 | reserved | `0` |
| 8 | 4 | `required_features` | bitmask, `0` in this version |
| 12 | 4 | `optional_features` | bitmask, `0` in this version |
| 16 | 8 | reserved | `0` |
| 24 | 8 | reserved | `0` |

A conforming reader MUST:

- **Reject** a file whose bytes 0..4 are not `VRTF` → *bad magic*. In particular
  a `VRTC` container from 0.1.0 is refused here, structurally, before any offset
  is read.
- **Reject** a version byte it does not implement → *unsupported version*,
  reported distinctly from bad magic.
- **Reject** a file with any bit set in `required_features` that it does not
  implement → *unsupported feature*, naming the bit.
- **Ignore** bits it does not recognise in `optional_features`.
- **Reject** a nonzero reserved field.

### 3.1 Feature bits

`required_features` describes capabilities without which the file **cannot be
correctly read** (a compression scheme applied to records, a wider index entry).
`optional_features` describes capabilities a reader may ignore and still read
every record correctly (advisory per-record checksums, a hint that the file is
sorted).

This split is the format's growth mechanism. The version byte moves only for a
redesign that invalidates the layout itself.

No `required_features` bits are defined in version 1; that mask MUST be written
as `0`. One `optional_features` bit is defined:

| Bit | Name | Meaning |
| :-- | :-- | :-- |
| 0 | `OPT_RECORD_CRC` | The file carries a CRC-32 per record (§5.1) |

A reader that does not implement a given optional bit ignores it and still reads
every record correctly. A reader that *does* implement it MUST validate whatever
the bit implies — an optional feature is ignorable by readers without it, not
unchecked by readers with it.

---

## 4. Records

The record region holds Veritate messages, laid out back to back, each starting
at an 8-byte-aligned offset. Padding between records MUST be zero bytes.

Records SHOULD be encoded **hash-only** (no inline schema): the file's schema
section already carries every schema, so an inline copy per record is pure
duplication. Records with an inline schema are legal and readers MUST accept
them; the §5 requirement applies regardless.

Records are not required to share a schema. A single file may freely mix schemas
and schema versions — that is the normal state of a file that has been appended
to across a deployment's lifetime.

A record's own bytes are opaque to this specification. A reader hands the slice
to the message decoder, which validates it per the wire specification.

---

## 5. Schema section

The schema section is a **`VRSB` schema bundle**, byte-for-byte as defined by the
distribution-bundle format: magic `VRSB`, version `1`, a `u32` count, then each
schema as a `u32` length followed by its canonical `VSC1` bytes, entries ordered
ascending by schema id.

It begins at `schema_offset` (8-aligned) and is `schema_len` bytes long.

**Normative requirement.** The schema section MUST contain a schema for **every
distinct `schema_id` appearing in the index**. This is the rule that makes the
file self-contained, and a conforming reader MUST reject a file that violates it
→ *missing schema*.

Because a schema id is the content hash of its canonical bytes, the section is
content-addressed: a reader recomputes each id on load, so a tampered or
mismatched schema is rejected rather than trusted, and duplicate schemas cannot
occur. The section is rewritten in full on every commit and therefore contains
exactly the live set — a schema whose last record was removed drops out.

### 5.1 Per-record checksums (`OPT_RECORD_CRC`)

When `optional_features` bit 0 is set, the **4 × `record_count` bytes ending
exactly at `index_offset`** hold one CRC-32 per record, in index order, using
the same polynomial and convention as the footer (§7).

The array sits between the schema section and the index — space a reader without
the feature already skips, which is what makes the feature genuinely optional
rather than a layout change in disguise. No new footer field is needed: the
array's position is derivable from `index_offset` and `record_count`.

A file setting this bit MUST leave room for the array:
`schema_offset + schema_len ≤ index_offset − 4 × record_count`. A reader that
implements the bit MUST reject a file that does not.

**Why it exists.** The footer's CRC proves a *commit* was not torn. It says
nothing about the record bytes, which can rot on disk or be altered years later
without disturbing any structure. For a file written to be read a decade from
now — the case §1 exists to serve — that is the difference between detecting
corruption and trusting it. The cost is four bytes per record, and a reader
without the feature is unaffected.

Verification is a reader's choice, not an obligation: a file with no checksums
is not faulty, and `verify` returning "none present" is not an error.

---

## 6. Index

The index begins at `index_offset` (8-aligned) and holds `record_count` entries
of **40 bytes** each, in record order. Record `i` is the `i`-th entry.

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | `id` — the record's identity (§6.1) |
| 8 | 8 | `offset` — absolute position of the record's first byte |
| 16 | 8 | `length` — the record's length in bytes, unpadded |
| 24 | 16 | `schema_id` — the record's 128-bit schema id |

The index is the file's **only** statement of what the file contains. Record
order is index order.

`schema_id` duplicates the id inside the record's own header. It is carried here
so a reader can select a resolver, filter by type, or plan work from the index
alone — without paging in record bytes, which for a large mapped file is the
difference between touching one contiguous region and touching the whole file. A
writer MUST keep the two consistent; a reader MAY verify them and MUST reject a
mismatch if it does → *schema id mismatch*.

A conforming reader MUST validate, for every entry, before serving any record:

- `offset` is 8-aligned.
- `offset >= 32` (a record cannot overlap the header).
- `offset + length` does not overflow and does not exceed `schema_offset`.
- `id` is nonzero, and **strictly greater** than the previous entry's `id`.

Validating the whole index once on open is what makes every later record access
bounds-free. Entries MAY point at overlapping or identical byte ranges: two
records sharing bytes is legal and is how a cheap duplicate is expressed. Their
**ids** must still differ, because an id identifies a record, not its content.

### 6.1 Record ids

A record id is a `u64` assigned by the writer from a per-file counter
(`next_record_id`, §7). Ids start at **1**; `0` is reserved to mean "no record"
and MUST NOT appear in an index.

The rules a writer MUST obey:

- **Monotonic.** Each appended record takes the current `next_record_id`, which
  is then incremented.
- **Never reused.** Once issued, an id is retired permanently — including when
  its record is removed, and including across a compaction (§8.3).
- **Preserved.** Removal and compaction MUST NOT change any surviving record's
  id.

Two consequences follow, and both are load-bearing:

**The index is always sorted by id.** Appends are monotonic and neither removal
nor compaction reorders, so ids ascend with position. A reader MAY therefore
locate a record by id with a **binary search over the index**, and answer "every
record after id *N*" — a tailing consumer resuming from a checkpoint — in
logarithmic time, with no secondary structure and nothing but index bytes
touched. This is the reason the strictly-ascending rule above is a hard
validation and not a convention: a file that got past `open` with an unsorted
index would make a binary search return the *wrong record* rather than fail.

**A position is not a reference.** Record `i` after a removal is a different
record than record `i` before it. A consumer that checkpoints a position and
then reads it back after a compaction silently reads the wrong data — no error,
no corruption, just a wrong answer. Implementations SHOULD make the id-addressed
operation the ergonomic one and the position-addressed operation the explicit
one.

## 7. Footer and the commit protocol

The footer is **64 bytes** — one cache line — 8-aligned, and occupies the last
64 bytes of the committed file. It is the only structure that makes a state
authoritative.

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | `generation` — monotonic, starts at 1, `+1` per commit |
| 8 | 8 | `index_offset` |
| 16 | 8 | `schema_offset` |
| 24 | 4 | `schema_len` |
| 28 | 4 | `record_count` |
| 32 | 8 | `file_len` — MUST equal this footer's own offset + 64 |
| 40 | 8 | `next_record_id` — the id the next appended record will take |
| 48 | 8 | reserved — MUST be zero |
| 56 | 4 | `crc32` — CRC-32 (IEEE, reflected, poly `0xEDB88320`) over bytes 0..56 |
| 60 | 4 | trailing magic — ASCII `VRTF` |

`next_record_id` is **persisted rather than derived**. Deriving it as
`max(id) + 1` would let an id be handed out twice: remove the highest-id record,
and the next append reuses its id, so a consumer holding that id as a checkpoint
silently binds to a different record. A conforming reader MUST reject a file
whose `next_record_id` does not exceed every id in the index.

The reserved eight bytes exist so the next footer field does not require a
version bump — the footer's width is fixed per version, so growing it later is
otherwise a breaking change.

`file_len` is self-referential by design: a footer states where it itself ends.
Together with the trailing magic, the CRC, and 8-alignment, this is what lets a
footer be *found* rather than pointed at, which is the whole basis of recovery.

The The `crc32` covers the footer only. It proves the **commit** is intact — that the
footer was not torn by a crash — and is not a checksum of the file's data. Record
integrity is out of scope for version 1 and is a candidate `optional_features`
bit.

### 7.1 Committing

A writer performs a commit — an append of any number of records, any number of
removals, or both — as a single sequence:

1. **Truncate** the file to the current footer's `file_len`, discarding any
   uncommitted tail left by an earlier crash.
2. **Append new record bytes**, padding to 8-byte alignment before each.
   Each new record takes the current `next_record_id`, which is then
   incremented; the new footer carries the resulting counter.
3. **Append the schema section** in full, 8-aligned, covering every schema id in
   the new index.
4. **Append the index** in full, 8-aligned.
5. **Flush and synchronise** the file so every byte written in 2–4 is durable.
6. **Append the footer**, with `generation` one greater than the previous.
7. **Flush and synchronise** again.

Step 5 is load-bearing and MUST NOT be skipped: it is what guarantees that if the
footer is durable then everything it points at is durable too. Without it a
reordered write can produce a valid footer over records that never reached disk —
the one way this design can corrupt a file.

A commit is **atomic**. Until step 6 completes, the previous footer is the
authoritative state and the file reads exactly as it did before. There is no
partially applied commit, which makes one footer write the format's unit of
transaction: a batch of appends and removals either all take effect or none do.

### 7.2 Opening and recovery

To open a file, a reader:

1. Reads the last 64 bytes and checks the trailing magic, the CRC, and that
   `file_len` equals the file's length. If all hold, that footer is
   authoritative — the common case, and O(1).
2. Otherwise the tail is a partial commit or trailing garbage. **Scan backward**
   from the end over 8-aligned offsets `p`, treating `p` as a candidate footer
   and accepting it when *all* of: the trailing magic at `p + 60` is `VRTF`, the
   CRC over `p..p+56` matches, the reserved field at `p + 48` is zero, and
   `file_len == p + 64`. The first candidate found is the authoritative footer.
3. If no candidate is found before the header, the file is unrecoverable →
   *no valid footer*.

The `file_len == p + 64` check pins a footer to its own position, so `VRTF` bytes
occurring inside record data cannot be mistaken for one; combined with the CRC
and the alignment requirement, a false positive is not a practical concern.

A reader MUST treat `file_len` — not the file's physical size — as the extent of
the file. Bytes beyond it are uncommitted debris and MUST be ignored. A writer
MUST truncate them away before its next commit (§7.1 step 1).

Recovery is O(bytes scanned) and runs only after an unclean shutdown.

### 7.3 Concurrency

The model is **one writer, many readers**, and it needs no lock.

A reader that has resolved a footer holds a stable snapshot: every byte that
footer references is below it, and committed bytes are never rewritten. A
concurrent writer only appends beyond `file_len` and installs a new footer, which
that reader does not consult. A reader sees a newer generation by re-running §7.2.

Multiple concurrent writers to the same file are **not** supported and produce an
undefined result. Mutual exclusion between writers is the caller's
responsibility; this format does not specify a locking scheme.

---

## 8. Mutation semantics

### 8.1 Append

Appending writes the new record's bytes after the last committed byte and adds an
index entry carrying the next record id. Existing records are not moved or
rewritten, so their offsets, their ids, and every reader's view of them are
unaffected.

A writer SHOULD return the assigned id to the caller at the moment the record is
staged, so a producer can record it before the commit lands.

### 8.2 Removal unlinks; it does not erase

Removing a record omits its entry from the next index. Surviving records keep
their ids, and the removed id is retired — never reissued. **The record's bytes
remain in the file.**

This is normative and it has a consequence callers MUST be told: a removed record
is still fully recoverable from the file's raw bytes until a compaction rewrites
it. A `.verit` file is not a safe place to "delete" personal, regulated, or
secret data by removal alone. Callers with an erasure requirement MUST compact
(§8.3) and MUST account for the fact that the pre-compaction file may still exist
in backups, snapshots, or unallocated disk blocks.

An implementation's `remove` API MUST carry this caveat in its documentation,
and SHOULD offer a batched remove-and-compact operation so the erasing path is
also the convenient one. Batching matters: compaction rewrites the whole file, so
compacting per removal is `O(file)` each time.

Removal SHOULD be addressed **by id**. A position-addressed removal renumbers
every record after it, which makes a loop over positions an off-by-one waiting to
happen; implementations SHOULD also offer a predicate-based bulk removal.

### 8.3 Compaction

Compaction rewrites the file into a fresh one containing only live records, in
index order, at generation 1: dead index and schema regions from superseded
generations disappear, and unreferenced record bytes are dropped.

Compaction is the only operation that reclaims space, and the only one that
erases removed data. It MUST be performed **out of place** — write a new file,
synchronise it, then atomically replace the original — so that a crash during
compaction leaves the original file intact and readable.

**Record ids MUST be preserved across compaction**, and the file's
`next_record_id` counter MUST be carried over — so an id belonging to a record
that was removed before compacting is never reissued. Positions are *not*
preserved: an index position is a position, not an identity. A consumer that
checkpointed an id is still correct after a compaction; one that checkpointed a
position is silently wrong.

---

## 9. Limits

| Quantity | Limit | Cause |
|---|---|---|
| Records per file | 2³² − 1 | `record_count` is `u32` |
| File size | 2⁶⁴ − 1 bytes | offsets are `u64` |
| Single record size | 4 GiB | the message format's `u32` offsets |
| Schema section size | 4 GiB | `schema_len` is `u32` |
| Generations | 2⁶⁴ − 1 | `generation` is `u64` |
| Record ids issued over a file's lifetime | 2⁶⁴ − 1 | `next_record_id` is `u64` |

An empty file is valid and canonical: header, an empty `VRSB` section, an empty
index, and a footer with `record_count = 0` and `next_record_id = 1` at
generation 1.

### 9.1 What this format is not

One file. Retention — "drop the oldest million records" — costs a full
compaction, and no layout inside a single file avoids that: the live records
must be rewritten somewhere. The answer is **segmented files**: many `.verit`
files under a naming convention, with whole segments dropped as they age out.
That belongs in a layer above this format and is deliberately out of scope, in
the same way a log-shipping protocol is.

Likewise there is no secondary index: lookup is by position, by record id
(§6.1), or by filtering the index on `schema_id`. Indexing by an arbitrary key
inside a record would make `.verit` a store rather than a file, and is left to a
future `optional_features` bit if a concrete need appears.

---

## 10. What "safe" means here

The file format inherits the wire specification's threat model (§5 there):
**untrusted bytes are the input**. A conforming reader, given an arbitrary or
hostile file, MUST fail with a typed error and MUST NOT crash, allocate
unboundedly, read out of bounds, or loop forever.

Specifically, a reader MUST:

- Validate the header, footer, and **every** index entry before serving any
  record, so record access is bounds-free afterwards.
- Validate the id invariants of §6.1 — nonzero, strictly ascending, all below
  `next_record_id`. A file that got past validation with an unsorted index would
  make a binary search return the wrong record rather than fail, which is a
  silent-wrong-answer bug rather than a refusal.
- Reject an index whose declared size does not fit between `index_offset` and
  the footer.
- Not allocate based on a declared count before that count is proven to fit in
  the file. `record_count` is attacker-controlled; a file claiming four billion
  records must be refused on arithmetic, not on an out-of-memory kill.
- Bound the §7.2 backward scan by the file's length and terminate at the header.
- Apply the message format's own validation — depth limits, UTF-8, the traversal
  budget — to each record's bytes. The file layer adds no trust.

Validation is eager for the file's own structures (they are small and bounded)
and lazy per-access within a record, exactly as the wire format specifies.

---

## 11. Conformance

The corpus is committed at [`engine/tests/files/`](../../engine/tests/files/) —
`good/`, `torn/`, and `bad/`, each with a `manifest.tsv` stating what a reader
must report. It is generated from `FileBuilder`, whose output is deterministic
precisely so the corpus is reviewable as a diff, and regenerated with
`cargo run -p verit --example files -- emit engine/tests/files`. See that
directory's README for what each case pins.

A conforming **reader** MUST:

1. Open every file in `good/` and report the expected record count, generation,
   `next_record_id`, and per-record ids and schema ids.
2. Decode every record to the expected JSON dump, using only the file's own
   schema section — no registry, no externally supplied schema.
3. Recover the previous generation from every file in `torn/` — each a commit
   truncated mid-write — per §7.2, and decode its surviving records.
4. Reject every file in `bad/` with a typed error, and satisfy §10 against
   arbitrary input (each implementation ships a fuzz harness).
5. Resolve a record by id, and enumerate every record after a given id, on a
   file whose ids have gaps left by removals.

A conforming **writer** MUST additionally:

6. Reproduce a golden file byte-for-byte when given the same records in the same
   order at generation 1.
7. Follow the §7.1 ordering, including the step 5 synchronisation.
8. Preserve record ids and the `next_record_id` counter across a compaction.
9. Pass the **torn-write procedure** below, against its *own* output.

### 11.1 The torn-write procedure

Crash safety is the format's headline claim and the easiest thing to get subtly
wrong, so every writer proves it against bytes it produced itself. Inheriting
the claim from another implementation is not sufficient: the guarantee lives in
one writer's ordering of writes and flushes, and each writer has its own.

The procedure is four steps, run in this order on a fresh file:

1. **Append and commit.** Create a file, append five records, commit. Assert the
   generation is 2 (creation committed generation 1) and five records are live.
2. **Removal unlinks, it does not erase.** Remove the first and last ids, commit.
   Assert the live count and the surviving ids — *not* that the bytes are gone
   (§8.2).
3. **Compaction preserves identity.** Compact. Assert the generation resets to 1,
   the surviving ids are unchanged, and `next_record_id` still exceeds the
   *removed* highest id — proving a purged id is never reissued.
4. **A torn commit rolls back.** On a second file: commit two records and keep a
   copy of the image. Append eight more and commit. Then, for **every** byte
   offset from the end of the first image to the end of the second, truncate
   there and open the result. Each truncation MUST open at generation 2 with two
   records — never fail, and never report the interrupted generation.

Step 4 is the one that matters. A writer that flushes in the wrong order passes
steps 1–3 and fails only here, and only at some offsets — which is why it sweeps
every byte rather than sampling.

Reference implementations: `writer/append`, `writer/remove`, `writer/compact`,
and `writer/torn-commit` in each port's file harness, and
`a_commit_torn_at_any_byte_rolls_back_to_the_previous_generation` in
`engine/tests/file.rs`.

Readers are required of every implementation. Writers land per-implementation and
are declared in each port's README; see
[ADR-0002 §6](../decisions/ADR-0002%20-%20The%20verit%20File%20Format.md).
