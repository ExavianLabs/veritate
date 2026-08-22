# ADR-0002: The `.verit` file format

**Status:** Accepted · **Milestone:** Beta (0.2) · **Date:** 2026-08-19
**Deciders:** Exavian Labs Team

> Veritate has a wire format but no file format. A message on a socket is fully
> specified; a message *at rest* is a naked blob with a filename convention. This
> record defines `.verit` — one file holding many messages, self-contained,
> appendable, deletable, and readable by every port. It supersedes the `.vertc`
> container shipped in 0.1.0.

---

## 1. One file format, holding N ≥ 1 messages

**Decision.** `.verit` is **the** Veritate file: a single self-contained file
holding an ordered sequence of messages, their schemas, and an index. The
one-message document is the degenerate `N = 1` case, not a separate format.

**Why.** The value proposition is a sentence: *hand someone one `.verit` file and
any Veritate implementation can read it, with nothing else.* Two file formats —
one for documents, one for collections — dilutes that sentence and doubles the
port surface. A file that happens to contain one record loses nothing by being
described as a collection of one, and the single format means every tool
(`verit cat`, `verit verify`, a future viewer) works everywhere.

This is deliberately *not* "JSON for Veritate". JSON's win is being
human-writable, which a zero-copy binary format cannot and should not contest.
The role `.verit` targets is SQLite's and Parquet's: the durable at-rest file
that survives schema drift and outlives the program that wrote it.

## 2. `.verit` supersedes `.vertc`

**Decision.** The `VRTC` container of 0.1.0 is **superseded**. `container.rs` is
deprecated in 0.2.0 and removed in 0.3.0; `VRTF` is a new magic, not a `VRTC`
version bump.

**Why.** `.vertc` is a record array — a header, records, an offset index — with
no schema section, so a `.vertc` file is not interpretable without an
out-of-band registry. That is the one property a file format exists to provide.
Rather than grow it to v2 and leave two overlapping artifacts in the API, it is
absorbed. A distinct magic (not `VRTC` v2) means a stray 0.1.0 container is
rejected structurally with a clear error instead of being partially misread.
The cost of this is zero: the format is alpha and has no production users.

## 3. Mutation is append-only with a committing footer, not page mutation

**Decision.** A `.verit` file is modified by **appending** a new region and a new
**footer** at EOF. The footer is fixed-width, CRC'd, self-locating, and carries a
monotonic generation. The last valid footer is the file's authoritative state.
There is no journal, no WAL, no free-list allocator, and no in-place mutation of
committed bytes.

**Why.** "Like SQLite" bundles two things with wildly different costs. Holding
many records in one file is easy. *Mutating pages in place with crash safety* is
where SQLite's real complexity lives — B-trees, freelists, fsync ordering, torn
write recovery — and Veritate would need it correct in **six** implementations.
The existing correctness proof is byte-identity on immutable output; a durability
bug in a mutating writer does not fail a byte diff, it corrupts a user's file
silently months later. That is a risk class this project has not signed up for.

The footer discipline buys most of the benefit for a fraction of the cost:

- **Crash safety without a journal.** A footer becomes authoritative only when
  fully written and its CRC verifies. A crash mid-append leaves the previous
  footer intact and valid, so the file reads exactly as it did before the append.
  Partial writes are invisible because nothing committed them.
- **Snapshot reads with no locking.** A reader that has resolved a footer holds a
  consistent view even while a writer appends — committed bytes are never
  rewritten. Single writer, many concurrent readers, no lock protocol.
- **Readers stay trivial to port.** Seek to EOF, validate a 48-byte footer, read
  an index, slice. Fully zero-copy and `mmap`-able, and implementable in COBOL.
- **Atomic batches for free.** One footer write commits an arbitrary number of
  appends and removals, so a commit *is* a transaction.

The cost, accepted knowingly: each commit rewrites the index and orphans the
previous one, so a commit is `O(record count)` and dead bytes accumulate.
Callers batch appends and run compaction. If append rates ever make that hurt,
the footer has room to point at a chain of index segments — an upgrade the
format is shaped for but does not pay for today.

## 4. Delete unlinks; it does not erase

**Decision.** Removing a record omits it from the next index. The record's bytes
remain in the file until compaction rewrites it. This is stated normatively in
the specification, not left as an implementation detail.

**Why.** True in-place erasure requires a space allocator and a free list — the
machinery §3 declines. Unlinking is the honest 90% answer, but it has a security
consequence a caller must not learn by surprise: a "deleted" record is still
recoverable from the file with a hex editor until `compact` runs. Any caller
storing personal or regulated data needs that in writing, so it is a normative
line in the spec and a documented caveat on the `remove` API.

## 5. Schemas are stored once per file; records are hash-only

**Decision.** A `.verit` file carries a **schema section** — a `VRSB` bundle —
that MUST contain the schema for every schema id in the current index. Records
are written hash-only. Files may mix records of different schemas freely.

**Why.** This is what makes the file both self-contained *and* viable at scale.
The alternative — inline-schema on every record, the only self-contained option
0.1.0 offered — duplicates the full canonical schema per record, which is
unusable past a handful. Storing each schema once and letting records carry only
their 128-bit id keeps the file interpretable from its own bytes while making
per-record overhead constant. Because the id is a content hash, the section is
content-addressed and deduplicating by construction, and a file that has evolved
through three schema versions simply carries all three — which is exactly what
lets an old record still resolve into today's reader type.

## 6. Readers in every port; writers staged

**Decision.** All six implementations MUST ship a `.verit` **reader** to be
conformant. **Writers** land incrementally — Rust first, then Go and Python, with
C++, TypeScript, and COBOL read-only until there is demand.

**Why.** The promise being made is about reading: one file, any language. A
reader is ~100 lines and structurally hard to get dangerously wrong, since it
validates and slices. A crash-safe writer needs correct append, truncate, and
fsync ordering, and is the component where a bug destroys data rather than
merely refusing it. Requiring six correct writers before anything ships would
gate the whole feature on its riskiest, least-demanded part. Staging them keeps
the guarantee that matters intact and lets each writer land with its own proof.

## 7. Feature bits, not a version wall

**Decision.** The header carries a **required** and an **optional** feature
bitmask. A reader rejects a file using an unknown *required* bit and ignores
unknown *optional* bits. The version byte moves only for a redesign.

**Why.** `Container::parse` in 0.1.0 hard-rejects any version byte it does not
equal, so the first additive change would strand every already-built binary. The
critical/non-critical split (PNG's chunk trick) lets the format grow — per-record
checksums, compression, index segments — while old readers keep reading files
that do not use the new capability, and still refuse, loudly and structurally,
the ones that do. Adopting this now, while the format has no production users,
costs nothing; adopting it after it does is impossible.

## 8. Records have stable ids; a position is not an identity

**Decision.** Every record carries a monotonic `u64` **record id**, assigned by
the writer, never reused, preserved across removal and compaction. The
`next_record_id` counter is persisted in the footer. Id-addressed operations are
the ergonomic ones; position-addressed operations remain available and explicit.

**Why.** Without this, a record's identity is its index position — and positions
shift under both removal and compaction. The failure that produces is the worst
kind: a consumer checkpoints "processed through record 7", the writer compacts,
record 7 becomes a *different* record, and nothing errors. No corruption, no
refusal, just a wrong answer discovered much later. That is a data-integrity bug
in user code that the format handed them.

The workloads decide it. An append-only event store with tailing consumers
(`eventstore.rs` is already this shape) and an edge device tracking "which
records have I synced" both need an identity that outlives compaction; an
immutable archive does not care either way. The format should not be unusable
for its most obvious mutating workload to save 8 bytes per index entry.

Two things then fall out for free, which is what makes this cheap rather than a
feature:

- **The index is always sorted by id** — appends are monotonic, and neither
  removal nor compaction reorders. So lookup-by-id is a binary search over index
  bytes already loaded, and "everything since my checkpoint" is the same search.
  No secondary structure, no new region, nothing paged in.
- **`next_record_id` in the footer** costs one field and closes the reuse hole
  that deriving it as `max(id) + 1` would leave open when the highest-id record
  is removed.

Because the index entry had to grow anyway (32 → 40 bytes), the footer was taken
to a round **64 bytes** — one cache line — with eight reserved bytes, so the next
footer field does not force a version bump.

**Cost, accepted.** The index is 25% larger and is rewritten on every commit, so
append cost rises by the same fraction.

**Why now.** `.verit` has no files in the world — this landed and had not yet
shipped. Deciding it today is a spec edit and a test sweep; deciding it after
0.2.0 is a feature bit and a compatibility story, and after the ports exist it is
six of them. The general rule this instance illustrates: *identity and layout
questions are free exactly once.*

## 9. No secondary index, and no in-format retention

**Decision.** Lookup is by position, by record id, or by filtering the index on
`schema_id`. Indexing by an arbitrary key inside a record is out of scope, as is
any built-in retention or log-rotation mechanism.

**Why.** Both requests are real, and both are answered better one layer up.
An arbitrary-key index means key types, canonical ordering, and comparison
semantics agreed across six implementations — and it turns `.verit` into a
*store*, which §1 declined. Record ids already serve the lookup people ask for
first, at log cost and zero format complexity; if a genuine keyed-access case
appears it can land behind an `optional_features` bit.

Retention is the sharper one. "Drop the oldest million records" costs a full
compaction here, and no layout inside a single file avoids it — the survivors
have to be rewritten somewhere. The real answer is **segmented files**: many
`.verit` files under a naming convention, whole segments dropped as they age.
That is Kafka's answer and it is correct; building a weaker version of it into
the format would add complexity without removing the rewrite. Stated in the
specification (§9.1) so nobody waits for it.

## 10. `.verit` names the data file; the schema IDL moves to `.vsc`

**Decision.** The `.verit` extension names the **binary data file**. The text
schema IDL that `verit build` compiles moves from `.verit` to **`.vsc`**,
echoing the `VSC1` canonical-schema magic it compiles to.

**Why.** `.verit` was already the IDL's extension in 0.1.0, so this record's own
file format collided with it. One extension cannot usefully name both a text
source file and a binary data file: `file(1)` and content-sniffing MIME matchers
can tell them apart, but a human looking at `order.verit` and `events.verit`
cannot, a MIME `<glob>` has to pick one and mislabel the other, and editors and
file managers get it wrong in whichever direction they guessed.

The data file gets the brand extension because it is the artifact that
**travels**. It is handed between systems, registered with the OS, stored for
years, and opened by people who have never seen this repository — which is the
entire pitch of §1. The IDL is a developer-local source file that lives next to
the code that compiles it, and never leaves the project.

The counter-argument is real and was weighed: protobuf, Cap'n Proto, and
FlatBuffers all give the brand extension to the *schema* (`.proto`, `.capnp`,
`.fbs`) and leave data files generically named. But those formats have no
self-contained at-rest story to name — their data files are not meant to be
handed around on their own. Veritate's is, and that is the differentiator worth
naming. The at-rest precedents (`.parquet`, `.sqlite`) put the brand on the
data.

**Cost.** One tracked file renamed (`engine/examples/order.verit` →
`order.vsc`), CLI help text, `idl.rs` and `derive.rs` doc headers, System
Architecture Part V, the README, and `deploy/ci/emitter_conformance.sh`. The
parser is unchanged and the CLI never validated the extension, so a `.verit` IDL
file still compiles — the change is naming and documentation, not behaviour.

**Why now.** Same reason as §8: the collision is a rename today and a migration
after the ports document their own extensions.

---

## Consequences

- A new normative document,
  [VERIT - File Format Specification.md](../Architecture/VERIT%20-%20File%20Format%20Specification.md),
  joins the wire specification as an artifact ports are written against. The wire
  spec stays message-scoped and points to it.
- The conformance corpus grows a `.verit` dimension: golden files every
  implementation's reader must decode, alongside the existing message vectors.
- `Container` / `ContainerWriter` gain `#[deprecated]` in 0.2.0. The `eventstore`
  example and the `container` fuzz target move to the new format.
- `verit` (the CLI) gains file-level subcommands: `cat`, `ls`, `verify`, `pack`,
  and `compact`.
- `deploy/mime/` carries `file(1)` magic (all four artifacts, by content) and
  freedesktop MIME types: `application/vnd.veritate` for `*.verit`,
  `text/vnd.veritate.schema` for `*.vsc`.
- Crash safety is a claim that must be *tested*, not asserted: the Rust suite
  gains a torn-write harness that truncates a committed file at every byte offset
  of the final append and asserts the previous generation still opens cleanly.
- The strictly-ascending id invariant is a **validation**, not a convention: a
  file that got past `open` with an unsorted index would make a binary search
  return the wrong record rather than fail. It is checked on open in every
  implementation and asserted in the fuzz target.
- The writing API is id-first: `append` returns the id it assigned, `remove_id`
  is the safe removal, `retain` and `remove_ids` are the bulk forms, and
  `purge_ids` removes and compacts in one pass so the erasing path is also the
  convenient one.
