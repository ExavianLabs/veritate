# Exavian Veritate: Benchmarks

**Author:** Exavian Labs Team  
**Date:** 2026-07-14  
**Status:** Living document  
**Scope:** Exavian Veritate — measured performance

---
---


`cargo run -p verit --release --example bench` — Veritate vs protobuf (prost 0.13),
Cap'n Proto (capnp 0.20), FlatBuffers (24.3.25), and serde_json.

## Methodology

- **Machine**: Intel Core Ultra 5 125H, Windows 11 (x86-64), `stable-x86_64-pc-windows-gnu`, rustc/cargo 1.97.0, `--release` (opt-level 3). Measured 2026-07-14.
- **Timing**: each op runs in a calibrated inner loop that grows until it spans ≥200 ms, then reports the **best of 4** such loops in ns/op. The accumulated checksum is passed through `black_box` to defeat dead-code elimination. Best-of-N reports the least-noisy sample rather than an average, which is the standard choice for latency micro-benchmarks on a noisy desktop OS.
- **One run per table, one machine state**: each table below is from a benchmark process on a rested machine. The headline record and the sweep's medium shape are the same workload but were captured in separate runs, so their figures are close but not identical. **Compare orderings, and figures within a table — never a figure here against one from a different table or run.**
- **Variance**: across five back-to-back runs the read rows (partial access, full scan) hold to ~3–5%. Encode is noisier — it allocates a fresh output buffer every iteration, so it is allocator- and thermal-bound: typically within ~±5% but with occasional ~10–15% single-run outliers, and under *sustained* load (a dozen consecutive runs heating the CPU) the codegen-encode row drifted ~40% higher. That sensitivity is why all numbers here come from one rested capture rather than being stitched from several. **Orderings are stable across runs; absolute figures are not — compare within the run.**
- **One policy for everyone**: fresh output allocation per encode iteration; decode/access always starts from raw bytes; schema-derived artifacts a real deployment builds once (Veritate resolver + generated code, prost derives, flatc/capnp generated code) are built outside the timed loops.
- **Shapes**: the headline table is one mid-size record; a **shape sweep** (small / medium / large) follows, because one message is not a benchmark — the "fastest encode" and "fastest scan" orderings genuinely shift with payload shape.

The headline **workload**: a log event with 2 strings, 2 `u32`, 10 `Point{f64,f64}` structs, and 16 `u32` codes. Checksums (a fold over every field) are verified identical across all five formats each run.

> **Update — 2026-07-18 (bulk list writer).** The tables below were
> captured on 2026-07-14 with a codegen writer that emitted list elements **one
> at a time**; the large-record **encode** rows in particular are now stale.
> A bulk list-write fast path has since landed (reserve the element region once,
> then write it in a single vectorizable pass; same bytes) for scalar lists and
> for lists of dense all-scalar structs. On the dev machine (Linux x86-64,
> different box than the table above, so **not** directly comparable to those
> figures) large-record codegen encode dropped from **~1568 ns/op to ~343
> ns/op — ~4.5×, now ahead of Cap'n Proto's ~453 ns/op there**; small/medium
> improved too (~63→56, ~112→76). This reverses the one encode axis Veritate
> lost. The tables/prose below are being refreshed on the reference machine;
> where they still say Cap'n Proto wins large encode, read that as superseded by
> this update.

## Headline record (medium shape)

| | wire size | encode | partial access (2 of 6 fields) | full scan |
|---|---|---|---|---|
| **veritate (codegen, trusted)** | 364 B | **156 ns** | **22 ns** | **77 ns** |
| **veritate (codegen bounded, untrusted)** | 364 B | — | **25 ns** | **79 ns** |
| veritate (verify once + codegen scan) | 364 B | — | — | 1634 ns |
| **veritate (dynamic)** | 364 B | 1245 ns | 60 ns | 800 ns |
| **veritate (inline schema)** | 484 B | — | — | — |
| protobuf (prost) | **268 B** | 323 ns | 557 ns | 618 ns |
| capnp (safe) | 360 B | 272 ns | 90 ns | 150 ns |
| flatbuffers (verified `root`) | 472 B | 1561 ns | 391 ns | 464 ns |
| flatbuffers (`root_unchecked`, unsafe) | 472 B | — | 5 ns | 80 ns |
| json (serde) | 376 B | 1031 ns | 1264 ns | 1332 ns |

(Veritate wire sizes include a fixed 32-byte envelope carrying the 128-bit schema id and version/magic. The inline-schema figure additionally embeds the full canonical schema — a one-time cost amortized to ~0 in a stream. **"Bounded, untrusted"** = the same generated fast path with the traversal budget engaged — the amplification-DoS guard, directly comparable to Cap'n Proto's always-bounded reads; it costs one budget decrement per offset-follow, ~3–10% here. "Verify once" is the alternative for read-many workloads: one budgeted full walk, then unbounded scans at the trusted number.)

## What the numbers actually say (safe formats)

Among formats with a **safe** read API (bounds-checked, no `unsafe` — see [Wire Specification § What "safe" means](../Architecture/VERIT - Wire Specification.md#5-what-safe-means)):

- **Full sequential scan** (touch every field) — **Veritate (codegen) leads at every shape** (77 ns vs Cap'n Proto's 150 ns and verified FlatBuffers' 464 ns here), and its lead *widens* on large records (see the sweep). It matches `root_unchecked` FlatBuffers — the `unsafe` API — while staying fully bounds-checked. **This holds with the amplification-DoS budget engaged**: the bounded untrusted scan is 79 ns — still ~2× ahead of Cap'n Proto's always-bounded read.
- **Partial / random access** (read a few fields without decoding the whole message) — **Veritate leads decisively** (22 ns trusted / 25 ns bounded vs Cap'n Proto's 90 ns vs FlatBuffers' 391 ns; protobuf and JSON must decode everything). O(1) indexed access straight from the buffer, independent of message size — and the sweep below shows this row staying flat at ~21 ns from the small record to the large one, while protobuf's and FlatBuffers' climb.
- **Encode** — Veritate (codegen) leads on small/medium records. On large records Cap'n Proto led *in this 2026-07-14 capture* (its builder amortized bulk list writes); the **2026-07-18 bulk list writer has since reversed that** — Veritate's large-record encode is now ahead of Cap'n Proto (see the update note under Methodology). Encode is now a Veritate win at every measured shape.

So among *safe* formats, Veritate is now the fastest for reads on every axis measured — partial access and full scan, at every shape, trusted **or** DoS-bounded — and, since the 2026-07-18 bulk list writer, the fastest to **encode at every shape too** (it previously trailed Cap'n Proto on large-record encode). It remains the only entry that is simultaneously self-describing, schema-evolvable, and zero-copy with no `unsafe`. Cap'n Proto is still Veritate's true architectural peer (though it is not self-describing — it needs the external `.capnp`); the one remaining caveat is that **protobuf is more compact on the wire** (below).

## What closed the full-scan gap

An earlier revision of this benchmark showed Cap'n Proto winning full scans by a wide margin on large records (~350 ns vs Veritate's ~3000 ns). The cause was not the wire format — it was the *reader API*. Veritate's generated per-element accessors return `Result<Option<T>>` and re-validate bounds on every field of every element; over a few hundred list elements that plumbing dominates and blocks autovectorization, whereas Cap'n Proto amortizes bounds-checking to once per list and bumps a pointer.

The fix keeps the safety and adds a **bulk-scan path** to the generated reader, mirroring how a zero-copy contender iterates a contiguous list — without `unsafe`:

- For a scalar list, `values()` bounds-checks the whole element region **once**, then yields each element from a `chunks_exact` iterator with no per-element check and no `Result`/`Option` wrapping.
- For a list of fixed structs (all scalar/enum fields), `blocks()` does the same and yields a `…Block` view over each element's `&[u8; SIZE]`, whose field getters read at *constant* offsets on a sized array — so the compiler proves every read in-bounds and elides the check.

Both return `None` on the evolved-schema path (or a corrupt element region), where the per-element `get(i)` reports errors precisely. On the identity fast path — reader and writer share the schema, the overwhelmingly common case — the bulk scan runs at the speed of a hand-written `from_le_bytes` loop (measured within a few percent of a raw region scan), which is what moved the full-scan column. The safe, per-element `get(i)`/`iter()` API is unchanged for random access and evolution.

## Message-shape sweep

Wire size, encode, full-scan, and partial-access for the safe binary formats across three shapes (ns/op, best of 4; wire in bytes). This is the direct answer to "the fastest-X ordering shifts with shape" — and it puts the O(1)-access claim on the graph instead of in prose.

| shape | metric | veritate (codegen) | protobuf | capnp (safe) | flatbuffers (verified) |
|---|---|---|---|---|---|
| **small** (1 pt, 2 codes) | wire | 164 | **74** | 160 | 148 |
| | encode | **100** | 192 | 244 | 639 |
| | scan | **63** | 202 | 134 | 123 |
| | partial | **22** | 201 | 89 | 92 |
| **medium** (10 pt, 16 codes) | wire | 364 | **268** | 360 | 472 |
| | encode | **165** | 314 | 241 | 983 |
| | scan | **72** | 578 | 147 | 482 |
| | partial | **21** | 557 | 85 | 371 |
| **large** (200 pt, 500 codes) | wire | 5340 | **5034** | 5336 | 7728 |
| | encode | 1363 | 3305 | **654** | 7412 |
| | scan | **230** | 5001 | 379 | 7228 |
| | partial | **21** | 4857 | 83 | 6263 |

Reading the sweep:

- **Partial access is the cleanest separator, and it's measured, not asserted.** Veritate's partial row is **flat at ~21 ns from the smallest record to the largest** — reading 2 fields out of a 5 KB message costs exactly what it costs out of a 164-byte one, because access is a bounds-checked indexed load and nothing else is touched. Cap'n Proto is likewise flat (~85 ns). protobuf and FlatBuffers must decode the whole record first, so their partial cost climbs with size — protobuf from 201 ns to 4857 ns, FlatBuffers from 92 ns to 6263 ns. That flat line *is* the O(1) claim.
- **Scan**: Veritate is fastest at **every** shape (via the bulk-scan path above). Its margin over Cap'n Proto grows with size — small 63 vs 134, medium 72 vs 147, large 230 vs 379 — because amortized bounds-checking plus a vectorizable contiguous read scales with element count. protobuf and FlatBuffers-verified trail by an order of magnitude on large records.
- **Encode**: in this 2026-07-14 capture Veritate was fastest on small/medium and Cap'n Proto fastest on large (654 vs 1363 ns), because Veritate's codegen writer emitted list elements one at a time. **The 2026-07-18 bulk list writer closed and reversed that** — reserving each list's region once and writing it in a single vectorizable pass (scalar lists and dense all-scalar struct lists), same bytes; large-record encode is now ahead of Cap'n Proto (see the Methodology update note). These large-shape encode figures predate that and will be re-captured on the reference machine.
- **Wire size**: protobuf is smallest at every shape; Veritate and Cap'n Proto are within a few percent of each other and both beat FlatBuffers and JSON.

## Wire size, plainly

Protobuf is the most compact format in this comparison — ~35% smaller than Veritate on the medium record (268 vs 364 B), because varint packing beats fixed aligned slots on small-integer-heavy data. Veritate spends those bytes on absolute offsets and a self-describing 32-byte envelope to buy **constant-time random access** and **carried schema identity**; it is a deliberate trade, not an oversight. The gap narrows on string/blob-heavy payloads and under wire compression, and Cap'n Proto (the other zero-copy format) lands within a few percent of Veritate — so the size cost is inherent to zero-copy layout, not specific to Veritate. A packed/varint list encoding as a schema-level opt-out of O(1) element access is a possible post-Alpha extension.

## Packed structs on sparse data (`cargo run --release --example packed`)

Second workload — a wide record that is mostly empty (4 of 16 `u64` fields set, large values). Packed structs store a presence bitmap plus slots for *present* fields only, offsets recovered by popcount rank queries.

| | total | block (no 32B envelope) | random access (2 fields) |
|---|---|---|---|
| **veritate (packed)** | 72 B | **40 B** | 58 ns |
| veritate (sparse) | 168 B | 136 B | — |
| protobuf (prost) | 44 B | — | 30 ns |
| json (serde) | 109 B | — | 129 ns |

- **Packed vs sparse Veritate: 70% smaller block** (136 → 40 B). This is the feature's purpose — sparse-data sizes without giving up zero-copy random access or paying for a per-object vtable.
- **Packed even undercuts protobuf's varints at the block level** (40 vs 44 B) *when values are large* (ids, timestamps, hashes) — fixed-width slots beat varints there. Protobuf's total edge (44 vs 72 B) is entirely Veritate's fixed 32-byte envelope, the price of a message that is self-describing, evolvable, and O(1) zero-copy.
- On a record this small, protobuf's full decode is nearly free, so it wins the access micro-bench; packed's O(1) access advantage shows on large records (the main workload above), where protobuf must scan-decode everything to read anything.

Storage mode is invisible above the wire: the reader API and evolution rules are identical for sparse/dense/packed, matching by field ID. A packed writer reads cleanly into a sparse reader and vice-versa (proven in `engine/tests/packed.rs`).

## Fairness notes

- prost has no partial-decode mode; that is inherent to protobuf's wire format, so its "partial access" row is a full decode.
- **Cap'n Proto** is measured in its standard **unpacked** framing (`serialize::write_message` / `read_message_from_flat_slice`) — the zero-copy form. Its `serialize_packed` variant produces smaller bytes but adds a (de)compression pass and is no longer zero-copy, so it is not the like-for-like comparison here. Reads use default `ReaderOptions`, whose 8 MiB word **traversal limit** does two jobs: it makes per-pointer access lazily bounds-checked (directly comparable to Veritate's per-access checks — the like-for-like part) *and* it caps the total work one message can induce, an always-on amplification-DoS guard. Veritate matches it with an opt-in budget (`read_bounded`/`root_bounded`/`verify`, see "What 'safe' covers" below) using the same mechanism — a cheap in-place decrement per offset-follow on the generated fast path. Cap'n Proto's measured numbers include its always-on limit; Veritate reports both the unbounded trusted path and the bounded untrusted path as separate headline rows, and the bounded row is the like-for-like comparison.
- FlatBuffers encode uses a fresh builder per iteration to match the all-fresh-allocations policy; builder reuse would improve it. It is measured both verified (`root`) and unchecked (`root_unchecked`, `unsafe`).
- The main benchmark schema uses a dense `Point` and a sparse `LogEvent`; the packed workload uses a packed `Telemetry` — each matching the optionality the other formats express.
- The Cap'n Proto and FlatBuffers Rust bindings are generated from committed `.capnp` / `.fbs` output (`engine/examples/bench/logevent_capnp.rs`, `logevent_generated.rs`), so the bench builds without either schema compiler installed — the same policy Veritate uses for its own codegen output.

## What "safe" covers, and the amplification guard

Since the comparison above is framed on *safe* reads, the word needs a precise scope. Two distinct properties:

1. **Memory safety on arbitrary input** — no `unsafe`, every read bounds-checked, invalid UTF-8 rejected, recursion depth-bounded so a forged offset *cycle* terminates, no count-driven allocation. Enforced and fuzzed in all five implementations. This holds on **every** read path, including the fast unbounded ones ([Wire Specification §5](../Architecture/VERIT%20-%20Wire%20Specification.md)).
2. **Amplification (DoS) bound** — a cap on *total work*. Veritate's offsets are absolute and may alias, so a hostile message can point many fields at one large sub-object and make a full walk do work super-linear in the message's own size (Cap'n Proto's word-traversal limit exists to stop exactly this; the depth limit only stops *cycles*, not *wide sharing*).

Property 2 is shipped as an **opt-in traversal budget** in **all five implementations** ([Wire Specification §5.2](../Architecture/VERIT%20-%20Wire%20Specification.md)), counting bytes touched and tripping a typed budget error. Three entry points in the Rust reference: the generated **`read_bounded`** (the fast path with one budget decrement per offset-follow — the headline untrusted numbers), **`Message::root_bounded`** (the bounded dynamic reader), and **`Message::verify`** (one budgeted full walk, FlatBuffers-verified-root style — then read unbounded at the trusted number, the read-many pattern). The four ports each expose `root_bounded`-equivalents and `verify`. `dump_json` is budgeted by default everywhere. Plain `root` / generated `read()` stay unbounded (memory-safe, zero-cost) for trusted data.

**The measured cost** (headline table): engaging the budget on the generated fast path costs ~3–10% (scan 77 → 79 ns, partial 22 → 25 ns) — a bounded untrusted Veritate read is still **~2× faster than Cap'n Proto's always-bounded read** (150 ns scan / 90 ns partial). The bounded *dynamic* reader and `verify` charge per-touch and are slower (interpreter-class); use them for evolved-schema paths and one-shot validation respectively. The charging model differs by path and is spec'd in § 5.2: the fast path charges per offset-follow with list regions charged once at open (so a hostile 4-billion-element count trips immediately); the dynamic paths charge every byte touched. Both cap total work; aliased offsets recharge on every visit.
