# Exavian Veritate: Wire Specification

**Author:** Exavian Labs Team  
**Date:** 2026-07-14  
**Status:** Official  
**Scope:** Exavian Veritate — normative wire format

---
---


**Version: 2 (`VRT2`). Status: stable prototype.**

This is the normative specification of the Veritate wire format: the document
an independent implementation is written against. It defines the byte layout,
the versioning and compatibility rules, the schema-evolution semantics, and
the exact meaning of "safe". [VERIT - System Architecture.md](VERIT%20-%20System%20Architecture.md) explains *why* the format
is shaped this way; where the two disagree, **this document wins**.

Conformance is demonstrated by five independent implementations (Rust, Python,
C++, Go, TypeScript) that agree byte-for-byte, a sixth (a GnuCOBOL reader and
writer) held to the same vectors, and the committed
[golden vectors](../../engine/tests/vectors/) every implementation checks against.

All multi-byte integers are **little-endian**. Maximum message size is 4 GiB
(offsets are absolute `u32` byte positions within the message buffer).

---

## 1. Versioning and compatibility

The format carries its version *in the bytes* so that a message from one major
version can never be silently misread as another.

### 1.1 Message magic and version

Bytes 0..4 are the ASCII magic `VRT` followed by a single **version digit**.
This version is `VRT2` (bytes `56 52 54 32`).

A conforming decoder MUST:

- **Reject** any buffer whose bytes 0..3 are not `VRT` → *bad magic* (not a
  Veritate message).
- **Reject** a buffer with the `VRT` prefix but a version byte it does not
  implement → *unsupported version*, reported distinctly from bad magic. A
  `VRT3` message presented to a v2 decoder is refused with a version error, not
  a corrupt read.

A future incompatible format is `VRT3`, `VRT4`, …; bumping the digit is how a
breaking wire change is made (see §4.3). Because the digit is part of the fixed
magic, old decoders reject new-major messages structurally, before reading any
offset.

### 1.2 Schema-encoding magic

The canonical schema byte string (§3) begins with its own magic `VSC1`
(Veritate SCema, version 1). The schema encoding and the message envelope
version independently. A message envelope version bump does not force a schema
encoding bump unless the schema encoding itself changed.

### 1.3 Flags and reserved bits

The header's `flags` field (bytes 4..6) defines exactly one bit in v2:

| bit | meaning |
|---|---|
| 0 | inline schema present |
| 1..15 | reserved, MUST be 0 |

Bytes 6..8 are a reserved `u16`, MUST be 0.

A conforming decoder MUST reject a message that sets any undefined flag bit or
a nonzero reserved field → *malformed header*. Rationale: an undefined bit may
change interpretation in a future minor revision; refusing it is safer than
guessing. Additive, ignore-safe signaling in a future v2.x will therefore use a
newly *defined* flag bit with documented ignore-if-unknown semantics, never the
reserved field.

---

## 2. Message envelope

Fixed 32-byte header, optional inline schema, padding to an 8-byte boundary,
then the payload arena.

| Offset | Type | Meaning |
|---|---|---|
| 0 | `u32` | magic `VRT2` (bytes `56 52 54 32`) |
| 4 | `u16` | flags — bit 0: inline schema present; other bits MUST be 0 |
| 6 | `u16` | reserved, MUST be 0 |
| 8 | `u128` | schema id (128-bit content hash of the canonical schema bytes) |
| 24 | `u32` | root offset (absolute; points at the root struct block) |
| 28 | `u32` | inline schema length in bytes (0 if absent) |
| 32 | — | inline schema bytes, iff flag bit 0 set |
| — | — | padding to an 8-byte boundary, then the payload arena |

The **schema id** is the first 128 bits of SHA-256 over the canonical schema
bytes (§3). It is a content address, a cache key, and a schema-confusion guard.
When an inline schema is present, a decoder MUST verify that its recomputed
hash equals the envelope schema id, and reject on mismatch — this detects
tampering and transport corruption of the embedded schema.

Two transport modes:

- **Inline** (flag bit 0 set): the full canonical schema is embedded; the
  message is self-describing from bytes alone.
- **Hash-only** (flag bit 0 clear): only the 128-bit id travels; the reader
  obtains the schema out of band (registry / stream preamble). Amortizes to ~0
  schema overhead per message in a stream.

---

## 3. Canonical schema encoding (`VSC1`)

The schema is itself a compact binary value with a **canonical** form: types
sorted by name (bytewise), fields sorted by ID, enum variants sorted by value.
Declaration order never affects the bytes, so one logical schema has exactly
one encoding and thus exactly one id.

```
u32 magic "VSC1"
u16 type_count
per type (sorted by name):
  u8  kind (0 = sparse struct, 1 = enum, 2 = dense struct, 3 = packed struct)
  u16 name_len + UTF-8 name
  struct: u16 field_count; per field (sorted by id):
      u16 id, u16 name_len + UTF-8 name, TypeExpr
  enum:   u16 variant_count; per variant (sorted by value):
      u32 value, u16 name_len + UTF-8 name
u16 root_type_index
optional defaults section (present only if any field has a custom default):
  u16 default_count
  per default (ordered by type index, then field id):
      u16 type_index, u16 field_id, <scalar value, LE, the field type's width>
```

The **defaults section is appended only when some field carries a custom
default**, so a schema with no defaults is byte-identical to the pre-defaults
format (its id is unchanged). A custom default is a scalar value a reader
synthesizes for an absent field (see §6.1); v1 permits scalar defaults only
(`bool`, integers, floats, `enum`). Presence on the wire is unaffected — the
default is a read-time convenience, not a stored value.

Field and type **names are carried** (that is what makes messages
self-describing) but are documentation only: all matching is by numeric ID
(fields) or by structural correspondence (types). A rename changes the schema
id but not compatibility (§4).

A decoder MUST bound the nesting depth of `list<…>` / `map<…>` / `union<…>`
TypeExprs while decoding a schema, rejecting a schema that nests beyond an
implementation limit rather than recursing unboundedly (§5).

### 3.1 Type system and type codes

Scalars: `bool`, `u8..u64`, `i8..i64`, `f32`, `f64`. Heap types: `string`
(UTF-8), `bytes`, `list<T>`, `map<K, V>`, `union<T0, …>`, named `struct`, named
`enum` (open, `u32` repr). The root type is a struct.

```
0x01 bool   0x02 u8   0x03 u16  0x04 u32  0x05 u64
0x06 i8     0x07 i16  0x08 i32  0x09 i64  0x0A f32  0x0B f64
0x10 string 0x11 bytes
0x20 struct <u16 type-index>   0x21 enum <u16 type-index>
0x22 list  <element TypeExpr>
0x23 map   <key TypeExpr> <value TypeExpr>
0x24 union <u16 variant-count> <variant TypeExpr>…   (count ≥ 1)
```

A `map` **key** type MUST be one with a total canonical order: `bool`, an
integer, `string`, or an `enum`. Floats (NaN has no order), `bytes`, and
composite types are not valid keys; a decoder MUST reject such a schema.

A `union`'s variant order is **positional** — the wire tag is an index into the
variant list — so it is part of the type's identity (reordering variants is a
different type). A union MUST have at least one variant.

---

## 4. Layout and heap objects

Layout is derived from the schema alone (names ignored), so knowing the schema
means knowing every byte offset — no per-message parsing, no per-object vtable.

### 4.1 Struct layout (sparse / dense)

1. Presence bitmap at offset 0: `ceil(field_count / 8)` bytes, one bit per
   field indexed by ID-sorted position. **Dense structs (kind 2) omit the
   bitmap entirely** — every field is mandatory and present by definition; a
   dense struct encoded with a missing field is an error.
2. Fields placed in order of (alignment desc, id asc), each at the next
   multiple of its alignment:
   - scalar: size = align = `sizeof` (bool/u8/i8 = 1, enum = 4)
   - string / bytes / list / struct: a `u32` absolute-offset slot (size 4, align 4)
3. Struct size padded to the max field alignment.

### 4.2 Packed struct layout (kind 3, popcount-indexed)

A packed struct stores the presence bitmap followed by slots for the **present
fields only**; block size and every slot offset are recovered per message from
the bitmap via popcount rank queries. Limited to 64 fields (bitmap ≤ one `u64`).

1. Presence bitmap: `ceil(field_count / 8)` bytes (≤ 8).
2. `data_start = align_up(bitmap_bytes, align)`, `align` = max field alignment.
3. Present fields laid out grouped by size class in the order 8-, 4-, 2-, 1-byte
   (heap-reference slots are the 4-byte class), within a class by ID-sorted
   position. Largest-class-first preserves natural alignment with no padding.

Offset of a present field at position `p` in size class `c`:
`data_start + Σ_{classes k > c} popcount(bitmap & class_mask[k]) · size[k] +
popcount(bitmap & same_class_low_mask[p]) · size[c]`, where the masks are
schema-time constants.

### 4.3 Heap objects

- **string / bytes**: `u32 len` + payload. Strings MUST be valid UTF-8; a
  decoder MUST reject invalid UTF-8 in a `string` field.
- **list**: `u32 count`; elements begin at `align_up(offset + 4, elem_align)`:
  scalars/enums packed at natural stride; string/bytes/list elements as `u32`
  offsets (no null elements in v1); fixed struct elements inline at
  `struct_size` stride; packed (variable-size) struct elements as `u32` offsets.
- **map**: `u32 count`; entries begin at `align_up(offset + 4, entry_align)`.
  Each entry is a block laid out **exactly like a dense 2-field struct** with
  key at implicit field id 0 and value at id 1 (so `entry_align`, the stride,
  and the key/value slot offsets are derived from `K` and `V` alone by the
  §4.1 rule). A `string` key or a heap value occupies its `u32`-offset slot.
  **Entries MUST be sorted by key in canonical order** — integers by value
  (sign-aware), `bool` false < true, `enum` by its `u32`, `string` by UTF-8
  bytes — and duplicate keys are an encode error. This makes a map's byte
  encoding canonical (the §4.4 exception).
- **union**: a `u32 tag` (the selected variant index) at offset 0, then the
  variant's value at `align_up(4, variant_align)` — a scalar inline, or a `u32`
  offset for a heap variant. The block is aligned to `max(4, variant_align)`. A
  reader reads the tag, then the payload at the offset the tagged variant's
  alignment implies; a tag outside the variant list is a decode error.
- **struct**: its block (fixed or packed); its own heap fields point elsewhere
  in the arena.

### 4.4 Message encoding is not canonical (only the schema is)

The heap arena may be written in any order the encoder visits fields, so the
same logical value can produce different — but equally valid — byte strings.
**Conformance is defined by decode correctness, not byte-identity**: any
decoder MUST recover the same values from any valid encoding. (The *schema*
encoding is canonical; a message is not.) In practice encoders that visit
fields in ID-ascending order produce byte-identical messages, which is how the
five implementations are cross-checked and how the golden vectors are frozen —
but that is a property of matched inputs, not a spec guarantee. **`map` is the
exception**: its entries MUST be canonically key-sorted (§4.3), so a map's bytes
*are* fully determined by its logical contents regardless of insertion order.

---

## 5. What "safe" means

Untrusted bytes are the threat model for any deserializer. "Safe" here means
**memory safety on arbitrary input**: a safe Veritate decoder, given *any* byte
buffer whatsoever — truncated, corrupt, adversarially crafted, or random —
returns either a correct value or a typed error, and **never** exhibits a
panic, crash, out-of-bounds read, unbounded recursion, or unbounded allocation.
(Bounding *total traversal work* against a crafted offset-aliasing message is a
separate, opt-in guard — see §5.2.) Concretely, a conforming safe decoder
guarantees:

- **Bounds**: every field, element, offset, and length read is range-checked
  against the buffer before use; a bad offset yields an out-of-bounds *error*,
  never a wild read. Offset arithmetic is done in a width that cannot overflow
  within the 4 GiB limit.
- **Recursion**: schema decoding and any recursive walk of the message
  (self-description, transcoding) are bounded by an explicit depth limit, so a
  forged **offset cycle** (a struct field pointing back to an ancestor block)
  or a hostile `list<list<list<…>>>` schema terminates with a depth-limit error
  instead of a stack overflow. **Schema resolution is bounded the same way**: a
  hostile schema that chains many *distinct* struct types (`S0 { f: S1 }`,
  `S1 { f: S2 }`, …) — which decodes fine but makes the writer→reader plan
  builder recurse once per link — is capped by a resolver depth limit (128) and
  yields a typed error, not an overflow. Fixed-table implementations (e.g. the
  COBOL reader) equivalently reject a schema that would exceed their capacity.
- **Allocation**: the decoder is lazy. A list header claiming four billion
  elements allocates nothing on its own; work is bounded by the bytes actually
  present, and every element access is bounds-checked. There is no
  count-driven allocation bomb.
- **Schema confusion**: the 128-bit cryptographic schema id makes it
  infeasible to pass a message of one schema off as another; an inline schema's
  recomputed hash must match the envelope id.

"Safe" does **not** mean an upfront whole-buffer verification pass. Veritate
validates lazily, per access, so `Message::parse` touches only the fixed
header; nothing else is read until a field is requested, and each such read is
individually checked. This is why Veritate needs no separate "verify" step.

### 5.1 "Verified root" — the FlatBuffers term, for comparison

In the benchmarks, FlatBuffers appears as both `root` (**verified**) and
`root_unchecked` (`unsafe`). A **verified root** is FlatBuffers' safe entry
point: it runs a full structural verification pass over the buffer *before*
returning an accessor, after which field reads are unchecked. `root_unchecked`
skips that pass entirely and is `unsafe` — a malformed buffer is undefined
behavior. Only the *verified* FlatBuffers API (and Cap'n Proto's default
bounds-checked reader) belong in the same "safe" comparison as Veritate;
`root_unchecked` numbers are reported but explicitly outside it. Veritate's
model differs from verified-root: it never does the upfront pass, checking each
access instead — which is what makes its partial-access cost independent of
message size.

### 5.2 Traversal amplification and the budget guard

The guarantees in §5 are about *memory* safety. A separate hazard is *total
work*: offsets are absolute and may alias, so a small hostile message can point
many fields (or many list elements) at the same large sub-object, and a
consumer that walks the whole structure then does work super-linear in the
message's own byte size. The §5 depth limit stops forged *cycles* (unbounded
recursion); it does not stop this *wide-sharing* amplification, which terminates
but is expensive — the class of attack Cap'n Proto's word-traversal limit
exists to stop.

Veritate guards it with an **opt-in traversal budget** (`Budget`), a
decoder-side policy — not a wire-format change, so it does not affect schema ids
or cross-language byte-identity. The budget counts **bytes touched** through the
buffer; because an aliased sub-object is charged on every visit, total work is
capped regardless of how offsets alias, tripping a typed budget error instead of
running away. **All five implementations ship it** (Rust, Python, C++, Go,
TypeScript), each with a bounded root and a `verify` walk, and each with
`dump_json` budgeted by default. The Rust reference offers three entry points:

- **Generated `read_bounded(msg, resolver, &budget)`** — the identity fast path
  with the guard engaged: getters stay constant-offset loads, and the budget is
  decremented once per **offset-follow** (string/bytes payload at its length,
  nested block at its size, list element region at `count × stride` when the
  list is opened — so a hostile element count trips immediately, before any
  element work). Reads *within* an already-charged block are charge-free.
  Measured cost vs the unbounded fast path: ~3–10% (the benchmarks doc).
- **`Message::root_bounded(resolver, &budget)`** — the bounded dynamic reader:
  every byte touched is charged. Used for evolved-schema reads of untrusted
  data (and it is what the generated `read_bounded` falls back to on a schema
  mismatch).
- **`Message::verify(resolver, &budget)`** — one budgeted full walk; if it
  returns `Ok`, a subsequent single zero-copy scan cannot exceed the budget,
  because a full scan touches no more than the walk did. The FlatBuffers
  "verified root" shape: check once, then read unbounded many times.

Both charging models are conforming: the invariant a bounded read MUST provide
is that total bytes read through the buffer never exceed the budget plus at most
one object's length, with aliased objects re-charged per visit. A suggested
limit is `max(64 KiB, 64 × message length)` (`suggested_budget`). Plain `root`
and the generated `read()` stay **unbounded** (memory-safe, but no work cap) —
the deliberate zero-cost path for trusted data or after an upstream size cap.

Cost (see the benchmarks doc): the bounded generated fast path is within a few
percent of the trusted path and faster than Cap'n Proto's always-bounded reads;
the bounded *dynamic* reader charges per-touch and is interpreter-class, as in
the four dynamic ports (Python, C++, Go, TypeScript), which have no codegen fast
path.

---

## 6. Schema evolution

Evolution is resolved **once per (writer schema, reader schema) pair** into a
cached access plan, not per message and not at build time. The rules below are
what a decoder MUST enforce when building that plan.

### 6.1 The compatible changes (no version bump)

Within wire version `VRT2`, these changes keep old and new peers interoperable
in **both** directions:

- **Field IDs are the identity.** A field's numeric ID is its permanent
  identity. Never reuse an ID for a different meaning.
- **Rename a field or a type** — free. Names are documentation; matching is by
  ID / structural position. The schema id changes; compatibility does not.
- **Add a field** — pick a *fresh, never-before-used* ID. Old readers never
  look at it (zero cost: the slot is simply never visited). A new reader
  reading old data sees the field as **absent** (`None`).
- **Remove a field** — stop writing it and **retire its ID permanently** (never
  re-assign it). Old readers that still request it read absent for new data.
- **Widen an integer within the same signedness** — `u8→u16→u32→u64`,
  `i8→i16→i32→i64`, and `f32→f64`. The widening is applied on load; it recurses
  through list elements, `map` **values**, and nested struct fields.
- **Widen a `map`'s value type** — the same widening rules apply to `V`. A
  map's **key** type `K`, however, must stay identical (widening a key could
  reorder or collapse entries), so a key-type change is refused (§6.2).
- **Widen a `union`'s variant value types** — the widening rules apply
  position-by-position. The **variant count** must stay the same (the tag is
  positional), so adding, removing, or reordering variants is refused (§6.2).
- **Change a struct's storage mode** (sparse ↔ dense ↔ packed) — storage mode
  is invisible above the wire; the reader API and evolution are identical
  across modes, matching by field ID. (Note: mode is part of the schema id, so
  this changes the id — it is compatible, not id-preserving.)
- **Reorder declarations** — no effect; the canonical encoding sorts everything.
- **Add an enum variant** — enums are open (`u32` repr); an unknown variant
  decodes as its numeric value, so old readers tolerate new variants.
- **Add or change a scalar field's custom default** — the default is read-side
  metadata (a reader synthesizes it for an absent field via `get_or_default`);
  it changes the schema id but never how messages encode, and old readers that
  ignore defaults simply see the field as absent.

Structural correspondence is established from the root downward: root ↔ root,
and nested types via the field that references them.

### 6.2 The incompatible changes (require a bump or are refused)

These are **refused at plan-build time** with an incompatibility error — never
silent corruption at read time:

- **Narrowing** an integer (`u32→u16`), or crossing signedness, or `f64→f32`.
- **Changing a field's type** to anything not covered by the widening rules
  above (e.g. `string`→`u32`, `struct A`→`struct B` with a non-corresponding
  shape).
- **Reusing a retired field ID** with a new meaning — the cardinal sin; the
  plan builder cannot detect intent, so this is a spec-level prohibition, not a
  runtime check. Don't do it.

A change the format cannot express as a compatible evolution (removing a type's
meaning, repurposing IDs, an envelope-level layout change) is a **breaking
change** and MUST be shipped as a new wire major version (`VRT3`), which old
decoders reject structurally per §1.1.

### 6.3 One-line policy

**Append-only within a major version** (new IDs, widened ints, new enum
variants, renames), **everything else is a version bump.** If a proposed change
is not in the §6.1 list, treat it as breaking.

---

## 7. Conformance and golden vectors

A conforming implementation MUST:

1. Produce the canonical schema bytes and 128-bit schema id defined in §3 for
   any schema (verified against [`engine/tests/vectors/`](../../engine/tests/vectors/)).
2. Decode every committed golden vector to the expected value and JSON dump.
3. Round-trip: an ID-ordered re-encode of a decoded golden vector reproduces
   the committed bytes exactly.
4. Satisfy the safety guarantees of §5 against arbitrary input (each
   implementation ships a fuzz/robustness harness; see the per-language
   READMEs).

The golden vectors are the frozen contract: `engine/tests/vectors/<case>.bin` is the
encoded (inline-schema) message, and `engine/tests/vectors/manifest.tsv` maps each
case to its schema id and expected JSON dump. They are the same corpus the
interop matrix emits, committed permanently; regenerate them intentionally with
`cargo run -p verit --example interop -- emit engine/tests/vectors` (review the diff before
committing). The Rust conformance test `engine/tests/golden_vectors.rs` validates the
committed bytes on every `cargo test` run — decode → check schema id → check
JSON dump → re-encode and assert byte-identical — and the five-way interop
matrix (`deploy/ci/run_all.ps1`) keeps every other implementation honest against the same
cases.

---

## 8. Messages at rest — the `.verit` file

This document specifies a **message**: the bytes on a wire, in a buffer, or in a
field. It says nothing about how a collection of messages is stored, indexed, or
mutated on disk. That is a separate normative artifact:

**[VERIT - File Format Specification.md](VERIT%20-%20File%20Format%20Specification.md)** — the
`.verit` file (magic `VRTF`): many messages in one self-contained, `mmap`-able,
appendable file, with its schemas stored once and a CRC'd footer as the commit
point.

The two version independently. A `.verit` file embeds message bytes verbatim and
adds no trust: every record is validated by this specification's rules when it is
decoded. A file-format change does not bump `VRT2`, and a `VRT3` message would be
storable in a `VRTF` v1 file by a reader that implements both.
