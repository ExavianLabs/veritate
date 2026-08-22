# Exavian Veritate: System Architecture

**Author:** Exavian Labs Team  
**Date:** 2026-07-14  
**Status:** Official  
**Scope:** Exavian Veritate Foundations

---
---

## Abstract

Exavian Veritate is a Cargo workspace of a small pure-Rust engine, one public
umbrella crate, a command-line tool, and an optional `#[derive(Verit)]` macro —
plus five non-Rust implementations of the same wire format that exist to prove
it. This document maps the crates, the
engine's modules, and the two mechanisms that make the format's promises hold at
runtime: the per-schema-pair **resolver** and the identity-fast-path **codegen**.
The normative byte layout is specified separately in
[VERIT - Wire Specification.md](VERIT%20-%20Wire%20Specification.md).

---
---

## Part I: The Workspace

### 1.1 Crate topology

```plain
veritate workspace (the library has zero runtime dependencies)
│
├── engine
│   ├── verit                     umbrella — the primary public crate; re-exports verit-core, no logic
│   └── crates/
│       ├── verit-core            the engine: schema, layout, encode, zero-copy read, resolver, codegen
│       ├── verit-derive          the optional `#[derive(Verit)]` proc-macro (feature-gated, build-time only)
│       ├── veritate              thin alias — `pub use verit::*` so `use veritate::…` works and the name is owned
│       └── verit-cli             the `verit` binary (dump / id / verify / gen / build); depends on verit
│
└── ports                      independent implementations of the same wire spec (not Rust crates)
    ├── python  ├── cpp  ├── go  ├── ts  └── cobol   (cobol = reader + writer)
```

### 1.2 Dependency graph

Dependencies point strictly downward; there are no cycles.

| Crate | Depends on |
| :-- | :-- |
| `verit-core` | — (leaf; `std` only, no `unsafe`) |
| `verit-derive` | — (proc-macro; `syn`/`quote`/`proc-macro2` at build time only) |
| `verit` (umbrella) | `verit-core`; `verit-derive` (optional, off by default via the `derive` feature) |
| `verit-cli` | `verit` |

Two facts carry the architecture:

1. **`verit-core` is a dependency-free, `unsafe`-free leaf.** It can be extracted
   and audited in isolation; it is the correctness reference the ports are checked
   against. (`verit-derive`'s syn/quote are build-time only — they run in the
   macro and never link into a consumer's binary, so the default build stays
   zero-dependency.)
2. **`verit` is the only public seam.** Every crate-boundary `pub use` lives in
   `engine/src/lib.rs` (a wholesale re-export of `verit-core`), so the engine
   can be split or rewritten from one edit point, and generated code compiles
   against the stable `verit::` paths.

### 1.3 The ports are the proof, not bindings

`ports/{python,cpp,go,ts,cobol}` are **not** FFI bindings over the Rust engine —
they are independent reimplementations written from the wire specification.
Their reason to exist is the byte-identity guarantee: if independent from-scratch
implementations agree on every byte of a shared corpus, the spec is unambiguous.
Rust plus the four non-Rust ports (`python`, `cpp`, `go`, `ts`) form the
**five-language emit matrix** — each emits a fixture corpus, every language
transcodes every other's, and a final byte-diff confirms all encoders agree — run
by `deploy/ci/run_all.ps1` and gated in CI. The sixth, `cobol` (a reader **and**
writer for mainframe integration), is held to the same frozen golden vectors via
`ports/cobol/conformance.sh`: it reproduces every message byte-for-byte and
re-derives each schema id from scratch.

---
---

## Part II: The Engine — `verit-core`

Pure, portable, `#![forbid(unsafe_code)]`. Modules and their responsibilities:

| Module | Responsibility |
| :-- | :-- |
| `schema` | The schema model, `SchemaBuilder`, and the canonical `VSC1` encode/decode. The canonical form (types sorted by name, fields by id, variants by value) gives one logical schema exactly one byte string and thus one id. |
| `hash` | Zero-dependency SHA-256; the schema id is its first 128 bits. |
| `layout` | Deterministic struct/list layout from the schema alone — fixed and popcount-indexed packed. |
| `value` + `encode` | The dynamic `Value` tree → message bytes (inline or hash-only schema transport). |
| `message` | The zero-copy reader: envelope parse, `StructReader`/`ListReader`/`Ref`, and the opt-in `Budget` traversal guard. Strings/bytes come back borrowing the buffer. |
| `resolve` | Access plans — evolution resolved once per schema pair (see §III). |
| `dump` | The self-description proof: bytes → JSON with full field names, budgeted by default. |
| `codegen` | Emits typed Rust readers/writers with the identity fast path (see §IV), plus the `verit build` emitters for the other languages (Python/TS/Go/C++). |
| `idl` | Parses the `.vsc` schema IDL into a canonical `Schema` (see §V). |
| `registry` | Content-addressed schema registry + the `VRSB` distribution bundle, for hash-only transport across services (`resolver_for` bridges a peer's hash-only message). |
| `file` | The `.verit` at-rest / `mmap` file: many 8-aligned records plus their schemas in one self-contained image, crash-safe appends committed by a CRC'd footer, stable record ids. |
| `container` | **Superseded** by `file` — the `.vertc` container, deprecated in 0.2.0 and removed in 0.3.0. Carries no schema section, so it cannot be read without an out-of-band registry. |
| `derive` | Runtime support the `#[derive(Verit)]` macro (crate `verit-derive`) expands against. |
| `wire` | Bounds-checked primitives the generated code composes; includes the budget-charging read helpers and the bulk list-write fast path. |
| `error` | The single typed `Error`; every failure on untrusted input surfaces here. |

Proof obligations live as tests in `engine/tests/`: round-trip, evolution
matrix, self-description, zero-copy/zero-alloc, dense/packed, SHA-256 vectors,
golden-vector conformance, a fuzz/robustness harness, and the traversal-budget
amplification test.

---
---

## Part III: Evolution — the resolver

`Resolver::new(writer_schema, reader_schema)` builds, per corresponding struct
pair, a table indexed by reader field → `Absent` | `{ presence bit, slot
offset, load op }`. Load ops are direct reads or register-width widenings, never
allocation. Same-schema resolution (hit via schema-id equality) is an identity
plan. Because layout is a deterministic function of the schema, knowing the
schema pair means knowing every byte offset — so after the one-time resolve,
every field read from every message is a bounds-checked indexed load. Storage
mode (sparse / dense / packed) is invisible above the wire: the reader API and
evolution rules are identical across modes, matching purely by field id.

The permitted and refused changes are enumerated in
[VERIT - Wire Specification.md §6](VERIT%20-%20Wire%20Specification.md).

---
---

## Part IV: Speed — the codegen identity fast path

`codegen::generate_rust(schema)` compiles a schema to typed Rust
readers/writers. Every message names its writer schema by hash, so the generated
`read()` compares that hash to a generation-time `SCHEMA_ID`: on a match, every
getter is a bounds-checked load at a **constant offset** (the code shape flatc
emits, but with no verifier pass and no `unsafe`); on a mismatch it falls back
to the resolver's access plans through the *same typed API*, so evolution keeps
working. For bulk scans the generated list readers validate a list's element
region once, then iterate it with no per-element bounds check. Generated code
imports from the public `verit::` crate, so it compiles for any consumer.

The **`read_bounded`** variant threads the opt-in traversal `Budget` through the
fast path — charging once per offset-follow — for amplification-safe reads of
untrusted input at ~3–10% over the trusted path.

---
---

## Part V: Authoring schemas — the `.vsc` IDL and codegen

A schema can be built three ways; all three produce the **same** canonical
`VSC1` bytes and therefore the same 128-bit id, because the id is computed from
the schema, not from how it was written. The id is the cross-language contract —
the front-ends cannot drift from the wire format.

**1. The `.vsc` IDL (the shared source of truth).** A small text grammar
(`verit-core::idl`) with explicit, never-reused field ids:

```text
dense struct Point { 1: x f64  2: y f64 }
enum Level { 0: Debug  1: Info  2: Error }
struct Order {
  1: id     u64
  2: item   string
  3: tags   list<string>
  4: origin Point
  5: level  Level
}
root Order
```

`verit build order.vsc` prints the schema id, root, and type count;
`verit build order.vsc --lang rust|python|ts|go|cpp` emits typed bindings to
stdout. The Rust output is the codegen fast path of Part IV; the Python/TS/Go/C++
outputs are classes/structs with `to_verit`/`from_verit` over each language's
dynamic runtime. Two services in different languages that compile the *same*
`.vsc` file get byte-identical wire output — verified by the id and by
`deploy/ci/emitter_conformance.sh`.

**2. Annotate your own type (single-language convenience).** When one language
owns the type and no shared file is needed: Python's `@verit` decorator reads a
`@dataclass`'s `verit_field(id, ty)` annotations and attaches `to_verit`/
`from_verit`, `_SCHEMA`, and `_SCHEMA_ID` — building the identical schema the IDL
would. Rust's `#[derive(Verit)]` (the `verit-derive` crate, behind the optional
`derive` feature so the default build stays zero-dependency) is the peer: it
generates the same schema, encoder, and decoder from a plain struct, and is
covered by `engine/tests/derive.rs`.

**3. The `SchemaBuilder` API** (what both of the above drive underneath) remains
available directly for programmatic schema construction.

Field ids are the evolution contract in every path: add fields freely, never
reuse an id for a new meaning.

---
---

## Part VI: Design rules the structure enforces

| # | Rule | Where it lives |
| :-- | :-- | :-- |
| 1 | Dependencies point down; no cycles. | Workspace graph (§1.2). |
| 2 | The engine is a dependency-free, `unsafe`-free leaf. | `verit-core` (`#![forbid(unsafe_code)]`, `std` only). |
| 3 | One public seam; the umbrella adds no logic. | `verit` re-exports `verit-core`; all `pub use` in `engine/src/lib.rs`. |
| 4 | The wire format is normative and versioned. | `VERIT - Wire Specification.md`; magic `VRT2`. |
| 5 | Cross-language agreement is a gate. | `ports/*` + `run_all.ps1` byte-diff, in CI. |
| 6 | Layout is derived, never hand-tuned. | `layout` computes every offset from the schema. |
