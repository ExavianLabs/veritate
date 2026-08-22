# Exavian Veritate: Introduction and Vision

**Author:** Exavian Labs Team  
**Date:** 2026-07-14  
**Status:** Official  
**Scope:** Exavian Veritate Foundations

---
---

## Abstract

Exavian Veritate (VERIT) is a binary serialization format, written in pure Rust
with **zero runtime dependencies** and **no `unsafe`**, that is simultaneously
**zero-copy**, **self-describing**, and **schema-evolvable** — three properties
the incumbent formats treat as mutually exclusive. Its correctness is not a
promise but a demonstration: the wire format has five independent
implementations (Rust, Python, C++, Go, TypeScript) that agree byte-for-byte,
each verified against the others and against committed golden vectors. A sixth —
a GnuCOBOL reader **and** writer — is held to those same vectors, so the format
is proven from a modern polyglot backend all the way down to the mainframe.

VERIT is not a wrapper over an existing format or a codec bound to one language.
The wire format is the product; the implementations are interchangeable proofs
of it. The public surface is one umbrella crate (`verit`) over an internal
engine (`verit-core`); the concrete crate map is in
[VERIT - System Architecture.md](VERIT%20-%20System%20Architecture.md), and the
normative byte layout is in
[VERIT - Wire Specification.md](VERIT%20-%20Wire%20Specification.md).

---
---

## Part I: What VERIT Is

### 1.1 Three properties at once

Every mainstream format picks two of three:

| Format | Zero-copy | Self-describing | Evolvable |
| :-- | :-- | :-- | :-- |
| FlatBuffers / Cap'n Proto | ✅ | ❌ (needs external schema) | ✅ (append-only) |
| JSON / CBOR | partial | ✅ | ❌ (no stable identity) |
| Protobuf / Avro | ❌ (sequential parse) | container only | ✅ |

They look exclusive because zero-copy wants a *fixed layout known in advance*,
self-description wants *metadata in the message*, and evolution wants
*indirection between what the writer wrote and what the reader expects*. VERIT
resolves it by moving the indirection to a **per-schema-pair** step: a reader
compiles `(writer schema, reader schema)` once into a cached access plan of
`field id → byte offset + load op`, after which every read from every message is
a direct indexed load. The cost of evolution is paid once, not per message and
not at build time.

### 1.2 Correctness as a demonstrated property

VERIT treats cross-language correctness the way test suites treat behavior:
proven, not asserted. Five from-scratch implementations produce identical bytes
and schema ids for a shared corpus spanning every scalar type, strings, bytes,
open enums, nested structs, lists, and all three struct storage modes; each
implementation decodes and re-encodes the others' output unchanged; and the
corpus is frozen as committed golden vectors so the agreement survives
refactors. Getting five decoders to agree on every byte is the hard part most
formats quietly skip — here it is the load-bearing evidence that
"cross-language" means the same bytes everywhere, forever.

### 1.3 Safe against untrusted bytes

Untrusted input is the threat model for any deserializer. VERIT is memory-safe
on arbitrary bytes — no `unsafe`, every read bounds-checked, recursion and
offset-cycles depth-bounded, invalid UTF-8 refused, no count-driven allocation —
and it adds an opt-in **traversal budget** that caps total work against
amplification (offset-aliasing) attacks. All of this is enforced and fuzzed in
every implementation. The precise guarantee is in
[VERIT - Wire Specification.md §5](VERIT%20-%20Wire%20Specification.md).

---
---

## Part II: What VERIT Is Not

### 2.1 Not a binding

VERIT links no third-party serialization library and, in the library itself, no
Rust crates either — it compiles from `std`. Every wire property is owned and
explainable in this repository.

### 2.2 Not the smallest format on the wire

VERIT spends bytes on absolute offsets and a 32-byte self-describing envelope to
buy constant-time random access and carried schema identity. Protobuf is more
compact on small-integer-heavy data; VERIT says so plainly in the benchmarks.
The trade is deliberate: O(1) access to any field without decoding the whole
message.

### 2.3 Not frozen against change

The wire format is versioned in its own magic bytes (`VRT2`); a future breaking
change is a new major (`VRT3`) that old decoders reject structurally. Within a
major version, evolution is append-only and the golden vectors are the contract.

---
---

## Part III: The Frontier

The Alpha delivers the core bet — a format genuinely zero-copy, self-describing,
and evolvable at once, proven across **six** independent implementations — along
with the surface built on it: a content-addressed **schema registry** and
distribution bundle for multi-service deployments, the **`.verit` file** for
data at rest — one self-contained, `mmap`-able file holding many messages with
their schemas, crash-safe to append to and stable to reference — the richer
type system (**maps**, **unions**,
custom scalar **defaults**), and a bulk list-write encode path. The frontier
beyond Alpha is deliberately small: string/bytes/composite field defaults; a
columnar layout for lists of packed structs; and a from-definition COBOL emitter
(the COBOL port already reads **and** writes, via transcode) — then the 1.0 work
of publishing and ecosystem. The long-range plan lives in the project workspace;
the published record of what exists lives beside this document.

---
---

## Part IV: Design Principles

| # | Principle | Implication |
| :-- | :-- | :-- |
| 1 | **The wire format is the product.** | The five implementations are interchangeable proofs of one normative spec; the spec is versioned and canonical. |
| 2 | **Correctness is demonstrated, not asserted.** | Byte-identity across languages and frozen golden vectors are CI gates, not marketing. |
| 3 | **Zero-copy by construction.** | Layout is a deterministic function of the schema; reads are bounds-checked indexed loads with no parse and no allocation. |
| 4 | **Evolution is paid once.** | Indirection compiles into a per-schema-pair access plan, not per-message tags or build-time codegen. |
| 5 | **Safe on untrusted bytes.** | No `unsafe`; bounds/depth/allocation limits; an opt-in traversal budget against amplification. Fuzzed in every implementation. |
| 6 | **Honest measurement.** | Every performance claim carries its method and names where a competitor wins (protobuf is more compact on the wire). |
| 7 | **One public seam.** | Consumers depend only on `verit`; all re-exports live in the umbrella, so the engine is swappable from one edit point. |
| 8 | **Zero dependencies is architecture.** | The library compiles from `std`; a dependency would outsource what VERIT *is*. |
| 9 | **The why lives next to the code.** | Every module carries a `//!` header explaining the design decision it embodies. |
