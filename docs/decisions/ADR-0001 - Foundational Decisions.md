# ADR-0001: Foundational decisions for the Alpha

**Status:** Accepted · **Milestone:** Alpha (0.1) · **Date:** 2026-07-19
**Deciders:** Exavian Labs Team

> The one architectural decision record for Veritate's Alpha. It states the load-
> bearing choices — what the format is, how correctness is proven, the safety
> model, dependencies, licensing, and what "Alpha" commits to — and the reasoning
> behind each. Later records refine; this one sets the frame.

---

## 1. Resolve the serialization trilemma instead of picking two

**Decision.** Veritate is simultaneously **zero-copy**, **self-describing**, and
**schema-evolvable** — the three properties incumbent formats treat as mutually
exclusive.

**Why.** Zero-copy wants a fixed layout known in advance; self-description wants
metadata in the message; evolution wants indirection between what the writer
wrote and what the reader expects. They look exclusive because each pulls the
layout in a different direction. Veritate moves the indirection to a **per-schema-
pair** step: a reader compiles `(writer schema, reader schema)` **once** into a
cached access plan (`field id → byte offset + load op`), after which every read
from every message is a direct, bounds-checked indexed load. Evolution is paid
once per schema pair — not per message (protobuf tags, JSON keys) and not at build
time (FlatBuffers codegen).

## 2. The wire format is the product; implementations are proofs

**Decision.** The normative artifact is the **wire specification**. Each
implementation is written from that spec and is interchangeable; none is
privileged.

**Why.** A serialization format's value is a network effect — it is worth more the
more independent systems embed it and agree on its bytes. Treating the spec (not a
reference library) as canonical is what lets a polyglot backend trust that the
same bytes mean the same thing in every language, forever. The envelope is
versioned in its magic (`VRT2`); a future breaking change is a new major (`VRT3`)
that old decoders reject structurally, and every message carries the **128-bit
content-hash id** of its writer schema so schema confusion is infeasible.

## 3. Correctness is a demonstration, not a claim

**Decision.** Correctness is proven by **multi-implementation byte-identity**
against a frozen golden-vector corpus, enforced in CI — not asserted in prose.

**Why.** Getting several from-scratch decoders to agree on *every byte* of a
shared corpus is the hard part most formats quietly skip; here it is the evidence
that "cross-language" means the same bytes everywhere. The Alpha ships **six**
independent implementations: five (Rust, Python, C++, Go, TypeScript) form the
byte-identical *emit* matrix cross-checked in the interop suite, and a sixth — a
GnuCOBOL reader **and** writer for mainframe integration — is held to the same
golden vectors. The corpus is committed, so the agreement survives refactors.

## 4. Safe on untrusted bytes by construction

**Decision.** Untrusted input is the threat model. Every implementation is
memory-safe on arbitrary bytes; the Rust library contains **no `unsafe`**
(compiler-enforced via `#![forbid(unsafe_code)]`).

**Why.** A deserializer that can be crashed or made to read out of bounds by a
hostile message is not fit for a network boundary. The guarantees: every read is
range-checked; recursion and resolution are depth-bounded so forged offset cycles
and pathological schemas terminate with a typed error, never a stack overflow;
UTF-8 is validated; there is no count-driven allocation. On top of that sits an
**opt-in traversal budget** that caps total work against amplification (offset-
aliasing) attacks — the like-for-like of Cap'n Proto's word-traversal limit. All
of this is fuzzed. Validation is lazy and per-access, so there is no separate
"verify" pass to forget.

## 5. Zero runtime dependencies is architecture, not thrift

**Decision.** The library compiles from `std` with **no third-party crates**.

**Why.** Every wire property — layout, hashing, safety — is owned and explainable
in this repository. A dependency would outsource part of what Veritate *is*, and
its supply chain would become Veritate's. The optional `#[derive(Verit)]` macro's
build-time tooling is feature-gated and off by default, so the default build stays
dependency-free.

## 6. License: Apache-2.0

**Decision.** The format and all reference implementations are **Apache-2.0**.

**Why.** A format wins on ubiquity, so the reference stack must be frictionless to
embed — including inside closed commercial code. A source-available or copyleft
license blocks exactly the corporate adopters whose usage creates the network
effect; Apache-2.0 (permissive, OSI-approved, with an explicit patent grant that
matters for an embeddable format) removes that barrier. Value, if pursued, is
captured in tooling and services *above* the format, never by restricting it.

## 7. What "Alpha" commits to

**Decision.** The **wire format `VRT2` and its safety guarantees are stable** and
proven by the six-way byte-identity suite. The **public API surface and some
type-system surface may still evolve** before 1.0.

**Why.** The bytes are the contract others build on, so they are frozen and
CI-gated now — within `VRT2`, evolution is additive and the golden vectors are the
contract. The ergonomics (builder API, codegen shapes, IDL, per-language
authoring) are still settling, and a few features are deliberately scoped for
after Alpha (e.g. string/composite field defaults; a columnar layout for lists of
packed structs; a from-definition COBOL emitter). Pinning those now would trade
correctness-where-it-counts for premature commitment. Breaking the wire would be
`VRT3`, not a quiet change to `VRT2`.

---

*Design rationale for individual subsystems lives beside the code (each module
carries a `//!` header explaining the decision it embodies) and in the
[System Architecture](../Architecture/VERIT%20-%20System%20Architecture.md) and
[Wire Specification](../Architecture/VERIT%20-%20Wire%20Specification.md).*
