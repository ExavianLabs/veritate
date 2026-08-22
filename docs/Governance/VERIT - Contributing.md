# Exavian Veritate: Contributing

**Author:** Exavian Labs Team  
**Date:** 2026-07-14  
**Status:** Official  
**Scope:** Exavian Veritate Governance

---
---

## Abstract

Exavian Veritate (VERIT) is a wire format whose value is **verified behavior**:
six implementations that agree byte-for-byte, memory-safe on untrusted input,
with an honest benchmark record. Contributions are held to that standard — a
change to the wire format touches every implementation and the frozen golden
vectors, and a performance change carries measured numbers.

This document defines how to set up, what a contribution must include, and how
changes are reviewed and merged.

---
---

## Part I: Ground Rules

### 1.1 The zero-dependency covenant

The library (`verit-core`, `verit`) compiles from `std` alone and contains **no
`unsafe`**. A contribution that adds a runtime dependency to the library, or
introduces `unsafe`, will be declined regardless of its other merits —
reimplement the capability natively. (Dev-dependencies for the benchmark
contenders and the CLI are the only sanctioned exceptions, and they never enter
the library's dependency graph.)

### 1.2 The wire format is a contract

The byte layout is specified in
[VERIT - Wire Specification.md](../Architecture/VERIT%20-%20Wire%20Specification.md)
and frozen by the committed golden vectors (`engine/tests/vectors/`). Any
change to encoding, layout, or the canonical schema form is a **wire change**:

- It must be reflected in all six implementations (`engine` + `ports/*`).
- It must keep the six implementations byte-identical (the interop matrix stays
  green, and the COBOL reader/writer still reproduces the golden vectors).
- If it is not backward-compatible within `VRT2`, it is a new major version —
  discuss it in a decision record first (see [../decisions/](../decisions/);
  `ADR-0001` sets the format).

### 1.3 Licensing of contributions

VERIT is licensed under the **Apache License 2.0** (see [LICENSE](../../LICENSE)).
Inbound follows outbound: unless you state otherwise in writing, any contribution
you submit for inclusion is provided under the Apache-2.0 terms (License §5),
including its patent grant — no separate CLA is required. Please sign off your
commits (`git commit -s`, a [Developer Certificate of Origin](https://developercertificate.org)
attestation) to certify you have the right to contribute the work.

### 1.4 Design principles

The full set is in
[VERIT - Introduction and Vision.md](../Architecture/VERIT%20-%20Introduction%20and%20Vision.md),
Part IV. The ones a contributor touches most:

| # | Principle | Implication |
| :-- | :-- | :-- |
| 1 | **The wire format is the product.** | Behavior is defined by the spec; the implementations conform to it, not the reverse. |
| 2 | **Correctness is demonstrated.** | New behavior lands with tests; wire behavior lands byte-identical across all six implementations + a golden vector. |
| 3 | **Safe on untrusted bytes.** | No `unsafe`; every new read path is bounds-checked and covered by the fuzz harness; amplification stays budget-bounded. |
| 4 | **Honest measurement.** | A performance claim without a benchmark run is a hypothesis; name where a competitor still wins. |
| 5 | **One edit point for the public API.** | Crate-boundary re-exports live only in `engine/src/lib.rs`. |
| 6 | **The why lives in the code.** | Every module carries a `//!` header explaining its design decision. |

---
---

## Part II: Development Workflow

### 2.1 Setup

Stable Rust (pinned in `rust-toolchain.toml`) builds the engine, tests, and CLI:

```sh
git clone <repository-url> && cd veritate
cargo test --workspace
```

The five ports need their own toolchains only to run their suites and the
interop matrix (Python, a C++17 compiler such as `zig c++`, Go, Node ≥ 22.6, and
GnuCOBOL for the COBOL reader/writer).

### 2.2 The verification gate

Every change must pass, locally, what CI enforces:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace           # engine, golden vectors, fuzz, codegen conformance
cargo run -p verit --example gen # regenerate codegen output if the generator changed
```

A **wire change** additionally requires the full cross-language proof:

```sh
pwsh deploy/ci/run_all.ps1   # 5 unit suites + 5×5 interop + byte-identity diff
```

### 2.3 Benchmarking

Changes to a read/write path carry benchmark evidence:

```sh
cargo run -p verit --release --example bench
```

Report numbers from a single run (encode is allocator/thermal-sensitive; see the
methodology in [../Benchmarks/VERIT - Benchmarks.md](../Benchmarks/VERIT%20-%20Benchmarks.md)),
and update that document if orderings change.

### 2.4 Commit and PR conventions

- One logical change per commit; the body states *what changed and why*,
  including measured numbers for performance work.
- PRs against `main`; CI (fmt, clippy `-D warnings`, tests, and — for wire
  changes — the interop matrix) must be green.
- New public API requires doc comments; new modules require a `//!` header.
- New crate-boundary re-exports go **only** in the umbrella.

---
---

## Part III: What to Work On

### 3.1 Known gaps

The one standing wire trade is **size**: protobuf is more compact on
small-integer-heavy data (Veritate spends bytes on absolute offsets and a
self-describing envelope to buy O(1) random access — a deliberate trade, see the
benchmark record). The post-Alpha type-system items are string/bytes/composite
field **defaults** (v1 permits scalar defaults only) and a **columnar layout for
lists of packed structs**; on the ports, the COBOL implementation reads and
writes today via transcode but does not yet have a **from-definition emitter**
(a native schema+value authoring front-end). On the `.verit` file, the Rust
engine is shipped and the **ports currently read nothing** — a reader is
required of every implementation to be conformant, and is the most useful place
to contribute today. The schema registry, the `.verit` file format, maps,
unions, scalar defaults, the bulk list-write encode path, and coverage-guided
fuzzing are **shipped**, not backlog; the `.vertc` container is deprecated and
removed in 0.3.0.

### 3.2 Larger directions

The published design lives in [../Architecture/](../Architecture/). Open an
issue — and, for anything subsystem-sized or wire-affecting, an ADR — before
starting, so design is agreed first.
