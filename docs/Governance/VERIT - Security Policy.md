# Exavian Veritate: Security Policy

**Author:** Exavian Labs Team  
**Date:** 2026-07-14  
**Status:** Official  
**Scope:** Exavian Veritate Governance

---
---

## Abstract

Exavian Veritate (VERIT) is a deserializer, so its threat model is **untrusted
bytes**. The library contains no `unsafe`, so classic memory-corruption CVEs are
out of reach in the Rust engine by construction — but a decoder can still be
attacked through *what it does with adversarial input*: out-of-bounds intent,
unbounded recursion or allocation, and work-amplification. This document defines
what counts as a security issue and how to report one privately.

---
---

## Part I: Scope

### 1.1 In scope

- **Memory-unsafety reachable from the safe API.** The Rust engine forbids
  `unsafe`; any way for safe code to read or write out of bounds — in any of the
  six implementations — is in scope. (In C++ this includes the header-only
  reader; in Go/TS/Python it means an escape that is not a typed error; in the
  COBOL reader/writer it means an oversized or malformed schema/message that
  overruns a fixed table instead of being refused with a typed error.)
- **Denial of service by amplification.** A crafted message whose absolute
  offsets alias so that a bounded read (`root_bounded` / `verify`) exceeds its
  `Budget`, or an unbounded read does work super-linear in the message size
  *without* the documented size cap — see
  [VERIT - Wire Specification.md §5.2](../Architecture/VERIT%20-%20Wire%20Specification.md).
- **Unbounded recursion or allocation** on adversarial input (a forged offset
  cycle that is not depth-bounded; a count that drives allocation).
- **Schema confusion** — any way to make a message of one schema decode as
  another despite the 128-bit content-hash id.
- **A panic, hang, or non-typed error** on any byte sequence through the parse /
  decode / dump surface.

### 1.2 Out of scope

- Behavioral bugs that are not security-relevant (see
  [VERIT - Reporting Issues.md](VERIT%20-%20Reporting%20Issues.md)).
- Resource use the caller explicitly sized (e.g. decoding a legitimately huge
  message you chose to accept without a size cap).
- Timing side channels — VERIT makes no constant-time claims.

---
---

## Part II: Reporting

Report privately to **labs@exavian.com** with subject `[VERIT SECURITY]`.
Include a minimal reproduction — ideally a failing test or a hostile byte buffer
(hex) — the implementation(s) affected, and your assessment of reachability from
the safe API.

You will receive an acknowledgment within 7 days. Please allow a fix and a
released version before public disclosure; credit is given in the release notes
unless you ask otherwise.

---
---

## Part III: Hardening Practices

| # | Practice | Where |
| :-- | :-- | :-- |
| 1 | No `unsafe` in the library | `verit-core` is `#![forbid(unsafe_code)]`; the other implementations are memory-safe by language or (C++) bounds-check every read. |
| 2 | Every read is bounds-checked | All buffer access funnels through checked helpers; a bad offset is a typed error, never a wild read. |
| 3 | Depth-bounded recursion | Schema decode, `dump_json`, and `verify` cap nesting so a forged offset cycle terminates. |
| 4 | No count-driven allocation | Readers are lazy; a 4-billion-element list header allocates nothing on its own. |
| 5 | UTF-8 validated | Invalid UTF-8 in a string field or schema name is refused as a typed error, in all five implementations. |
| 6 | Amplification budget | An opt-in `Budget` caps total bytes touched; `dump_json` is budgeted by default. |
| 7 | Cryptographic schema id | 128 bits of SHA-256 over the canonical schema — a schema-confusion guard. |
| 8 | Fuzzed on hostile input | Each implementation ships a robustness harness throwing tens of thousands of mutated/random buffers, asserting no panic/hang and only typed errors. The C++ suite is checked under UBSan. |

These practices describe the **five full implementations** (Rust, Python, C++,
Go, TypeScript). The sixth — the GnuCOBOL reader/writer for mainframe integration
— is memory-safe on hostile input (bounds-checked, and depth/capacity-guarded so
an oversized or malformed schema is refused with a typed error and non-zero exit,
never a table overflow) but does not implement the opt-in amplification budget or
exhaustive UTF-8 validation; it is a minimal reader, not the full safe-read API.

The precise meaning of "safe" — and the boundary between the always-on memory
safety and the opt-in amplification bound — is in
[VERIT - Wire Specification.md §5](../Architecture/VERIT%20-%20Wire%20Specification.md).
