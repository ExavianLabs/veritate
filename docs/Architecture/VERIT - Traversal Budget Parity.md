# VERIT — Traversal Budget Parity

**Author:** Exavian Labs Team  
**Date:** 2026-07-18  
**Status:** Living document  
**Scope:** The per-read amplification-DoS budget, and its identical behaviour across all five implementations.  

---
---

## Why a budget exists

Veritate offsets are **absolute and may alias**: a small hostile message can
point many fields at one large sub-object, so a naive full read can do work
super-linear in the message's own size. Memory safety (bounds, depth, and
allocation limits) always holds — a read never panics or touches out-of-bounds
memory — but *total work* is separately capped by an opt-in **traversal
budget** (Wire Specification §5.2).

The budget is the guard you reach for on **untrusted input**. Trusted data skips
it and pays nothing (the unbounded path is byte-for-byte the same reads without
the accounting).

## The parity contract

Every port implements the **same** budget, to the byte. A conforming
implementation MUST:

1. **Charge every buffer access through one funnel.** Each byte a read touches
   through the message buffer is charged before/at the read. Because an aliased
   sub-object is charged again on every visit, total work is capped no matter
   how offsets alias.

2. **Trip with a typed error, never a panic or hang.** When a charge would take
   `remaining` below zero, the read fails with the port's
   *traversal-budget-exceeded* error (`Error::TraversalBudgetExceeded` in Rust,
   an equivalent typed error elsewhere).

3. **Use the same default limit.** `suggested_budget = max(64 KiB, 64 × message
   length)`. It scales with legitimate size (a well-formed message touches ~its
   own size once) and caps amplification at ~64× the bytes on the wire.

4. **Offer the same three entry points.** An unbounded root open (trusted,
   zero-cost); a bounded root open that carries the budget into every child
   reader; and a `verify` that walks the whole message once under the budget —
   check untrusted bytes once, and if it returns cleanly a subsequent single
   full read cannot exceed the budget.

These are not four coincidences: the charge **points** are fixed by the wire
spec (a scalar charges its width; a string/bytes/list follow charges the offset
word plus the payload/element region; a packed struct charges its bitmap), so
the same message consumes the same budget in every language. The five-language
interop harness (`deploy/ci/run_all.ps1`) already proves the reads
themselves agree byte-for-byte; identical charge points on identical reads means
identical budget accounting.

## The API in each language

Same model everywhere — a `Budget` holding a `remaining` count, a `charge` that
throws/returns on exhaustion, a bounded root open, and `verify`:

| | Construct budget | Bounded open / verify | Default limit |
| :-- | :-- | :-- | :-- |
| **Rust** | `Budget::new(limit)` | `msg.root_bounded(&r, &b)` · `msg.verify(&r, &b)` | `msg.suggested_budget()` |
| **Python** | `Budget(limit)` | `msg.root_bounded(r, b)` · `msg.verify(r, b)` | `msg.suggested_budget()` |
| **C++** | `Budget budget(limit)` | `msg.root_bounded(r, &b)` · `msg.verify(r, &b)` | `msg.suggested_budget()` |
| **Go** | `NewBudget(limit)` | `msg.RootBounded(r, b)` · `msg.Verify(r, b)` | `msg.SuggestedBudget()` |
| **TypeScript** | `new Budget(limit)` | `msg.rootBounded(r, b)` · `msg.verify(r, b)` | `msg.suggestedBudget()` |

In every port an absent/`nil`/`undefined`/`None` budget means **unbounded** —
the trusted, zero-cost path. `dump_json` is budgeted by default in all five (it
walks the whole message, so it opens under `suggested_budget()`), which is why a
crafted offset-aliasing message trips the budget instead of doing super-linear
work when you dump it.

## How each port keeps parity honest

- **Rust** — `verit_core::message`: every buffer read funnels through
  `get_slice`, which charges before slicing. Fuzzed on every `cargo test`
  (`engine/tests/robustness.rs`) under both a generous and a deliberately
  tiny budget, and further by the coverage-guided `fuzz/` targets.
- **Ports** — each port routes all reads through its `charge()` +
  bounds-checked load (`load_at` / `loadAt` / `loadAt`), mirroring the Rust
  funnel, and ships the same `suggested_budget` formula and `verify` walk. Their
  unit suites include amplification cases; the interop matrix re-checks that the
  reads (and therefore the charges) match Rust for the shared corpus.
