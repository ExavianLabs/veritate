# Exavian Veritate: Reporting Issues

**Author:** Exavian Labs Team  
**Date:** 2026-07-14  
**Status:** Official  
**Scope:** Exavian Veritate Governance

---
---

## Abstract

Exavian Veritate (VERIT) issues fall into three classes with different evidence
requirements: **correctness defects** (a value round-trips wrong, or two
implementations disagree), **interop / conformance breaks** (an implementation
diverges from the wire specification or the golden vectors), and **performance
regressions**. This document states what to include in each so it reproduces on
first contact.

For anything exploitable on untrusted input, see
[VERIT - Security Policy.md](VERIT%20-%20Security%20Policy.md) — do not open a
public issue for those.

---
---

## Part I: Correctness Defects

A value decodes wrong, a round-trip loses data, or a decoder panics/errors on
input it should accept.

### 1.1 What to include

1. **A minimal reproduction** — ideally a failing test: build a schema + value,
   encode, and assert the decoded value or `dump_json` output.
2. **The exact bytes.** Attach the offending message as hex; wire bugs are
   usually edge cases (empty structs, absent fields, zero-length lists, the
   packed popcount path, a struct mode boundary).
3. **Which implementation(s)** and versions — a bug may be in one port and not
   the others (that is itself the finding). Note the language toolchain version.

### 1.2 Severity

Silent wrong-value bugs are the highest severity — above panics — because they
corrupt data downstream. Say so plainly in the title.

---
---

## Part II: Interop / Conformance Breaks

Two implementations produce different bytes for the same value, an
implementation cannot read another's output, or output diverges from the
committed golden vectors.

### 2.1 What to include

1. **The case and the two byte strings** (hex), plus which implementation
   produced each.
2. **The `run_all.ps1` section that fails** (a cross-verify pair, or the
   byte-identity diff), or the failing `golden_vectors` assertion.
3. Whether the divergence is in **encoding** (byte-identity) or **decoding**
   (one side won't read the other) — the wire spec (§4.4) defines what is and
   isn't guaranteed to be byte-identical.

A conformance break is measured against
[VERIT - Wire Specification.md](../Architecture/VERIT%20-%20Wire%20Specification.md);
if the spec is ambiguous, that ambiguity is itself the bug.

---
---

## Part III: Performance Regressions

A read or write path is measurably slower than a prior version or the published
numbers.

### 3.1 What to include

1. **Both measurements** — the version pair and the two `bench` outputs.
2. **One coherent run.** Report all figures from a single benchmark process;
   encode is allocator- and thermal-sensitive and drifts under sustained load
   (see the methodology in
   [../Benchmarks/VERIT - Benchmarks.md](../Benchmarks/VERIT%20-%20Benchmarks.md)).
3. **Machine state** — CPU model, whether the machine was otherwise loaded.

### 3.2 What counts as a regression

Run-to-run noise is real (~3–5% on reads, more on encode). A report should show
a stable delta or a reproducible cliff, not a single slow run.
