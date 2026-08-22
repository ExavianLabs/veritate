# Exavian Veritate: `.verit` File Benchmarks

**Author:** Exavian Labs Team  
**Date:** 2026-08-22  
**Status:** Official  
**Scope:** Exavian Veritate — `.verit` file open, append, and lookup costs

---
---


The curves a user would otherwise discover the hard way. Reproduce with:

```sh
cargo run --release -p verit --example filebench
```

Dev machine, Linux 6.8, release profile (fat LTO). Absolute numbers move with
hardware; the **shapes** are what matter, and they are properties of the format.

---

## 1. `open()` is linear, and cheap

`open` validates every index entry up front — that is what makes every later
record access bounds-free (spec §6).

| records | file | open | per record |
| --: | --: | --: | --: |
| 100 | 11 K | 2.4 µs | 24 ns |
| 1,000 | 117 K | 15.5 µs | 15 ns |
| 10,000 | 1.1 M | 156 µs | 16 ns |
| 100,000 | 11.4 M | 1.67 ms | 17 ns |

Flat at ~16 ns/record, so opening is `O(records)` with a very small constant.
A 100,000-record file is ready to read in under two milliseconds.

## 2. Batch your commits — and the reason is not what you would guess

10,000 records, varying how many are committed at once:

| records per commit | commits | total | per record |
| --: | --: | --: | --: |
| 1 | 10,000 | 25.5 s | 2.55 ms |
| 10 | 1,000 | 2.83 s | 283 µs |
| 100 | 100 | 301 ms | 30 µs |
| 1,000 | 10 | 29.9 ms | 3.0 µs |
| 10,000 | 1 | 7.6 ms | 762 ns |

A 3,350× spread. Committing per record is unusable at any scale.

The obvious explanation is the index rewrite: a commit rewrites the whole index
(spec §7.1), so `N` commits of one record is `O(N²)` index bytes. **That is not
what dominates here.** Read the table by *commit* instead of by record and the
cost is flat at ≈2.5–3 ms per commit regardless of how big the index was. That
is fsync latency — two per commit, by design, and the price of the crash-safety
guarantee.

## 3. Where the index rewrite *does* start to matter

One 1,000-record commit against a file that already holds N:

| existing records | index bytes rewritten | commit |
| --: | --: | --: |
| 0 | 39 K | 2.0 ms |
| 10,000 | 429 K | 2.2 ms |
| 50,000 | 1.9 M | 6.9 ms |
| 200,000 | 7.9 M | 26.9 ms |

So there **is** a crossover, at roughly **30,000–50,000 records** (~1–2 MB of
index). Below it, durability dominates and the index rewrite is invisible. Above
it, the rewrite takes over and grows linearly.

### What follows from that

This is the measurement that was supposed to decide whether the format needs
**index-segment chaining** — turning `O(N)` appends into `O(1)`-amortised. The
answer is **no**, for two reasons:

1. **Below the crossover it would buy nothing.** Two fsyncs per commit are the
   floor, and chaining does not remove them.
2. **Above the crossover, the format already has a better answer.** Spec §9.1
   says large logs are served by **segmented files** — many `.verit` files under
   a naming convention — because that is also the only way to make retention
   cheap. Segmentation keeps each file's index small, so it avoids this
   crossover as a side effect. Building chaining as well would be a second
   mechanism for a problem the first one already solves, at the cost of a
   `required_features` bit and a more complex reader in six languages.

The practical guidance is therefore: **batch commits, and segment large logs.**
Both were already the recommendation; this measures why.

## 4. Reads

100,000-record file:

| operation | cost |
| :-- | --: |
| `find_by_id` (binary search over the index) | 166 ns |
| `records_after`, 1,000-record tail | 1.7 µs |
| `get(i)` (zero-copy sub-slice) | 11 ns |

`find_by_id` at 166 ns over 100,000 records is the logarithmic behaviour the
sorted-id invariant buys (spec §6.1). `get` at 11 ns is a bounds-free slice —
no parse, no copy, no allocation.

---

## Honest limits of this record

- One machine, one filesystem. fsync latency varies enormously across storage;
  on a device with faster sync the crossover in §3 moves *earlier*, not later.
- Section 2's totals include encoding the records, which is why the largest
  batch is not exactly ten times the next.
- No comparison against SQLite or Parquet yet. Those are different shapes of
  thing and a fair harness is its own piece of work; publishing an unfair one
  would be worse than publishing none.
