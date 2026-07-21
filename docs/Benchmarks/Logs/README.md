# Benchmarks / Logs

Committed benchmark run logs for Exavian Veritate — the full stdout of the
benchmark example, archived as evidence (the raw `target/` build output is
git-ignored).

## The harness

```
cargo run -p verit --release --example bench
```

One log event with 2 strings, 2 `u32`, 10 `Point{f64,f64}` structs, and 16 `u32`
codes, plus a small/medium/large **shape sweep**, measured against protobuf
(prost), Cap'n Proto, FlatBuffers, and serde_json. Each op runs in a calibrated
inner loop that grows past ≥200 ms, reporting the **best of 4** such loops in
ns/op (least-noisy sample, the standard for latency micro-benchmarks). Method and
results are written up in [../VERIT - Benchmarks.md](../VERIT%20-%20Benchmarks.md).

## Naming

```
bench - <YY-MM-DD> (<machine>).log
```

Keep one file per run so history is auditable; never overwrite an old log.

## What's here vs. what the doc reports

Absolute figures are machine-specific; **orderings are the contract**. The tables
in `VERIT - Benchmarks.md` are the 2026-07-14 **reference-machine** capture; a
re-archival of that raw log (and a refresh after the 2026-07-18 bulk list writer,
which reversed the large-record encode result) is pending. The committed log here
is a **dev-machine** run of the same harness — reproducible and post-bulk-writer,
so its encode figures reflect the current writer, not the pre-optimization ones.
Compare within a single log; do not mix figures across machines.
