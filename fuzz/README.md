# Coverage-guided fuzzing

`cargo-fuzz` / libFuzzer targets for Veritate's untrusted-input surfaces. This
directory is a **standalone workspace** (see the empty `[workspace]` in
`Cargo.toml`), so it is never built by `cargo build/test --workspace` at the repo
root and does not affect the library's zero-dependency default.

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run parse   seeds/parse    # message parse + inline-schema decode + dump_json + verify
cargo +nightly fuzz run schema  seeds/schema   # canonical schema decoder (+ canonical round-trip oracle)
cargo +nightly fuzz run container              # .vertc container reader
cargo +nightly fuzz list                       # the target list
```

Committed **seeds** (`seeds/`) prime the corpus with hostile shapes worth keeping
even after a `cargo clean` of the generated corpus — currently a deep
struct-reference chain (`deep_struct_chain`, a well-formed schema of hundreds of
distinct chained structs) that must resolve to a typed `DepthLimitExceeded`, not
a stack overflow (ADR-0012; regression-tested in `engine/tests/robustness.rs`).

Each target asserts the same invariant the in-tree harness does — **no panic,
hang, or out-of-bounds read on any input; only typed errors** — but with a
coverage-guided engine and a persistent corpus that finds paths random bytes
miss. The deterministic in-tree complement runs on every `cargo test`
(`engine/tests/robustness.rs`); these targets are the "beyond the in-tree
harness" layer.

Reproduce a finding with the artifact libFuzzer writes:

```sh
cargo +nightly fuzz run parse artifacts/parse/crash-<hash>
```
