# Exavian Veritate: Releasing

**Author:** Exavian Labs Team  
**Date:** 2026-07-14  
**Status:** Official  
**Scope:** Exavian Veritate Governance

---
---

## Versioning

All crates share one version, set once in `[workspace.package]` and in the
`[workspace.dependencies]` version requirements at the root `Cargo.toml`. Bump
together. The **wire** version (the `VRT2` envelope magic) is independent of the
crate version and changes only on a breaking format change (§ Wire Specification
§1); a crate bump does not imply a wire bump.

## Pre-flight

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                 # engine, golden vectors, fuzz, codegen conformance
cargo test --workspace --release
cargo run -p verit --example gen       # codegen output committed and current
pwsh deploy/ci/run_all.ps1      # five-language interop + byte-identity
cargo run -p verit --release --example bench   # sanity: no perf cliffs
cargo package -p verit --no-verify --allow-dirty
```

Update `docs/Benchmarks/VERIT - Benchmarks.md` (and the committed
`benchmark-report.html`) if numbers moved.

## Publish order

A dependency must exist on the registry before its dependents — and crates.io
validates **optional** deps too, so `verit` cannot publish until `verit-derive`
is on the registry (even though it is off by default). `verit-core` and
`verit-derive` are "internal" (depend on `verit`, not them) but must be published
because `verit` depends on them and crates.io forbids path-only deps. Publish
leaves first, in this order:

```sh
cargo publish -p verit-core     # the engine (internal, but must be on the registry)
cargo publish -p verit-derive   # the derive proc-macro (internal; `verit`'s optional dep)
cargo publish -p verit          # the public umbrella
cargo publish -p veritate       # the full-name alias (`pub use verit::*`)
cargo publish -p verit-cli      # the `verit` binary
```

The ports release into their own ecosystems — Python to PyPI, TypeScript to npm,
Go as a module tag; the header-only C++ port and the COBOL reader/writer are
vendored (a single file each). All are cut from the same commit so every
implementation speaks the identical wire version.

## After publishing

1. Tag: `git tag v<version> && git push --tags`.
2. License is **Apache-2.0** for every version — permissive and stable, so there
   is no per-release license bookkeeping (no BSL Change Date to advance). Keep the
   `LICENSE`/`NOTICE` copyright year current and the SPDX `license` field
   (`Apache-2.0`) consistent across the workspace `Cargo.toml`, the npm
   `package.json`, and any PyPI/Go packaging.
