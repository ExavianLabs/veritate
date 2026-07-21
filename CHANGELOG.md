# Changelog

All notable changes to Veritate are recorded here, following
[Keep a Changelog](https://keepachangelog.com/). The crates follow semantic
versioning; the **wire format** is versioned independently in its magic bytes
(`VRT2`) and evolves additively within a major (see the
[Wire Specification](docs/Architecture/VERIT%20-%20Wire%20Specification.md)).

## [Unreleased]

## [0.1.0] — Alpha

Initial release. The wire format and its safety guarantees are stable and proven;
the public API may still evolve before 1.0 (see
[ADR-0001](docs/decisions/ADR-0001%20-%20Foundational%20Decisions.md)).

### Format
- Wire format **`VRT2`**: zero-copy, self-describing, and schema-evolvable at once
  — a 32-byte envelope carrying a 128-bit content-hash schema id, an optional
  inline canonical (`VSC1`) schema, and absolute-offset payload arena.
- Type system: `bool`, `u8..u64`, `i8..i64`, `f32`/`f64`, `string`, `bytes`,
  open `enum`, nested `struct` (sparse / dense / packed layouts), `list`, `map`,
  `union`, and custom scalar field defaults.
- Schema evolution resolved **once per (writer, reader) schema pair** into a
  cached access plan; every read is then a bounds-checked indexed load.

### Implementations
- **Six** independent implementations proven byte-identical against committed
  golden vectors: Rust (`verit`), and ports in Python, C++, Go, TypeScript, and
  a GnuCOBOL reader **and** writer for mainframe integration.

### Safety
- No `unsafe` in the Rust library (compiler-enforced with `#![forbid(unsafe_code)]`),
  zero runtime dependencies, bounds/depth/resolution limits so hostile input
  yields typed errors (never a crash), and an opt-in amplification-DoS traversal
  budget. Fuzzed.
- Schema decode is strictly canonical: a decoded schema must re-encode to
  exactly its input bytes, so one schema id corresponds to exactly one byte
  string. Non-canonical encodings — e.g. a `bool` default byte other than
  `0`/`1`, or defaults-section entries out of order or duplicated — are rejected
  rather than accepted as a second encoding of the same id. Enforced identically
  in all six implementations (the GnuCOBOL reader verifies the envelope id
  against the id re-derived from its inline schema).

### Tooling
- The `verit` CLI (`dump` / `id` / `verify` / `gen` / `build`), the `.verit`
  schema IDL, `#[derive(Verit)]`, a content-addressed schema registry +
  distribution bundle, and the `.vertc` mmap container.

### License
- Apache-2.0.

[Unreleased]: https://github.com/exavianlabs/veritate/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/exavianlabs/veritate/releases/tag/v0.1.0
