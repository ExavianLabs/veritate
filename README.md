# Exavian Veritate

> One serialization format that is actually all three things at once —
> **zero-copy**, **self-describing**, and **schema-evolvable** — with no
> `unsafe`, and one wire spec implemented byte-for-byte across six independent
> implementations.

`verit` is a binary serialization format that refuses the usual pick-two
trilemma. Reads are bounds-checked indexed loads straight out of the buffer
(no parse step, no allocation); every message carries the 128-bit content hash
of its writer schema and can embed the schema inline; and fields are matched by
stable numeric IDs so schemas evolve without breaking old readers. The
indirection that evolution needs is paid **once per (writer, reader) schema
pair** — compiled into a cached access plan — not per message and not at build
time.

**The load-bearing claim is verifiable, not aspirational.** The format has five
independent implementations (Rust, Python, C++, Go, TypeScript), each written
from the [wire specification](docs/Architecture/VERIT%20-%20Wire%20Specification.md)
alone. For a shared corpus they produce **byte-for-byte identical** messages and
schema ids, each reads and re-encodes the others' output, and the same cases are
frozen as committed golden vectors. A **sixth** implementation — a GnuCOBOL
reader **and** writer for mainframe integration — is held to those same vectors:
it reproduces every message byte-for-byte and re-derives each 128-bit schema id
from scratch (its own from-scratch SHA-256). See
[VERIT - Introduction and Vision](docs/Architecture/VERIT%20-%20Introduction%20and%20Vision.md).

---

## Repository layout

One public umbrella crate; docs as build evidence.

```
veritate/
├── workspace/    # DEV ONLY — roadmap, checklists, ADRs. NOT git-tracked.
├── docs/         # PUBLIC docs — architecture (incl. the wire spec), governance, benchmarks.
├── engine/       # The umbrella crate `verit` + internal crates: verit-core (engine), verit-cli (the `verit` tool).
├── ports/        # The five non-Rust implementations: python, cpp, go, ts, cobol (the byte-identity proof).
├── settings/     # .toml knobs (benchmark params, defaults) — change behavior without code.
├── deploy/       # Dockerfile, CI, and the run_all cross-language proof harness.
├── fuzz/         # cargo-fuzz targets (standalone workspace).
├── Cargo.toml    # Root virtual workspace.
├── rust-toolchain.toml
└── rustfmt.toml
```

**One public crate.** Consumers depend only on the umbrella `verit`
(`engine`), which re-exports the internal `verit-core` engine. All
crate-boundary re-exports live in `engine/src/lib.rs`, so the engine can be
split or rewritten from one edit point. Detail in
[VERIT - System Architecture](docs/Architecture/VERIT%20-%20System%20Architecture.md).

## Build & use

```bash
cargo test --workspace        # engine tests, golden vectors, fuzz, codegen conformance
cargo run -p verit --release --example bench    # vs protobuf, Cap'n Proto, FlatBuffers, JSON
```

```rust
use verit::prelude::*;

let schema = SchemaBuilder::new()
    .add_struct("Person", vec![(1, "name", Dt::Str), (2, "age", Dt::U8)])
    .build("Person")?;
let bytes = encode(&schema, &Value::Struct(vec![
    (1, Value::str("Ada")), (2, Value::U8(36)),
]), SchemaMode::Inline)?;
assert_eq!(dump_json(&bytes)?, r#"{"name":"Ada","age":36}"#);   // bytes alone, self-describing
# Ok::<(), verit::Error>(())
```

The `verit` command-line tool (`cargo install --path engine/crates/verit-cli`):

```bash
verit dump   msg.bin    # render a message as JSON, from its bytes alone
verit id     msg.bin    # print the 128-bit schema id
verit verify msg.bin    # amplification-bounded full walk; ok / the error
verit gen    msg.bin    # emit a typed Rust reader/writer for the message's schema
verit build  order.verit               # compile a .verit IDL: print its schema id
verit build  order.verit --lang ts     # emit typed bindings (rust|python|ts|go|cpp) to stdout
```

**A shared schema for a polyglot backend.** Write the contract once as a
`.verit` file; every language compiles it to the *same* 128-bit id, so their wire
bytes are identical by construction:

```text
dense struct Point { 1: x f64  2: y f64 }
struct Order { 1: id u64  2: item string  3: origin Point }
root Order
```

`verit build order.verit --lang <rust|python|ts|go|cpp>` emits typed bindings for
any of the five languages — the Rust generator produces the codegen fast-path
reader/writer; the others produce classes/structs with `to_verit`/`from_verit`
over their dynamic runtime. All five embed the same canonical schema and 128-bit
id, so their bytes are identical by construction (proven by
`deploy/ci/emitter_conformance.sh`). When one language owns the type and no
shared file is needed, annotate the type in place instead: Python's `@verit`
decorator, or Rust's `#[derive(Verit)]` (behind the optional `derive` feature, so
the default build stays zero-dependency). See
[VERIT - System Architecture](docs/Architecture/VERIT%20-%20System%20Architecture.md) Part V.

The implementations and their interop matrix live in [ports/](ports/) — the
five-language emit matrix (`pwsh deploy/ci/run_all.ps1`) plus the GnuCOBOL
reader/writer, whose read + write conformance runs via
`ports/cobol/conformance.sh`.

**A reference integration.** `cargo run -p verit --features derive --example
eventstore` runs a small append-only event store that dogfoods the enterprise
surface end to end — `#[derive(Verit)]` event types, a content-addressed schema
registry + distribution bundle between "services", a `.vertc` container read
back zero-copy, and a legacy hash-only event resolved across schema versions.

## Documentation

- **Architecture** — [Introduction and Vision](docs/Architecture/VERIT%20-%20Introduction%20and%20Vision.md),
  [System Architecture](docs/Architecture/VERIT%20-%20System%20Architecture.md),
  [Wire Specification](docs/Architecture/VERIT%20-%20Wire%20Specification.md) (normative)
- **Governance** — [Contributing](docs/Governance/VERIT%20-%20Contributing.md) (+ Releasing, Reporting Issues, Security Policy)
- **Benchmarks** — [Benchmarks](docs/Benchmarks/VERIT%20-%20Benchmarks.md) (method, results, honest losses)

## License

Apache License 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE). A permissive,
OSI-approved open source license with an explicit patent grant: use it freely,
including in closed commercial products, no strings attached.
