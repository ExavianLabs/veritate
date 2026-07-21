# ports — the independent implementations

The non-Rust implementations of the Exavian Veritate wire format. Four of them
(`python`, `cpp`, `go`, `ts`) together with the Rust engine
(`engine/crates/verit-core`) are the **five** whose mutual byte-for-byte
*emit* agreement is the format's central proof; a **sixth**, `cobol` (a reader
**and** writer for mainframe integration), is held to the same frozen golden
vectors — it reproduces every message byte-for-byte and re-derives each schema id
from scratch (details below).

```
ports/
├── python/   # veritate.py     — pure standard library (hashlib, struct), single file
├── cpp/      # veritate.hpp     — header-only C++17, SHA-256 inline, true zero-copy reads
├── go/       # veritate.go      — standard library only (crypto/sha256)
├── ts/       # veritate.ts      — no dependencies, runs under Node type-stripping
└── cobol/    # veritdump.cob    — GnuCOBOL reader + writer, for mainframe integration
```

The **cobol** port is a sixth from-scratch implementation, read **and** write, for
COBOL adopters that both consume and produce Veritate messages. It proves itself
against the same golden vectors: it reproduces each vector's `dump_json` and
schema id (read) and re-serializes each message byte-for-byte (write). The writer
reconstructs the **whole** message from the decoded schema and values — header,
canonical `VSC1` schema, the 128-bit id from a from-scratch COBOL **SHA-256**, and
the value arena — copying nothing from the source but leaf data (its `genid` mode
re-derives the schema id independently, and the harness checks it). The one piece
still open is a COBOL-native schema+value **authoring** front-end: today the
"definition" it emits from is a decoded message, so it round-trips rather than
originating messages from an IDL. See [cobol/README.md](cobol/README.md).

## These are ports, not bindings

Each is written **from the
[Wire Specification](../docs/Architecture/VERIT%20-%20Wire%20Specification.md)**,
not generated from or linked against the Rust engine. That is the point: if five
from-scratch implementations agree on every byte of a shared corpus, the spec is
unambiguous. Each ships its own unit suite, a fuzz/robustness harness (asserting
only typed errors on hostile input), and the amplification-budget guard of
Wire Specification §5.2.

## The proof

`pwsh deploy/ci/run_all.ps1` runs every implementation's suite, then the
full interop matrix — each language emits a fixture corpus, every language
transcodes every other's fixtures (decode → re-encode, asserting the bytes
reproduce), and a final five-way byte diff confirms all encoders agree. The same
corpus is frozen as the committed golden vectors in
`engine/tests/vectors/`. Any wire change must keep this green.

See each port's own README (where present) for its API shape and how to run it.
