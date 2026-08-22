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

## The `.verit` file format

The **message** format is implemented by all six. The **`.verit` file** (`VRTF`)
— many messages plus their schemas in one self-contained, appendable file — is
newer, and a reader is **required** for conformance while writers land
incrementally (ADR-0002 6).

| Port | message read | message write | `.verit` read | `.verit` write |
| :-- | :-: | :-: | :-: | :-: |
| rust (`engine/`) | yes | yes | yes | yes |
| python | yes | yes | **yes** | **yes** |
| cpp | yes | yes | yes | **yes** |
| go | yes | yes | **yes** | **yes** |
| ts | yes | yes | yes | **yes** |
| cobol | yes | yes | **yes** | — |

COBOL is read-only on files, and deliberately: a crash-safe writer needs
correct `fsync` ordering, and the mainframe path that matters is served by the
[Veritate bridge](https://github.com/exavian/exavian-cobol-suite) instead —
copybook + dataset in, `.verit` out, and back again.

Five of the six write files; COBOL reads only. TypeScript and C++ keep their
platform-free core and put the on-disk half in an **optional second file**, so
`veritate.ts` still runs in a browser and `veritate.hpp` is still standard
library only:

| Port | read + build a file | incremental on-disk writing |
| :-- | :-- | :-- |
| ts | `veritate.ts` | `veritfile_node.ts` (needs `node:fs`) |
| cpp | `veritate.hpp` | `veritate_file_io.hpp` (needs POSIX or Win32) |

The split exists because crash safety needs `fsync`, which neither a browser nor
C++17's standard library provides. A writer built on `flush()` alone would claim
a durability guarantee it cannot keep, so the guarantee and the dependency live
together, and the core stays where it was.

Each `.verit` implementation is proven against the committed corpus in
[`engine/tests/files/`](../engine/tests/files/) — `good/` (open and read),
`torn/` (recover the previous generation from a commit truncated mid-write), and
`bad/` (refuse every rejection rule with a typed error). Writers additionally
reproduce a golden file byte-for-byte. Run Python's:

```sh
python3 ports/python/files.py verify engine/tests/files
cd ports/go && go run ./cmd/files verify ../../engine/tests/files
node --experimental-strip-types ports/ts/files.ts verify engine/tests/files
zig c++ -std=c++17 -O2 ports/cpp/files.cpp -I ports/cpp -o /tmp/cppfiles && /tmp/cppfiles verify engine/tests/files
COBOL_REQUIRED=1 ./ports/cobol/conformance.sh    # messages + the file corpus
```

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
