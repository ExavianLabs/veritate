# cobol — the sixth implementation (reader + writer)

A GnuCOBOL implementation of the Veritate wire format, written from the
[Wire Specification](../../docs/Architecture/VERIT%20-%20Wire%20Specification.md)
like the other ports. Its purpose is **mainframe integration**: letting COBOL
batch and CICS programs both read Veritate messages a polyglot backend produced
and produce messages of their own — with no FFI and no dependency on the Rust
engine.

## The reader

Parses the `VRT2` envelope, decodes the inline `VSC1` canonical schema (all type
kinds, including the recursive `list` / `map` / `union` type expressions),
rebuilds the fixed sparse/dense/packed layouts, and renders `dump_json` — the
same self-description the other ports emit.

- envelope parse + 128-bit schema-id extraction (little-endian → big-endian hex);
- canonical schema decode — structs (sparse/dense/packed), enums, and the full
  recursive `TypeExpr` grammar (`list`, `map<K,V>`, `union<…>`), parsed with an
  explicit stack since GnuCOBOL `PERFORM` is not re-entrant;
- fixed-layout recovery: presence bitmap, size-class slot ordering
  (align-desc / id-asc), and packed popcount offsets;
- zero-copy reads straight out of the message buffer — scalars, `f32`/`f64` via
  `REDEFINES` over `COMP-1`/`COMP-2` (x86 LE == wire LE), `string`/`bytes` from
  the heap, `enum` variant names, nested structs, lists (scalar / inline-struct /
  by-offset element kinds), maps, unions, and `get_or_default` scalar defaults;
- the render itself is an **iterative stack machine** (`RS` frames), so
  arbitrarily nested values dump without recursion.

## The writer

Rebuilds a message **entirely from scratch** — header, canonical schema, 128-bit
schema id, and the value arena — from the decoded schema and values. The only
thing read from the source is leaf *data* (scalar bytes, string/blob content,
counts, tags); every offset, alignment pad, arena position, the inline schema
bytes, and the id are recomputed. In particular:

- **Value arena** — mirrors the reference encoder exactly: the struct block then
  its heap children appended in field order, depth-first; the two-pass fill
  (in-block scalars first, heap children after) for structs and map entries; the
  packed popcount block sizing and slot offsets; list element kinds
  (scalar-contiguous / inline-struct / by-offset-table); `union` tag + aligned
  payload. Because `PERFORM` is not re-entrant, the arena walk is an explicit
  **job stack** (LIFO, siblings pushed in reverse so they emit in order),
  reproducing the recursive encoder's depth-first arena.
- **Canonical schema** — re-encoded (`VSC1`) from the decoded type/field/enum
  tables and the `TypeExpr` tree (serialized in prefix order via an explicit
  stack), including the defaults section.
- **Schema id** — a from-scratch **SHA-256** (FIPS 180-4) of those canonical
  bytes, truncated to 128 bits, big-endian. 32-bit modular arithmetic on
  `BINARY-DOUBLE`; `AND`/`XOR`/`ROTR`/`SHR` built from division/mod and per-bit
  loops (no native bit ops in standard COBOL).

Output is written with `CBL_WRITE_FILE`. So a COBOL program can consume an
upstream message and emit a byte-identical one, and it computes the schema id and
schema bytes itself rather than copying them — every byte of the message is
COBOL's own. (The one ergonomic piece not yet built is a COBOL-native schema+value
*authoring* API; today the schema+value "definition" is obtained by decoding a
message, but nothing from that message's bytes other than leaf data reaches the
output.)

## Build & run

```sh
cobc -x -free -O2 -o veritdump ports/cobol/veritdump.cob

./veritdump <message.bin> <byte-length>                  # prints dump_json
./veritdump <message.bin> <byte-length> id               # schema id from the envelope
./veritdump <message.bin> <byte-length> genid            # schema id recomputed (SHA-256 of re-encoded schema)
./veritdump <message.bin> <byte-length> reencode <out>   # reconstruct the whole message to <out>
./veritdump x 0 shatest                                  # SHA-256 FIPS 180-4 self-test
```

The byte-length is passed explicitly (arg 2) rather than stat-ed, so the tool
stays portable across COBOL file runtimes. GnuCOBOL 3.x is the reference
toolchain (`apt-get install gnucobol`).

## The proof

```sh
./ports/cobol/conformance.sh
```

Runs a SHA-256 FIPS self-test, then for every committed golden vector (`scalars`,
`nested`, `packed`, `nestedlists`, `maps`, `unions`, `defaults`, `empty` — the
same corpus the other five implementations agree on byte-for-byte) checks:

- **read** — `dump_json` **and** the 128-bit schema id (from the envelope) match;
- **genid** — the schema id **recomputed from scratch** (canonical schema
  re-encoded from the decoded tables, then COBOL SHA-256) matches the manifest;
- **write** — `reencode` reproduces the original message byte-for-byte (`cmp`) —
  and since the encoder rebuilds the header, schema bytes, and id independently,
  this is a full-message reconstruction, not a transcode that copies the envelope.

If the COBOL implementation reproduces every byte of the canonical dump *and* the
canonical message *and* independently derives the schema id for every shape, it
reads and writes the format exactly as the spec defines it. Wired into CI
alongside the five-language proof.

A second pass runs **COBOL-local regression fixtures** (`fixtures/`, regenerable
with `python3 fixtures/gen_fixtures.py`) that pin correctness the shared corpus
does not exercise — currently `packedsparse`, a packed struct with its 8-byte
fields absent, so the packed slot offsets must be recovered per-message by
popcount rather than assumed from an all-present layout.
