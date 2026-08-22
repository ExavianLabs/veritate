# Veritate — Python implementation

A second, independent implementation of the Veritate wire format, written from
[the Wire Specification](../../docs/Architecture/VERIT%20-%20Wire%20Specification.md) to prove the spec is unambiguous. Pure standard
library (`hashlib`, `os`, `struct`, `zlib`) — no dependencies, one file
([veritate.py](veritate.py)).

It interoperates with the Rust implementation **byte-for-byte**: identical
canonical schema encodings, identical 128-bit SHA-256 schema ids, and — for
the same logical value in the same field order — identical message bytes.
Each implementation reads the other's output.

## The `.verit` file format

This port **reads and writes** `.verit` files (`VRTF`) as well as bare messages
— one self-contained file holding many records plus the schemas to read them.

```python
import veritate as v

f = v.FileView.open_path("events.verit")
print(len(f), f.generation, f.next_record_id)
for i in range(len(f)):
    print(f.record(i).id, f.dump_json(i))     # from the file's bytes alone

# tail from a checkpoint — a binary search, not a scan
for r in f.records_after(last_seen_id):
    ...

# writing: `append` returns the stable record id to checkpoint against
w = v.FileWriter.open_or_create("events.verit")
rid = w.append(schema, {1: 42, 2: "hello"})
w.commit()                 # atomic; a crash mid-commit rolls back
w.purge_ids([old_id])      # remove AND erase (plain removal only unlinks)
```

Proven against the committed corpus — `good/`, `torn/`, `bad/`, plus a
byte-identity rebuild of every generation-1 file:

```sh
python3 ports/python/files.py verify engine/tests/files
```

## What it covers

Everything the Rust reference does except codegen (the dynamic API is the
whole point of a second impl): all scalar types, strings, bytes, open enums,
nested structs, lists (incl. lists of structs and nested lists), the three
struct storage modes (**sparse**, **dense**, **packed** with popcount-indexed
offsets), inline/hash-only schema transport, resolver-based evolution
(widening, renames, added/removed fields), and `dump_json` self-description.

**Robustness** ([../../docs/Architecture/VERIT - Wire Specification.md §5](../../docs/Architecture/VERIT - Wire Specification.md#5-what-safe-means)): `test_fuzz_robustness`
throws 60k mutated and random buffers at the whole read surface (parse, inline
schema decode, `dump_json`, a depth- and work-bounded field walk) and asserts
every failure surfaces as a typed `VeritateError` — never an `IndexError`,
`struct.error`, `UnicodeDecodeError`, or unbounded recursion. The decoder
enforces the version/header rules of SPEC §1 and rejects invalid UTF-8 in
string fields and schema names. The amplification-DoS guard of SPEC §5.2 is
included: `Message.root_bounded(resolver, Budget(limit))` charges every byte a
read touches, `Message.verify(resolver, budget)` does one budgeted full walk,
and `dump_json` is budgeted by default — a crafted offset-aliasing message
trips a typed error instead of doing super-linear work
(`test_traversal_budget`).

## Run

```powershell
# Everything (unit tests + bidirectional interop + byte-identity check):
pwsh py/run_all.ps1

# Or individually (embeddable Python has no launcher on PATH):
$py = "$env:LOCALAPPDATA\veritate-python\python.exe"
& $py py/test_veritate.py           # 2000+ standalone checks
& $py py/interop.py emit   <dir>    # write fixtures the Rust side can verify
& $py py/interop.py verify <dir>    # transcode-check fixtures (e.g. Rust's)
```

The interop check runs both directions: Rust emits → Python verifies, and
Python emits → Rust verifies. `verify` **transcodes** each fixture (decode →
re-encode) and asserts the bytes reproduce exactly, so a single spec ambiguity
anywhere would break it.

## API sketch

```python
import veritate as v

schema = (v.SchemaBuilder()
    .add_struct("Person", [(1, "name", "str"), (2, "age", "u8")])
    .build("Person"))

data = v.encode(schema, {1: "Ada", 2: 36}, v.INLINE)   # struct = {field_id: value}
assert v.dump_json(data) == '{"name":"Ada","age":36}'

msg = v.Message.parse(data)
root = msg.root(v.Resolver.identity(schema))
assert root.get(1) == "Ada"          # zero-schema-knowledge read via id
```

Builder field types are scalar strings (`"u32"`, `"str"`, `"bytes"`, …),
`v.named("TypeName")` for struct/enum refs, and `v.list_of(elem)` for lists.
Struct storage mode: `add_struct` / `add_dense_struct` / `add_packed_struct`.
