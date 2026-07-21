# Veritate — C++ implementation

A third independent implementation of the Veritate wire format, written from
[the Wire Specification](../../docs/Architecture/VERIT%20-%20Wire%20Specification.md). Header-only ([veritate.hpp](veritate.hpp)),
C++17, standard library only — SHA-256 is implemented inline, so there are no
dependencies.

Like Rust (and unlike Python), it demonstrates **true zero-copy**: string
reads return `std::string_view` and byte reads return a `(ptr, len)` view
straight into the message buffer — no copy or allocation for scalar / string /
bytes reads. (Nested struct/list reads allocate only a small reader handle.)

It interoperates **byte-for-byte** with the Rust and Python ports: identical
canonical schema bytes, identical 128-bit SHA-256 schema ids, and identical
message bytes for the same value in the same field order.

## What it covers

Everything the Rust reference does except codegen: all scalar types, strings,
bytes, open enums, nested structs, lists (incl. nested lists), the three
struct storage modes (**sparse**, **dense**, **packed** with popcount-indexed
offsets), inline/hash-only transport, resolver-based evolution, and
`dump_json`.

**Robustness** ([../../docs/Architecture/VERIT - Wire Specification.md §5](../../docs/Architecture/VERIT - Wire Specification.md#5-what-safe-means)): `test_fuzz_robustness`
throws 80k mutated and random buffers at the whole read surface and asserts
every failure surfaces as a typed `Error` — never an out-of-bounds read,
unbounded recursion, or crash. Every read is bounds-checked (`bounds()`); the
decoder enforces SPEC §1's version/header rules and validates UTF-8 in string
fields and schema names. The amplification-DoS guard of SPEC §5.2 is included:
`msg.root_bounded(resolver, &budget)` charges every byte a read touches,
`msg.verify(resolver, &budget)` does one budgeted full walk, and `dump_json` is
budgeted by default — a crafted offset-aliasing message trips a typed `Error`
instead of doing super-linear work (`test_traversal_budget`). The suite is
clean under `zig c++ -fsanitize=undefined -fsanitize-trap=undefined` (no
undefined behavior across the fuzz corpus).

## Build & run

Any C++17 compiler works. This repo was developed with [Zig](https://ziglang.org)'s
bundled clang (`zig c++`), a single self-contained download:

```powershell
$zig = "$env:LOCALAPPDATA\zig\zig-windows-x86_64-0.13.0\zig.exe"
& $zig c++ -std=c++17 -O2 cpp/test_veritate.cpp -o test.exe; ./test.exe   # 2000+ checks
& $zig c++ -std=c++17 -O2 cpp/interop.cpp      -o interop.exe
./interop.exe emit   <dir>    # write fixtures the Rust/Python sides verify
./interop.exe verify <dir>    # transcode-check fixtures from any implementation
```

`../../deploy/ci/run_all.ps1` builds and runs all five languages plus the full five-way
interop matrix.

## API sketch

```cpp
#include "veritate.hpp"
using namespace veritate;

Schema schema = SchemaBuilder()
    .add_struct("Person", {{1, "name", "str"}, {2, "age", "u8"}})
    .build("Person");

auto data = encode(schema, Value::strct({
    {1, Value::str("Ada")}, {2, Value::u64(36)}}), SchemaMode::Inline);

assert(dump_json(data) == R"({"name":"Ada","age":36})");

Message msg = Message::parse(data);
Resolver res = Resolver::identity(schema);
StructReader root = msg.root(res);
std::string_view name = root.get(1)->str;   // borrows `data`, no copy
```

Builder field types are scalar strings (`"u32"`, `"str"`, `"bytes"`, …),
`named("TypeName")`, and `list_of(elem)`; struct modes are `add_struct` /
`add_dense_struct` / `add_packed_struct`. Write-path values are built with the
`Value::` factories (`u64`, `i64`, `f64`, `boolean`, `str`, `of_bytes`, `en`,
`of_list`, `strct`).
