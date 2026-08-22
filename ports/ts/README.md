# veritate — TypeScript

Zero-copy, self-describing, schema-evolvable serialization — and the **`.verit`
file format**. No dependencies; the whole implementation is one file.

This is one of **six independent implementations** (Rust, Python, Go,
TypeScript, C++, COBOL) written from the
[specification](https://github.com/ExavianLabs/veritate/blob/main/docs/Architecture/VERIT%20-%20Wire%20Specification.md),
not generated from each other. They agree byte-for-byte on a shared corpus —
that agreement is the point.

```sh
npm install @exavianlabs/veritate
```

Ships compiled ESM with type declarations, plus the TypeScript sources
alongside for reading. Works under plain `node` and any bundler — no flags.

(Raw `.ts` would have been nicer to ship, but Node refuses to type-strip inside
`node_modules`, so a source-only package is unusable as a dependency. The
sources are still in the tarball; they are just not the entry point.)

## A `.verit` file

One file holding many records **plus the schemas needed to read them**. Hand it
to anything that speaks Veritate — in any of the six languages — and it reads,
with no schema, no registry, and no sidecar.

```ts
import { FileView } from "@exavianlabs/veritate";
import { readFileSync } from "node:fs";

const f = FileView.open(new Uint8Array(readFileSync("events.verit")));
console.log(f.length, f.generation);

for (let i = 0; i < f.length; i++) {
  console.log(f.record(i).id, f.dumpJson(i));   // from the file's bytes alone
}

// Resume from a checkpoint — a binary search, not a scan.
for (const r of f.recordsAfter(lastSeenId)) { /* … */ }
```

Writing a whole file works anywhere, including the browser:

```ts
import { SchemaBuilder, FileBuilder, st } from "@exavianlabs/veritate";

const schema = new SchemaBuilder()
  .addStruct("Event", [[1, "seq", "u64"], [2, "kind", "str"]])
  .build("Event");

const b = new FileBuilder();
const id = b.append(schema, st([[1, 1n], [2, "login"]]));
const bytes = b.finish();
```

Incremental, crash-safe writing needs `node:fs`, so it lives in a separate
entry point — importing it is what pulls Node in, and only if you ask:

```ts
import { FileWriter } from "@exavianlabs/veritate/node";

const w = FileWriter.openOrCreate("events.verit");
const id = w.append(schema, st([[1, 2n], [2, "logout"]]));
w.commit();          // atomic; a crash mid-commit rolls back
w.purgeIds([oldId]); // remove AND erase — plain removal only unlinks
```

## What the file format guarantees

- **Self-contained.** The schema travels with the data, stored once however
  many records use it.
- **Crash-safe without a journal.** A commit is atomic; a torn one rolls back
  to the previous generation. Every implementation proves this against its own
  output, truncating a commit at *every* byte.
- **Stable record ids** that survive removal and compaction, so a consumer's
  checkpoint stays valid. Positions do not.
- **Removal unlinks; only compaction erases.** Stated plainly because it
  matters if you are deleting regulated data.
- **Safe on untrusted bytes.** Bounds-checked, depth-bounded, no count-driven
  allocation; malformed input raises a typed `VeritateError`, never a crash.

## Messages

The file format sits on top of a message format that works on its own — for a
socket, a queue, or a column in a database:

```ts
import { SchemaBuilder, encode, dumpJson, st } from "@exavianlabs/veritate";

const bytes = encode(schema, st([[1, 1n], [2, "login"]]), "inline");
console.log(dumpJson(bytes));   // readable from the bytes alone
```

Schema evolution is resolved once per schema pair, not per message: add fields
freely, widen integers, rename anything — old data keeps reading.

## Documentation

- [Wire Specification](https://github.com/ExavianLabs/veritate/blob/main/docs/Architecture/VERIT%20-%20Wire%20Specification.md) — the message
- [File Format Specification](https://github.com/ExavianLabs/veritate/blob/main/docs/Architecture/VERIT%20-%20File%20Format%20Specification.md) — the `.verit` file
- [Repository](https://github.com/ExavianLabs/veritate)

Apache-2.0.
