// `.verit` file conformance harness (TypeScript side).
//
//   node --experimental-strip-types ts/files.ts verify <corpus-dir>
//
// Runs the committed corpus — the three obligations every port's reader must
// satisfy (File Format Specification §11), plus the writer's byte-identity
// obligation (§11.5).

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { FileView, FileBuilder, SchemaBuilder, st, VeritateError, idHex } from "./veritate.ts";
import { FileWriter } from "./veritfile_node.ts";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";

let passed = 0;
const failures: string[] = [];

function check(ok: boolean, what: string, detail = "") {
  if (ok) {
    passed++;
    console.log(`files verify: ${what.padEnd(28)} PASS`);
  } else {
    failures.push(what);
    console.log(`files verify: ${what.padEnd(28)} FAIL  ${detail}`);
  }
}

function rows(path: string): string[][] {
  return readFileSync(path, "utf8")
    .split("\n")
    .filter((l) => l.trim() !== "" && !l.startsWith("#"))
    .map((l) => l.split("\t"));
}

function open(path: string): FileView {
  return FileView.open(new Uint8Array(readFileSync(path)));
}

function verify(root: string): boolean {
  // --- good ---------------------------------------------------------------
  const good = join(root, "good");
  for (const [name, records, generation, nextId] of rows(join(good, "manifest.tsv"))) {
    let f: FileView;
    try {
      f = open(join(good, `${name}.verit`));
    } catch (e) {
      check(false, `good/${name}`, `open failed: ${e}`);
      continue;
    }
    let ok = true, detail = "";
    if (f.length !== Number(records)) { ok = false; detail = `records ${f.length} != ${records}`; }
    else if (f.generation !== BigInt(generation)) { ok = false; detail = `generation ${f.generation} != ${generation}`; }
    else if (f.nextRecordId !== BigInt(nextId)) { ok = false; detail = `next_record_id ${f.nextRecordId} != ${nextId}`; }
    if (ok) {
      const expected = rows(join(good, `${name}.records.tsv`));
      for (let i = 0; i < expected.length; i++) {
        const [rid, schemaHex, dump] = expected[i];
        const rec = f.record(i);
        if (rec.id !== BigInt(rid)) { ok = false; detail = `record ${i} id ${rec.id} != ${rid}`; break; }
        // Addressed by identity, not position.
        if (f.findById(BigInt(rid)) !== i) { ok = false; detail = `findById(${rid}) != ${i}`; break; }
        if (idHex(f.schemaIdOf(i)) !== schemaHex) { ok = false; detail = `record ${i} schema id`; break; }
        const got = f.dumpJson(i);
        if (got !== dump) { ok = false; detail = `record ${i} dump:\n    got  ${got}\n    want ${dump}`; break; }
      }
    }
    check(ok, `good/${name}`, detail);
  }

  // --- transcode: the writer obligation (§11.5) ----------------------------
  // Files at generation > 1 are excluded — rebuilding one produces a
  // generation-1 file by definition.
  for (const [name, , generation] of rows(join(good, "manifest.tsv"))) {
    if (generation !== "1") continue;
    const src = new Uint8Array(readFileSync(join(good, `${name}.verit`)));
    try {
      const f = FileView.open(src);
      const b = new FileBuilder();
      for (let i = 0; i < f.length; i++) {
        const r = f.record(i);
        b.appendMessageWithId(f.schemaOf(i), f.get(i), r.id);
      }
      b.reserveNextRecordId(f.nextRecordId);
      const out = b.finish();
      let same = out.length === src.length;
      if (same) for (let i = 0; i < out.length; i++) if (out[i] !== src[i]) { same = false; break; }
      check(same, `transcode/${name}`, same ? "" : `rebuilt ${out.length} B vs ${src.length} B`);
    } catch (e) {
      check(false, `transcode/${name}`, String(e));
    }
  }

  // --- torn ----------------------------------------------------------------
  const torn = join(root, "torn");
  for (const [name, generation, records] of rows(join(torn, "manifest.tsv"))) {
    try {
      const f = open(join(torn, `${name}.verit`));
      let ok = f.generation === BigInt(generation) && f.length === Number(records);
      let detail = ok ? "" : `generation ${f.generation}/${generation}, records ${f.length}/${records}`;
      if (ok) {
        // Not merely openable — the rolled-back records must still read.
        for (let i = 0; i < f.length; i++) f.dumpJson(i);
      }
      check(ok, `torn/${name}`, detail);
    } catch (e) {
      check(false, `torn/${name}`, `must recover, but failed: ${e}`);
    }
  }

  // --- bad -----------------------------------------------------------------
  const bad = join(root, "bad");
  for (const [name, rule] of rows(join(bad, "manifest.tsv"))) {
    try {
      const f = open(join(bad, `${name}.verit`));
      for (let i = 0; i < f.length; i++) f.get(i);
      check(false, `bad/${name}`, `accepted, but violates: ${rule}`);
    } catch (e) {
      check(e instanceof VeritateError, `bad/${name}`,
        e instanceof VeritateError ? "" : `threw ${(e as Error).constructor.name} instead of VeritateError: ${e}`);
    }
  }

  verifyWriter();
  console.log(`files verify: ${passed} passed, ${failures.length} failed`);
  return failures.length === 0;
}

/** The on-disk writer: incremental commits, id stability, and crash safety. */
function verifyWriter() {
  const dir = mkdtempSync(join(tmpdir(), "verit-ts-"));
  try {
    const schema = new SchemaBuilder()
      .addStruct("R", [[1, "n", "i32"]]).build("R");
    const path = join(dir, "w.verit");

    const w = FileWriter.create(path);
    const ids: bigint[] = [];
    for (let i = 0; i < 5; i++) ids.push(w.append(schema, st([[1, i]])));
    w.commit();
    check(w.generation === 2n && w.ids().length === 5, "writer/append",
      `generation ${w.generation}, ${w.ids().length} records`);

    // Removal unlinks but does not erase (spec §8.2).
    const safe = readFileSync(path);
    w.removeIds([ids[0], ids[4]]);
    w.commit();
    const after = FileView.open(new Uint8Array(readFileSync(path)));
    check(after.length === 3 && after.record(0).id === ids[1],
      "writer/remove", `${after.length} records, first id ${after.record(0).id}`);

    // Compaction preserves ids AND the counter, so a checkpoint stays valid.
    w.compact();
    const done = FileView.open(new Uint8Array(readFileSync(path)));
    check(done.generation === 1n && done.nextRecordId === 6n
      && done.record(0).id === 2n && done.record(2).id === 4n,
      "writer/compact",
      `gen ${done.generation}, next ${done.nextRecordId}`);

    // Crash safety: truncate the last commit at every byte and roll back.
    const path2 = join(dir, "torn.verit");
    const w2 = FileWriter.create(path2);
    w2.append(schema, st([[1, 1]]));
    w2.append(schema, st([[1, 2]]));
    w2.commit();
    const good = readFileSync(path2);
    for (let i = 0; i < 8; i++) w2.append(schema, st([[1, 100 + i]]));
    w2.commit();
    const full = readFileSync(path2);
    let rollbacks = 0, bad = "";
    for (let cut = good.length; cut < full.length; cut++) {
      try {
        const v = FileView.open(new Uint8Array(full.subarray(0, cut)));
        if (v.generation !== 2n || v.length !== 2) {
          bad = `cut ${cut}: gen ${v.generation}, ${v.length} records`;
          break;
        }
        rollbacks++;
      } catch (e) {
        bad = `cut ${cut} unopenable: ${e}`;
        break;
      }
    }
    check(bad === "" && rollbacks > 0, "writer/torn-commit",
      bad || `${rollbacks} truncations rolled back`);
    void safe;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const [, , mode, dir] = process.argv;
if (mode !== "verify" || !dir) {
  console.error("usage: files.ts verify <corpus-dir>");
  process.exit(2);
}
process.exit(verify(dir) ? 0 : 1);
