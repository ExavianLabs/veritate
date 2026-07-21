// Cross-language interop harness (TypeScript side). Mirrors the Rust/Python/
// C++ harnesses — same corpus, same field order, byte-identical output.
//
//   node --experimental-strip-types ts/interop.ts emit   <dir>
//   node --experimental-strip-types ts/interop.ts verify <dir>

import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import {
  SchemaBuilder, Resolver, Message, encode, dumpJson, idHex, idFromHex, named, listOf, mapOf, unionOf, st, mp, un,
  VeritateError, type Schema, type Value,
} from "./veritate.ts";

interface Case { name: string; schema: Schema; value: Value; }

function corpus(): Case[] {
  const cases: Case[] = [];

  const scalars = new SchemaBuilder().addStruct("Rec", [
    [1, "flag", "bool"], [2, "n", "u32"], [3, "big", "u64"], [4, "sign", "i32"],
    [5, "ratio", "f64"], [6, "name", "str"], [7, "blob", "bytes"]]).build("Rec");
  cases.push({ name: "scalars", schema: scalars, value: st([
    [1, true], [2, 42], [3, 0xffffffff0000n], [4, -12345], [5, 2.5],
    [6, "veritate"], [7, new Uint8Array([0xde, 0xad])]] as Array<[number, Value]>) });

  const nested = new SchemaBuilder()
    .addEnum("Level", [[0, "Debug"], [1, "Info"], [2, "Error"]])
    .addDenseStruct("Point", [[1, "x", "f64"], [2, "y", "f64"]])
    .addStruct("Doc", [[1, "title", "str"], [2, "level", named("Level")],
      [3, "origin", named("Point")], [4, "path", listOf(named("Point"))], [5, "tags", listOf("str")]])
    .build("Doc");
  cases.push({ name: "nested", schema: nested, value: st([
    [1, "doc"], [2, 2], [3, st([[1, 1.5], [2, -2.5]])],
    [4, [st([[1, 0.0], [2, 0.0]]), st([[1, 1.0], [2, 1.0]])]], [5, ["a", "bb"]]] as Array<[number, Value]>) });

  const packed = new SchemaBuilder().addPackedStruct("Wide", [
    [1, "a", "u8"], [2, "b", "u64"], [3, "c", "str"], [4, "d", "u32"], [5, "e", "bool"], [6, "f", "f64"]]).build("Wide");
  cases.push({ name: "packed", schema: packed, value: st([[2, 9n], [3, "packed"], [6, 3.25]] as Array<[number, Value]>) });

  const nestedlists = new SchemaBuilder().addStruct("M", [
    [1, "grid", listOf(listOf("u16"))], [2, "words", listOf("str")]]).build("M");
  cases.push({ name: "nestedlists", schema: nestedlists, value: st([
    [1, [[1, 2, 3], [], [9]]], [2, ["x", "yy", "zzz"]]] as Array<[number, Value]>) });

  const maps = new SchemaBuilder().addStruct("Maps", [
    [1, "labels", mapOf("u32", "string")], [2, "ratios", mapOf("string", "f64")]]).build("Maps");
  cases.push({ name: "maps", schema: maps, value: st([
    [1, mp([[10, "ten"], [2, "two"], [7, "seven"]])],
    [2, mp([["half", 0.5], ["quarter", 0.25]])]] as Array<[number, Value]>) });

  const unions = new SchemaBuilder()
    .addDenseStruct("Point", [[1, "x", "f64"], [2, "y", "f64"]])
    .addStruct("Variants", [[1, "a", unionOf(["u32", "string"])], [2, "b", unionOf([named("Point"), "bool"])]])
    .build("Variants");
  cases.push({ name: "unions", schema: unions, value: st([
    [1, un(1, "hi")],
    [2, un(0, st([[1, 1.5], [2, -2.5]]))]] as Array<[number, Value]>) });

  const defaults = new SchemaBuilder()
    .addStruct("Cfg", [[1, "retries", "u32"], [2, "name", "str"]])
    .setDefault("Cfg", 1, 3).build("Cfg");
  cases.push({ name: "defaults", schema: defaults, value: st([[2, "svc"]] as Array<[number, Value]>) });

  const empty = new SchemaBuilder().addStruct("E", [[1, "a", "u32"], [2, "b", "str"]]).build("E");
  cases.push({ name: "empty", schema: empty, value: st([]) });

  return cases;
}

function emit(dir: string) {
  mkdirSync(dir, { recursive: true });
  const lines: string[] = [];
  const cases = corpus();
  for (const c of cases) {
    const bytes = encode(c.schema, c.value, "inline");
    writeFileSync(join(dir, c.name + ".bin"), bytes);
    lines.push(`${c.name}\t${idHex(c.schema.id)}\t${dumpJson(bytes)}`);
  }
  writeFileSync(join(dir, "manifest.tsv"), lines.join("\n") + "\n");
  console.log(`ts: emitted ${cases.length} cases to ${dir}`);
}

function bytesEq(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function verify(dir: string): boolean {
  const manifest = readFileSync(join(dir, "manifest.tsv"), "utf8");
  let npass = 0, nfail = 0;
  for (const line of manifest.split("\n")) {
    if (!line) continue;
    const t1 = line.indexOf("\t"), t2 = line.indexOf("\t", t1 + 1);
    const name = line.slice(0, t1), idH = line.slice(t1 + 1, t2), wantDump = line.slice(t2 + 1);
    const bytes = new Uint8Array(readFileSync(join(dir, name + ".bin")));
    const errs: string[] = [];
    try {
      const expected = idFromHex(idH);
      const msg = Message.parse(bytes);
      if (idHex(msg.schemaId) !== idHex(expected)) errs.push("envelope id != manifest");
      const schema = msg.writerSchema();
      if (!schema) errs.push("no inline schema");
      else {
        if (idHex(schema.id) !== idHex(expected)) errs.push("re-derived id != manifest");
        const root = msg.root(Resolver.identity(schema));
        const value = root.toValue();
        const reenc = encode(schema, value, "inline");
        if (!bytesEq(reenc, bytes)) errs.push(`transcode not byte-identical (${reenc.length} vs ${bytes.length})`);
        const d = dumpJson(bytes);
        if (d !== wantDump) errs.push(`dump mismatch: ${d} != ${wantDump}`);
      }
    } catch (e) {
      errs.push("error: " + (e instanceof VeritateError ? e.message : String(e)));
    }
    if (errs.length) { nfail++; console.log(`ts verify: ${name.padEnd(12)} FAIL — ${errs.join("; ")}`); }
    else { npass++; console.log(`ts verify: ${name.padEnd(12)} PASS`); }
  }
  console.log(`ts verify: ${npass} passed, ${nfail} failed`);
  return nfail === 0;
}

const [cmd, dir] = process.argv.slice(2);
if (!dir || (cmd !== "emit" && cmd !== "verify")) { console.error("usage: interop.ts <emit|verify> <dir>"); process.exit(2); }
if (cmd === "emit") { emit(dir); process.exit(0); }
process.exit(verify(dir) ? 0 : 1);
