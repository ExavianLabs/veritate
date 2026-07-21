// Standalone test suite for the TypeScript port. Mirrors the Rust/Python/C++
// proof obligations. Run (Node >= 22.6 with type stripping):
//
//   node --experimental-strip-types ts/test_veritate.ts

import {
  SchemaBuilder, Resolver, Message, encode, dumpJson, named, listOf, st,
  VeritateError, idHex, Schema, StructReader, ListReader, Budget, type Value, type RefValue,
} from "./veritate.ts";

let count = 0;
const failures: string[] = [];
function check(cond: boolean, msg: string) { count++; if (!cond) failures.push(msg); }
function eq(a: unknown, b: unknown, msg: string) { check(a === b, `${msg} (got ${a}, want ${b})`); }

function testRoundtrip() {
  const schema = new SchemaBuilder()
    .addEnum("Color", [[0, "Red"], [1, "Green"], [2, "Blue"]])
    .addStruct("Point", [[1, "x", "f64"], [2, "y", "f64"]])
    .addStruct("Everything", [
      [1, "b", "bool"], [2, "u8v", "u8"], [3, "u16v", "u16"], [4, "u32v", "u32"],
      [5, "u64v", "u64"], [6, "i8v", "i8"], [7, "i16v", "i16"], [8, "i32v", "i32"],
      [9, "i64v", "i64"], [10, "f32v", "f32"], [11, "f64v", "f64"], [12, "name", "str"],
      [13, "blob", "bytes"], [14, "color", named("Color")], [15, "origin", named("Point")],
      [16, "nums", listOf("u32")], [17, "tags", listOf("str")],
      [18, "points", listOf(named("Point"))], [19, "matrix", listOf(listOf("u8"))],
    ]).build("Everything");

  const value = st([
    [1, true], [2, 200], [3, 60000], [4, 4000000000], [5, (1n << 64n) - 2n],
    [6, -100], [7, -30000], [8, -2000000000], [9, -(1n << 63n) + 1n],
    [10, 3.5], [11, -2.25], [12, "héllo wörld 🚀"], [13, new Uint8Array([0xde, 0xad, 0xbe, 0xef])],
    [14, 2], [15, st([[1, 1.5], [2, -0.5]])],
    [16, [1, 2, 3]], [17, ["a", "", "ccc"]],
    [18, [st([[1, 1.0], [2, 2.0]]), st([[1, 3.0]])]],
    [19, [[1, 2], []]],
  ] as Array<[number, Value]>);

  const data = encode(schema, value, "hashOnly");
  const msg = Message.parse(data);
  eq(idHex(msg.schemaId), idHex(schema.id), "schema id in envelope");
  const r = msg.root(Resolver.identity(schema));
  eq(r.get(1), true, "bool");
  eq(r.get(5), (1n << 64n) - 2n, "u64 max-ish (bigint)");
  eq(r.get(9), -(1n << 63n) + 1n, "i64 min-ish (bigint)");
  eq(r.get(12), "héllo wörld 🚀", "utf-8 string");
  eq(r.get(14), 2, "enum");
  const origin = r.get(15) as any;
  eq(origin.get(1), 1.5, "nested struct x");
  const nums = r.get(16) as any;
  eq(nums.length, 3, "u32 list len");
  eq(nums.get(2), 3, "u32 list[2]");
  const pts = r.get(18) as any;
  eq(pts.get(1).get(2), null, "absent field in list element");
  const matrix = r.get(19) as any;
  eq(matrix.get(0).length, 2, "matrix row0 len");
  eq(matrix.get(1).length, 0, "matrix row1 empty");
}

function testTranscode() {
  const schema = new SchemaBuilder().addStruct("S", [[1, "a", "u32"], [2, "s", "str"], [3, "b", "bool"]]).build("S");
  const data = encode(schema, st([[2, "hi"]]), "hashOnly");
  const r = Message.parse(data).root(Resolver.identity(schema));
  eq(r.get(1), null, "absent u32");
  eq(r.get(2), "hi", "present str");
  const again = encode(schema, r.toValue(), "hashOnly");
  check(Buffer.compare(Buffer.from(again), Buffer.from(data)) === 0, "transcode byte-identical");
}

function testEvolution() {
  const v1 = new SchemaBuilder().addStruct("Person", [[1, "name", "str"], [2, "age", "u8"]]).build("Person");
  const v2 = new SchemaBuilder().addStruct("Person", [[1, "full_name", "str"], [2, "age", "u8"], [3, "email", "str"]]).build("Person");
  const v3 = new SchemaBuilder().addStruct("Person", [[1, "name", "str"], [2, "age", "u64"]]).build("Person");
  const data = encode(v1, st([[1, "Ada"], [2, 36]]), "hashOnly");
  const r = Message.parse(data).root(new Resolver(v1, v2));
  eq(r.get(1), "Ada", "renamed resolves by id");
  eq(r.get(2), 36, "age");
  eq(r.get(3), null, "added field None");
  const r3 = Message.parse(data).root(new Resolver(v1, v3));
  eq(r3.get(2), 36n, "u8 widened to u64 (bigint)");
  let threw = false;
  try { new Resolver(v3, v1); } catch (e) { threw = e instanceof VeritateError; }
  check(threw, "narrowing refused at plan time");
}

function testSelfDescribing() {
  const schema = new SchemaBuilder()
    .addEnum("Color", [[0, "Red"], [1, "Green"], [2, "Blue"]])
    .addStruct("Point", [[1, "x", "f64"], [2, "y", "f64"]])
    .addStruct("Shape", [[1, "label", "str"], [2, "color", named("Color")],
      [3, "center", named("Point")], [4, "corners", listOf(named("Point"))], [5, "checksum", "bytes"]])
    .build("Shape");
  const data = encode(schema, st([
    [1, "box"], [2, 2], [3, st([[1, 0.5], [2, -1.0]])],
    [4, [st([[1, 0.0], [2, 0.0]]), st([[1, 1.0]])]], [5, new Uint8Array([0xab, 0xcd])],
  ] as Array<[number, Value]>), "inline");
  const want = '{"label":"box","color":"Blue","center":{"x":0.5,"y":-1},"corners":[{"x":0,"y":0},{"x":1}],"checksum":"abcd"}';
  eq(dumpJson(data), want, "dump_json from bytes alone");
}

function testDense() {
  const dense = new SchemaBuilder().addDenseStruct("Point", [[1, "x", "f64"], [2, "y", "f64"]]).addStruct("Shape", [[1, "pts", listOf(named("Point"))]]).build("Shape");
  const sparse = new SchemaBuilder().addStruct("Point", [[1, "x", "f64"], [2, "y", "f64"]]).addStruct("Shape", [[1, "pts", listOf(named("Point"))]]).build("Shape");
  const val = (n: number): Value => st([[1, Array.from({ length: n }, (_, i) => st([[1, i], [2, -i]]))]]);
  const d = encode(dense, val(10) as any, "hashOnly");
  const s = encode(sparse, val(10) as any, "hashOnly");
  eq(s.length - d.length, 80, "dense saves 8 bytes/element x10");
  let threw = false;
  try { encode(dense, st([[1, [st([[1, 1.0]])]]]) as any, "hashOnly"); } catch (e) { threw = e instanceof VeritateError; }
  check(threw, "dense missing field refused");
}

function testPackedAllSubsets() {
  const schema = new SchemaBuilder().addPackedStruct("Wide", [
    [1, "a", "u8"], [2, "b", "u64"], [3, "c", "u16"], [4, "d", "str"],
    [5, "e", "u32"], [6, "f", "bool"], [7, "g", "f64"], [8, "h", "u8"]]).build("Wide");
  const vals: Record<number, Value> = { 1: 0xab, 2: 0x1122334455667788n, 3: 0xbeef, 4: "popcount", 5: 0xdeadbeef, 6: true, 7: 3.141592653589793, 8: 0xcd };
  const resolver = Resolver.identity(schema);
  for (let mask = 0; mask < 256; mask++) {
    const fields: Array<[number, Value]> = [];
    for (let bit = 0; bit < 8; bit++) if (mask & (1 << bit)) fields.push([bit + 1, vals[bit + 1]]);
    const data = encode(schema, st(fields), "hashOnly");
    const r = Message.parse(data).root(resolver);
    for (let bit = 0; bit < 8; bit++) {
      const v = r.get(bit + 1);
      if (mask & (1 << bit)) check(v !== null, "packed present");
      else check(v === null, "packed absent");
    }
  }
  console.log("  (all 256 packed subsets verified)");
}

// ---------------------------------------------------------------------------
// Fuzz-style robustness (mirrors tests/robustness.rs). Untrusted bytes are the
// threat model: the read surface must never hang, loop unboundedly, or escape
// with anything but a VeritateError. Deterministic (fixed seed). See the wire spec §5.
// ---------------------------------------------------------------------------

class Rng {
  private s: bigint;
  constructor(seed: bigint) { this.s = seed & 0xffffffffffffffffn; }
  next(): bigint {
    let x = this.s;
    x ^= (x << 13n) & 0xffffffffffffffffn;
    x ^= x >> 7n;
    x ^= (x << 17n) & 0xffffffffffffffffn;
    this.s = x & 0xffffffffffffffffn;
    return this.s;
  }
  below(n: number): number { return Number(this.next() % BigInt(n)); }
  byte(): number { return Number(this.next() & 0xffn); }
}

function fuzzWalk(sr: StructReader, depth: number, budget: { n: number }) {
  if (depth > 40 || budget.n <= 0) return;
  for (const f of sr.structDef().fields) {
    if (budget.n <= 0) return;
    budget.n--;
    const v = sr.get(f.id);
    if (v !== null) fuzzWalkRef(v, depth, budget);
  }
}
function fuzzWalkRef(v: RefValue, depth: number, budget: { n: number }) {
  if (v instanceof StructReader) fuzzWalk(v, depth + 1, budget);
  else if (v instanceof ListReader) {
    const n = Math.min(v.length, 128);
    for (let i = 0; i < n; i++) {
      if (budget.n <= 0) return;
      budget.n--;
      fuzzWalkRef(v.get(i), depth + 1, budget);
    }
  }
}

// Returns "" if the buffer was handled safely (clean decode or VeritateError),
// else a description of a non-typed escape — the hardening bug we hunt.
function fuzzExercise(buf: Uint8Array): string {
  try {
    const msg = Message.parse(buf);
    msg.hasInlineSchema();
    const schema = msg.writerSchema();
    dumpJson(buf);
    if (schema) {
      const root = msg.root(Resolver.identity(schema));
      fuzzWalk(root, 0, { n: 200000 });
    }
    return "";
  } catch (e) {
    if (e instanceof VeritateError) return ""; // typed rejection — safe
    return `${(e as Error)?.constructor?.name}: ${(e as Error)?.message}`;
  }
}

function testFuzzRobustness() {
  const s1 = new SchemaBuilder()
    .addEnum("Color", [[0, "Red"], [1, "Green"]])
    .addDenseStruct("Point", [[1, "x", "f64"], [2, "y", "f64"]])
    .addStruct("Rec", [
      [1, "name", "str"], [2, "n", "u64"], [3, "blob", "bytes"],
      [4, "color", named("Color")], [5, "at", named("Point")],
      [6, "tags", listOf("str")], [7, "path", listOf(named("Point"))],
      [8, "grid", listOf(listOf("u16"))],
    ]).build("Rec");
  const v1 = st([
    [1, "hello"], [2, 123456n], [3, new Uint8Array([1, 2, 3])],
    [4, 1], [5, st([[1, 1.5], [2, 2.5]])],
    [6, ["a", "bb"]], [7, [st([[1, 0.0], [2, 1.0]])]], [8, [[7, 8]]],
  ]);
  const s2 = new SchemaBuilder().addPackedStruct("Wide", [
    [1, "a", "u8"], [2, "b", "u64"], [3, "c", "str"],
    [4, "d", "u32"], [5, "e", "bool"], [6, "f", "f64"],
  ]).build("Wide");
  const v2 = st([[2, 9n], [3, "packed"], [6, 3.25]]);
  const corpus: Uint8Array[] = [];
  for (const [s, v] of [[s1, v1], [s2, v2]] as const)
    for (const mode of ["inline", "hashOnly"] as const)
      corpus.push(encode(s, v as Value, mode));

  const rng = new Rng(0x9E3779B97F4A7C15n);
  for (let it = 0; it < 30000; it++) {
    const base = corpus[rng.below(corpus.length)];
    let b = Array.from(base);
    const muts = 1 + rng.below(6);
    for (let m = 0; m < muts; m++) if (b.length) b[rng.below(b.length)] = rng.byte();
    const r = rng.below(8);
    if (r === 0 && b.length) b = b.slice(0, rng.below(b.length));
    else if (r === 1) for (let k = rng.below(32); k > 0; k--) b.push(rng.byte());
    const bad = fuzzExercise(new Uint8Array(b));
    check(bad === "", `fuzz(mutated) iter ${it}: ${bad}`);
    if (bad) break;
  }

  const rng2 = new Rng(0xD1B54A32D192ED03n);
  for (let it = 0; it < 30000; it++) {
    const n = rng2.below(96);
    const b = new Uint8Array(n);
    for (let i = 0; i < n; i++) b[i] = rng2.byte();
    if (n >= 4 && rng2.below(2) === 0) { b[0] = 86; b[1] = 82; b[2] = 84; b[3] = 50; } // "VRT2"
    // Feed the schema decoder directly too.
    try { Schema.fromCanonical(b); } catch (e) {
      if (!(e instanceof VeritateError)) { check(false, `fuzz(schema) iter ${it}: ${(e as Error)?.message}`); break; }
    }
    const bad = fuzzExercise(b);
    check(bad === "", `fuzz(random) iter ${it}: ${bad}`);
    if (bad) break;
  }
  console.log("  (60k hostile buffers survived)");
}

function testTraversalBudget() {
  // the wire spec §5.2: the opt-in Budget caps total read work so a crafted
  // offset-aliasing message can't induce work super-linear in its own size.
  const schema = new SchemaBuilder().addStruct("S", [[1, "items", listOf("str")]]).build("S");
  const resolver = Resolver.identity(schema);
  const items: Value[] = ["A".repeat(4096)];
  for (let i = 1; i < 128; i++) items.push("");
  const data = encode(schema, st([[1, items]]), "hashOnly");
  const msg = Message.parse(data);

  // Legit message passes the suggested budget; a tiny budget trips typed.
  msg.verify(resolver, new Budget(msg.suggestedBudget()));
  check(true, "legit message verifies");
  let tripped = false;
  try { msg.verify(resolver, new Budget(8)); } catch (e) {
    tripped = e instanceof VeritateError && (e as Error).message.includes("traversal budget");
  }
  check(tripped, "tiny budget trips with typed error");

  // Alias every element slot at element 0's big payload.
  const rd = (at: number) => (data[at] | (data[at + 1] << 8) | (data[at + 2] << 16) | (data[at + 3] << 24)) >>> 0;
  const root = rd(24);
  const listOff = rd(root + 4);
  const slots = (listOff + 4 + 3) & ~3;
  const elem0 = data.slice(slots, slots + 4);
  for (let i = 1; i < 128; i++) data.set(elem0, slots + i * 4);
  const msg2 = Message.parse(data);
  let caught = false;
  try { msg2.verify(resolver, new Budget(msg2.suggestedBudget())); } catch (e) {
    caught = e instanceof VeritateError && (e as Error).message.includes("traversal budget");
  }
  check(caught, "aliasing amplification caught with typed error");

  // Bounded reads work within budget and charge it down. (Fresh, un-aliased bytes.)
  const clean = encode(schema, st([[1, items]]), "hashOnly");
  const msg3 = Message.parse(clean);
  const b = new Budget(msg3.suggestedBudget());
  const start = b.remaining;
  const r = msg3.rootBounded(resolver, b);
  check((r.get(1) as ListReader).length === 128, "bounded read works");
  check(b.remaining < start, "budget charged");
}

const tests = [testRoundtrip, testTranscode, testEvolution, testSelfDescribing, testDense, testPackedAllSubsets, testFuzzRobustness, testTraversalBudget];
for (const t of tests) { console.log(t.name); t(); }
console.log();
if (failures.length) { for (const f of failures.slice(0, 20)) console.log("  FAIL:", f); console.log(`FAILED: ${failures.length} of ${count}`); process.exit(1); }
console.log(`OK: ${count} checks passed`);
