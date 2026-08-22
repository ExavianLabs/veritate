// Veritate — TypeScript port (runs directly under Node's type stripping;
// works in the browser too). Fourth independent implementation of the wire
// format (the wire specification), byte-for-byte interoperable with Rust/Python/C++:
// identical canonical schema bytes, identical 128-bit SHA-256 schema ids, and
// identical message bytes for the same value in the same field order.
//
// No dependencies (SHA-256 is implemented here). JavaScript strings are always
// copies, so string reads decode into a JS string; byte reads return a
// subarray view (no copy). 64-bit integers use bigint for exactness.

export class VeritateError extends Error {}

export const MESSAGE_MAGIC = "VRT2";
export const SCHEMA_MAGIC = "VSC1";
export const FLAG_INLINE_SCHEMA = 1;
export const HEADER_LEN = 32;
const MAX_TYPE_DEPTH = 64;
const MAX_DUMP_DEPTH = 128;
// Bounds pair/compat recursion so a hostile schema with a long acyclic chain of
// distinct structs throws a typed VeritateError instead of a RangeError
// (call-stack overflow). Mirrors the Rust MAX_RESOLVE_DEPTH.
const MAX_RESOLVE_DEPTH = 128;

export type Mode = "sparse" | "dense" | "packed";
export type SchemaMode = "inline" | "hashOnly";

type ScalarName =
  | "bool" | "u8" | "u16" | "u32" | "u64"
  | "i8" | "i16" | "i32" | "i64" | "f32" | "f64"
  | "string" | "bytes";

export type Type =
  | { k: "scalar"; s: ScalarName }
  | { k: "struct"; i: number }
  | { k: "enum"; i: number }
  | { k: "list"; elem: Type }
  | { k: "map"; key: Type; value: Type }
  | { k: "union"; variants: Type[] };

// Legal map key types: ones with a total canonical order.
const MAP_KEY_SCALARS = new Set<ScalarName>(["bool", "u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64", "string"]);
function isValidMapKey(t: Type): boolean {
  return (t.k === "scalar" && MAP_KEY_SCALARS.has(t.s)) || t.k === "enum";
}
function typeEq(a: Type, b: Type): boolean {
  if (a.k !== b.k) return false;
  if (a.k === "scalar" && b.k === "scalar") return a.s === b.s;
  if (a.k === "struct" && b.k === "struct") return a.i === b.i;
  if (a.k === "enum" && b.k === "enum") return a.i === b.i;
  if (a.k === "list" && b.k === "list") return typeEq(a.elem, b.elem);
  if (a.k === "map" && b.k === "map") return typeEq(a.key, b.key) && typeEq(a.value, b.value);
  if (a.k === "union" && b.k === "union")
    return a.variants.length === b.variants.length && a.variants.every((t, i) => typeEq(t, b.variants[i]));
  return false;
}

// Byte offset of a union's payload within its block: u32 tag at 0, then the
// payload slot at its natural alignment.
function unionPayloadOffset(variant: Type): number {
  return alignUp(4, slotSizeAlign(variant)[1]);
}

const NUM_KINDS: ScalarName[] = ["u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64", "f32", "f64"];

// ---------------------------------------------------------------------------
// SHA-256 (FIPS 180-4)
// ---------------------------------------------------------------------------

const K256 = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export function sha256(input: Uint8Array): Uint8Array {
  const h = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  const bitLen = BigInt(input.length) * 8n;
  const padLen = ((input.length + 8) >> 6) * 64 + 64;
  const msg = new Uint8Array(padLen);
  msg.set(input);
  msg[input.length] = 0x80;
  for (let i = 0; i < 8; i++) msg[padLen - 1 - i] = Number((bitLen >> BigInt(8 * i)) & 0xffn);

  const rotr = (x: number, n: number) => (x >>> n) | (x << (32 - n));
  const w = new Uint32Array(64);
  for (let off = 0; off < padLen; off += 64) {
    for (let i = 0; i < 16; i++)
      w[i] = (msg[off + i * 4] << 24) | (msg[off + i * 4 + 1] << 16) |
             (msg[off + i * 4 + 2] << 8) | msg[off + i * 4 + 3];
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + S1 + ch + K256[i] + w[i]) | 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) | 0;
      hh = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    h[0] = (h[0] + a) | 0; h[1] = (h[1] + b) | 0; h[2] = (h[2] + c) | 0; h[3] = (h[3] + d) | 0;
    h[4] = (h[4] + e) | 0; h[5] = (h[5] + f) | 0; h[6] = (h[6] + g) | 0; h[7] = (h[7] + hh) | 0;
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 8; i++)
    for (let j = 0; j < 4; j++) out[i * 4 + j] = (h[i] >>> (24 - 8 * j)) & 0xff;
  return out;
}

// Schema id: first 128 bits of SHA-256, as a 16-byte big-endian array.
export function schemaId(canonical: Uint8Array): Uint8Array {
  return sha256(canonical).slice(0, 16);
}
export function idHex(id: Uint8Array): string {
  return Array.from(id, (b) => b.toString(16).padStart(2, "0")).join("");
}
export function idFromHex(h: string): Uint8Array {
  if (h.length !== 32) throw new VeritateError("bad id hex");
  const id = new Uint8Array(16);
  for (let i = 0; i < 16; i++) id[i] = parseInt(h.slice(2 * i, 2 * i + 2), 16);
  return id;
}
function idEq(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

// ---------------------------------------------------------------------------
// Schema model
// ---------------------------------------------------------------------------

export type DefaultVal = number | bigint | boolean;
export interface FieldDef { id: number; name: string; ty: Type; default?: DefaultVal; }

// Byte size of a scalar default for `t`, or null if `t` cannot carry a default.
function defaultScalarSize(t: Type): number | null {
  if (t.k === "enum") return 4;
  if (t.k !== "scalar" || t.s === "string" || t.s === "bytes") return null;
  return SIZE_ALIGN[t.s][0];
}
function pushDefault(out: number[], t: Type, v: DefaultVal) {
  if (t.k === "scalar" && t.s === "f32") { for (const b of f32Bytes(Number(v))) out.push(b); return; }
  if (t.k === "scalar" && t.s === "f64") { for (const b of f64Bytes(Number(v))) out.push(b); return; }
  const size = defaultScalarSize(t)!;
  let big = typeof v === "bigint" ? v : BigInt(v === true ? 1 : v === false ? 0 : v);
  big &= (1n << BigInt(size * 8)) - 1n;
  for (let i = 0; i < size; i++) out.push(Number((big >> BigInt(8 * i)) & 0xffn));
}
function readDefault(cur: Cur, t: Type): DefaultVal {
  if (t.k === "scalar" && t.s === "f32") { const b = cur.take(4); for (let i = 0; i < 4; i++) _f.setUint8(i, b[i]); return _f.getFloat32(0, true); }
  if (t.k === "scalar" && t.s === "f64") { const b = cur.take(8); for (let i = 0; i < 8; i++) _f.setUint8(i, b[i]); return _f.getFloat64(0, true); }
  const size = defaultScalarSize(t)!;
  const b = cur.take(size);
  let big = 0n;
  for (let i = 0; i < size; i++) big |= BigInt(b[i]) << BigInt(8 * i);
  if (t.k === "scalar" && t.s === "bool") return big !== 0n;
  if (t.k === "scalar" && t.s[0] === "i") { const m = 1n << BigInt(size * 8 - 1); big = (big ^ m) - m; }
  if (t.k === "scalar" && (t.s === "u64" || t.s === "i64")) return big;
  return Number(big);
}
export interface StructDef { name: string; fields: FieldDef[]; mode: Mode; }
export interface EnumDef { name: string; variants: Array<[number, string]>; }
export type TypeDef = { struct: StructDef } | { enum: EnumDef };

function tdName(t: TypeDef): string {
  return "struct" in t ? t.struct.name : t.enum.name;
}
function isStructDef(t: TypeDef): t is { struct: StructDef } { return "struct" in t; }

const SIZE_ALIGN: Record<string, [number, number]> = {
  bool: [1, 1], u8: [1, 1], i8: [1, 1], u16: [2, 2], i16: [2, 2],
  u32: [4, 4], i32: [4, 4], f32: [4, 4], u64: [8, 8], i64: [8, 8], f64: [8, 8],
  string: [4, 4], bytes: [4, 4],
};
function slotSizeAlign(t: Type): [number, number] {
  if (t.k === "scalar") return SIZE_ALIGN[t.s];
  return [4, 4]; // struct / enum / list -> u32 offset (enum is a 4-byte class)
}

export interface FixedLayout {
  packed: false; bitmapBytes: number; slots: number[]; size: number; align: number; dense: boolean;
}
export interface PackedField { size: number; align: number; cls: number; sameLowMask: bigint; }
export interface PackedLayout {
  packed: true; bitmapBytes: number; dataStart: number; align: number;
  fields: PackedField[]; classMasks: bigint[];
}
export type Layout = FixedLayout | PackedLayout;

const CLASS_SIZES = [8, 4, 2, 1];
const alignUp = (x: number, a: number) => (x + a - 1) & ~(a - 1);
function popcount(x: bigint): number {
  let c = 0;
  while (x) { x &= x - 1n; c++; }
  return c;
}
export function packedFieldOffset(lay: PackedLayout, bitmap: bigint, pos: number): number {
  const f = lay.fields[pos];
  let off = lay.dataStart;
  for (let k = 0; k < f.cls; k++) off += popcount(bitmap & lay.classMasks[k]) * CLASS_SIZES[k];
  off += popcount(bitmap & f.sameLowMask) * f.size;
  return off;
}
export function packedBlockSize(lay: PackedLayout, bitmap: bigint): number {
  let off = lay.dataStart;
  for (let k = 0; k < 4; k++) off += popcount(bitmap & lay.classMasks[k]) * CLASS_SIZES[k];
  return alignUp(off, lay.align);
}

function classIndex(size: number): number {
  return size === 8 ? 0 : size === 4 ? 1 : size === 2 ? 2 : 3;
}
function computeLayout(fields: FieldDef[], mode: Mode): Layout {
  if (mode === "packed") return computePacked(fields);
  return computeFixed(fields, mode === "dense");
}
function computeFixed(fields: FieldDef[], dense: boolean): FixedLayout {
  const n = fields.length;
  const bitmapBytes = dense ? 0 : (n + 7) >> 3;
  const order = fields.map((_, i) => i).sort((a, b) => {
    const aa = slotSizeAlign(fields[a].ty)[1], ba = slotSizeAlign(fields[b].ty)[1];
    if (aa !== ba) return ba - aa;
    return fields[a].id - fields[b].id;
  });
  let cursor = bitmapBytes, maxAlign = 1;
  const slots = new Array<number>(n).fill(0);
  for (const i of order) {
    const [sz, al] = slotSizeAlign(fields[i].ty);
    maxAlign = Math.max(maxAlign, al);
    cursor = alignUp(cursor, al);
    slots[i] = cursor;
    cursor += sz;
  }
  return { packed: false, bitmapBytes, slots, size: alignUp(cursor, maxAlign), align: maxAlign, dense };
}
function computePacked(fields: FieldDef[]): PackedLayout {
  const n = fields.length;
  const bitmapBytes = (n + 7) >> 3;
  const classMasks = [0n, 0n, 0n, 0n];
  const sa: Array<[number, number, number]> = [];
  let maxAlign = 1;
  for (let p = 0; p < n; p++) {
    const [sz, al] = slotSizeAlign(fields[p].ty);
    maxAlign = Math.max(maxAlign, al);
    const cls = classIndex(sz);
    classMasks[cls] |= 1n << BigInt(p);
    sa.push([sz, al, cls]);
  }
  const align = maxAlign;
  const dataStart = alignUp(bitmapBytes, align);
  const pf: PackedField[] = [];
  for (let p = 0; p < n; p++) {
    const low = p ? (1n << BigInt(p)) - 1n : 0n;
    pf.push({ size: sa[p][0], align: sa[p][1], cls: sa[p][2], sameLowMask: classMasks[sa[p][2]] & low });
  }
  return { packed: true, bitmapBytes, dataStart, align, fields: pf, classMasks };
}

export class Schema {
  types: TypeDef[];
  root: number;
  canonical: Uint8Array;
  id: Uint8Array;
  layouts: Array<Layout | null>;

  constructor(types: TypeDef[], root: number) {
    validate(types, root);
    this.types = types;
    this.root = root;
    this.canonical = encodeCanonical(types, root);
    this.id = schemaId(this.canonical);
    this.layouts = types.map((t) =>
      isStructDef(t) ? computeLayout(t.struct.fields, t.struct.mode) : null);
  }
  structDef(i: number): StructDef {
    const t = this.types[i];
    if (!isStructDef(t)) throw new VeritateError("type is not a struct");
    return t.struct;
  }
  enumDef(i: number): EnumDef {
    const t = this.types[i];
    if (isStructDef(t)) throw new VeritateError("type is not an enum");
    return t.enum;
  }
  layout(i: number): Layout {
    const l = this.layouts[i];
    if (!l) throw new VeritateError("no layout");
    return l;
  }
  static fromCanonical(data: Uint8Array): Schema { return decodeCanonical(data); }
}

// --- canonical encoding ---

const enc = new TextEncoder();
const dec = new TextDecoder();
// Strict decoder for wire strings and schema names: invalid UTF-8 is
// untrusted-input corruption and must surface as a typed error, not silently
// become U+FFFD replacement characters (the wire spec §5).
const decFatal = new TextDecoder("utf-8", { fatal: true });
function utf8(bytes: Uint8Array): string {
  try {
    return decFatal.decode(bytes);
  } catch {
    throw new VeritateError("string field is not valid UTF-8");
  }
}

function pushBytes(out: number[], v: number, n: number) {
  for (let i = 0; i < n; i++) out.push((v >>> (8 * i)) & 0xff);
}
function encName(out: number[], s: string) {
  const b = enc.encode(s);
  pushBytes(out, b.length, 2);
  for (const x of b) out.push(x);
}
const SCALAR_CODE: Record<string, number> = {
  bool: 0x01, u8: 0x02, u16: 0x03, u32: 0x04, u64: 0x05, i8: 0x06, i16: 0x07,
  i32: 0x08, i64: 0x09, f32: 0x0a, f64: 0x0b, string: 0x10, bytes: 0x11,
};
const CODE_SCALAR: Record<number, ScalarName> = Object.fromEntries(
  Object.entries(SCALAR_CODE).map(([k, v]) => [v, k as ScalarName]));

function encType(out: number[], t: Type) {
  if (t.k === "scalar") out.push(SCALAR_CODE[t.s]);
  else if (t.k === "struct") { out.push(0x20); pushBytes(out, t.i, 2); }
  else if (t.k === "enum") { out.push(0x21); pushBytes(out, t.i, 2); }
  else if (t.k === "list") { out.push(0x22); encType(out, t.elem); }
  else if (t.k === "map") { out.push(0x23); encType(out, t.key); encType(out, t.value); }
  else { out.push(0x24); pushBytes(out, t.variants.length, 2); for (const vt of t.variants) encType(out, vt); }
}
const kindByte = (m: Mode) => (m === "sparse" ? 0 : m === "dense" ? 2 : 3);

function encodeCanonical(types: TypeDef[], root: number): Uint8Array {
  const out: number[] = [];
  for (const ch of enc.encode(SCHEMA_MAGIC)) out.push(ch);
  pushBytes(out, types.length, 2);
  for (const t of types) {
    if (isStructDef(t)) {
      const s = t.struct;
      out.push(kindByte(s.mode));
      encName(out, s.name);
      pushBytes(out, s.fields.length, 2);
      for (const f of s.fields) {
        pushBytes(out, f.id, 2);
        encName(out, f.name);
        encType(out, f.ty);
      }
    } else {
      out.push(1);
      encName(out, t.enum.name);
      pushBytes(out, t.enum.variants.length, 2);
      for (const [v, n] of t.enum.variants) { pushBytes(out, v, 4); encName(out, n); }
    }
  }
  pushBytes(out, root, 2);
  // Defaults section — appended only if some field has a default, so a schema
  // without defaults is byte-identical to the pre-defaults format.
  const defaults: Array<[number, number, Type, DefaultVal]> = [];
  types.forEach((t, ti) => {
    if (isStructDef(t)) for (const f of t.struct.fields) if (f.default !== undefined) defaults.push([ti, f.id, f.ty, f.default]);
  });
  if (defaults.length) {
    pushBytes(out, defaults.length, 2);
    for (const [ti, fid, ty, val] of defaults) { pushBytes(out, ti, 2); pushBytes(out, fid, 2); pushDefault(out, ty, val); }
  }
  return new Uint8Array(out);
}

class Cur {
  b: Uint8Array;
  p = 0;
  constructor(b: Uint8Array) { this.b = b; }
  take(n: number): Uint8Array {
    if (this.p + n > this.b.length) throw new VeritateError("schema truncated");
    const s = this.b.subarray(this.p, this.p + n);
    this.p += n;
    return s;
  }
  u8() { return this.take(1)[0]; }
  u16() { const s = this.take(2); return s[0] | (s[1] << 8); }
  u32() { const s = this.take(4); return (s[0] | (s[1] << 8) | (s[2] << 16) | (s[3] << 24)) >>> 0; }
  name() { return utf8(this.take(this.u16())); }
  typeExpr(typeCount: number, depth = 0): Type {
    if (depth > MAX_TYPE_DEPTH) throw new VeritateError("type nesting exceeds limit");
    const code = this.u8();
    if (code in CODE_SCALAR) return { k: "scalar", s: CODE_SCALAR[code] };
    if (code === 0x20) { const i = this.u16(); if (i >= typeCount) throw new VeritateError("bad struct index"); return { k: "struct", i }; }
    if (code === 0x21) { const i = this.u16(); if (i >= typeCount) throw new VeritateError("bad enum index"); return { k: "enum", i }; }
    if (code === 0x22) return { k: "list", elem: this.typeExpr(typeCount, depth + 1) };
    if (code === 0x23) return { k: "map", key: this.typeExpr(typeCount, depth + 1), value: this.typeExpr(typeCount, depth + 1) };
    if (code === 0x24) {
      const n = this.u16();
      if (n === 0) throw new VeritateError("union has no variants");
      const variants: Type[] = [];
      for (let i = 0; i < n; i++) variants.push(this.typeExpr(typeCount, depth + 1));
      return { k: "union", variants };
    }
    throw new VeritateError("unknown type code " + code);
  }
}

function decodeCanonical(data: Uint8Array): Schema {
  const cur = new Cur(data);
  if (dec.decode(cur.take(4)) !== SCHEMA_MAGIC) throw new VeritateError("bad VSC1 magic");
  const typeCount = cur.u16();
  const types: TypeDef[] = [];
  for (let t = 0; t < typeCount; t++) {
    const kind = cur.u8();
    const name = cur.name();
    if (kind === 0 || kind === 2 || kind === 3) {
      const fc = cur.u16();
      const fields: FieldDef[] = [];
      for (let i = 0; i < fc; i++) {
        const id = cur.u16();
        const fname = cur.name();
        fields.push({ id, name: fname, ty: cur.typeExpr(typeCount) });
      }
      const mode: Mode = kind === 2 ? "dense" : kind === 3 ? "packed" : "sparse";
      types.push({ struct: { name, fields, mode } });
    } else if (kind === 1) {
      const vc = cur.u16();
      const variants: Array<[number, string]> = [];
      for (let i = 0; i < vc; i++) { const v = cur.u32(); variants.push([v, cur.name()]); }
      types.push({ enum: { name, variants } });
    } else throw new VeritateError("unknown type kind " + kind);
  }
  const root = cur.u16();
  // Optional defaults section.
  if (cur.p < data.length) {
    const count = cur.u16();
    // The encoder omits the section when there are no defaults, so a present-
    // but-empty section (count 0) is a non-canonical encoding — reject it.
    if (count === 0) throw new VeritateError("empty defaults section must be omitted, not encoded as count 0");
    for (let i = 0; i < count; i++) {
      const ti = cur.u16(), fid = cur.u16();
      const td = types[ti];
      if (!td || !isStructDef(td)) throw new VeritateError("default references unknown type");
      const fld = td.struct.fields.find((f) => f.id === fid);
      if (!fld) throw new VeritateError("default references unknown field");
      if (defaultScalarSize(fld.ty) === null) throw new VeritateError("default on a non-scalar field");
      fld.default = readDefault(cur, fld.ty);
    }
  }
  if (cur.p !== data.length) throw new VeritateError("trailing bytes after schema");
  const schema = new Schema(types, root);
  // Strict canonicity: the decoded schema must re-encode to exactly its input
  // bytes. The structural checks above miss some non-canonical forms (e.g. a
  // bool default byte other than 0/1, or defaults-section entries out of order
  // or duplicated); the byte comparison closes the whole class, keeping one
  // schema id <-> one byte string (matches the Rust engine).
  const canon = schema.canonical;
  let same = canon.length === data.length;
  for (let i = 0; same && i < canon.length; i++) same = canon[i] === data[i];
  if (!same) throw new VeritateError("schema is not in canonical form (re-encoding differs)");
  return schema;
}

function utf8Cmp(a: string, b: string): number {
  const ea = enc.encode(a), eb = enc.encode(b);
  const n = Math.min(ea.length, eb.length);
  for (let i = 0; i < n; i++) if (ea[i] !== eb[i]) return ea[i] - eb[i];
  return ea.length - eb.length;
}

function validate(types: TypeDef[], root: number) {
  if (types.length === 0) throw new VeritateError("schema has no types");
  for (let i = 1; i < types.length; i++)
    if (utf8Cmp(tdName(types[i - 1]), tdName(types[i])) >= 0) throw new VeritateError("types not in canonical order");
  const checkRef = (t: Type, depth = 0) => {
    if (depth > MAX_TYPE_DEPTH) throw new VeritateError("type nesting exceeds limit");
    if (t.k === "struct") { if (!(t.i < types.length && isStructDef(types[t.i]))) throw new VeritateError("ref not a struct"); }
    else if (t.k === "enum") { if (!(t.i < types.length && !isStructDef(types[t.i]))) throw new VeritateError("ref not an enum"); }
    else if (t.k === "list") checkRef(t.elem, depth + 1);
    else if (t.k === "map") {
      if (!isValidMapKey(t.key)) throw new VeritateError("invalid map key type");
      checkRef(t.key, depth + 1);
      checkRef(t.value, depth + 1);
    }
    else if (t.k === "union") {
      if (t.variants.length === 0) throw new VeritateError("union has no variants");
      for (const vt of t.variants) checkRef(vt, depth + 1);
    }
  };
  for (const t of types) {
    if (isStructDef(t)) {
      const s = t.struct;
      if (!s.name) throw new VeritateError("empty type name");
      if (s.mode === "packed" && s.fields.length > 64) throw new VeritateError("packed limited to 64 fields");
      for (let i = 1; i < s.fields.length; i++) if (s.fields[i - 1].id >= s.fields[i].id) throw new VeritateError("fields not ascending");
      for (const f of s.fields) {
        if (!f.name) throw new VeritateError("empty field name");
        checkRef(f.ty);
        if (f.default !== undefined && defaultScalarSize(f.ty) === null)
          throw new VeritateError("a default is only allowed on a scalar field");
      }
    } else {
      for (let i = 1; i < t.enum.variants.length; i++)
        if (t.enum.variants[i - 1][0] >= t.enum.variants[i][0]) throw new VeritateError("variants not ascending");
    }
  }
  if (!(root < types.length && isStructDef(types[root]))) throw new VeritateError("root must be a struct");
}

// ---------------------------------------------------------------------------
// Builder
// ---------------------------------------------------------------------------

export type Dt = ScalarName | "str" | { named: string } | { list: Dt } | { map: [Dt, Dt] } | { union: Dt[] };
export const named = (name: string): Dt => ({ named: name });
export const listOf = (elem: Dt): Dt => ({ list: elem });
export const mapOf = (key: Dt, value: Dt): Dt => ({ map: [key, value] });
export const unionOf = (variants: Dt[]): Dt => ({ union: variants });
export type DraftField = [number, string, Dt];

export class SchemaBuilder {
  private drafts: Array<{ name: string; struct: boolean; mode: Mode; fields: DraftField[]; variants: Array<[number, string]> }> = [];
  private defaults: Array<[string, number, DefaultVal]> = [];

  addStruct(name: string, fields: DraftField[]): this { this.drafts.push({ name, struct: true, mode: "sparse", fields, variants: [] }); return this; }
  addDenseStruct(name: string, fields: DraftField[]): this { this.drafts.push({ name, struct: true, mode: "dense", fields, variants: [] }); return this; }
  addPackedStruct(name: string, fields: DraftField[]): this { this.drafts.push({ name, struct: true, mode: "packed", fields, variants: [] }); return this; }
  addEnum(name: string, variants: Array<[number, string]>): this { this.drafts.push({ name, struct: false, mode: "sparse", fields: [], variants }); return this; }
  /** Give a scalar field a custom default (surfaced by StructReader.getOrDefault). */
  setDefault(structName: string, fieldId: number, value: DefaultVal): this { this.defaults.push([structName, fieldId, value]); return this; }

  build(root: string): Schema {
    const drafts = [...this.drafts].sort((a, b) => utf8Cmp(a.name, b.name));
    for (let i = 1; i < drafts.length; i++) if (drafts[i - 1].name === drafts[i].name) throw new VeritateError("duplicate type name");
    const indexOf = (n: string) => { const i = drafts.findIndex((d) => d.name === n); if (i < 0) throw new VeritateError("unknown type " + n); return i; };
    const resolve = (dt: Dt): Type => {
      if (typeof dt === "string") {
        if (dt === "str" || dt === "string") return { k: "scalar", s: "string" };
        if (dt in SCALAR_CODE || dt === "bytes") return { k: "scalar", s: dt as ScalarName };
        throw new VeritateError("unknown scalar " + dt);
      }
      if ("named" in dt) { const i = indexOf(dt.named); return drafts[i].struct ? { k: "struct", i } : { k: "enum", i }; }
      if ("list" in dt) return { k: "list", elem: resolve(dt.list) };
      if ("map" in dt) return { k: "map", key: resolve(dt.map[0]), value: resolve(dt.map[1]) };
      return { k: "union", variants: dt.union.map(resolve) };
    };
    const types: TypeDef[] = [];
    for (const d of drafts) {
      if (d.struct) {
        const fields: FieldDef[] = d.fields.map(([id, name, ty]) => ({ id, name, ty: resolve(ty) }));
        fields.sort((a, b) => a.id - b.id);
        for (let i = 1; i < fields.length; i++) if (fields[i - 1].id === fields[i].id) throw new VeritateError("duplicate field id");
        types.push({ struct: { name: d.name, fields, mode: d.mode } });
      } else {
        const variants = [...d.variants].sort((a, b) => a[0] - b[0]);
        for (let i = 1; i < variants.length; i++) if (variants[i - 1][0] === variants[i][0]) throw new VeritateError("duplicate variant");
        types.push({ enum: { name: d.name, variants } });
      }
    }
    // Apply custom defaults to their fields.
    for (const [sname, fid, value] of this.defaults) {
      const td = types.find((t) => isStructDef(t) && t.struct.name === sname);
      if (!td || !isStructDef(td)) throw new VeritateError("default references unknown type " + sname);
      const fld = td.struct.fields.find((f) => f.id === fid);
      if (!fld) throw new VeritateError("default references unknown field " + fid);
      fld.default = value;
    }
    return new Schema(types, indexOf(root));
  }
}

// ---------------------------------------------------------------------------
// Value (write path)
// ---------------------------------------------------------------------------

export type StructVal = { $s: Array<[number, Value]> };
export type MapVal = { $m: Array<[Value, Value]> };
export type UnionVal = { $u: [number, Value] };
export type Value = boolean | number | bigint | string | Uint8Array | Value[] | StructVal | MapVal | UnionVal;
export const st = (entries: Array<[number, Value]>): StructVal => ({ $s: entries });
export const mp = (entries: Array<[Value, Value]>): MapVal => ({ $m: entries });
export const un = (tag: number, value: Value): UnionVal => ({ $u: [tag, value] });
function isStructVal(v: Value): v is StructVal { return typeof v === "object" && v !== null && "$s" in (v as object); }

// Canonical key comparison, matching the Rust reference: strings by UTF-8
// bytes (utf8Cmp), everything else numerically (bool false<true, via BigInt).
function mapKeyBig(v: Value): bigint {
  if (typeof v === "bigint") return v;
  if (typeof v === "boolean") return v ? 1n : 0n;
  return BigInt(v as number);
}
function mapKeyCmp(a: Value, b: Value, isStr: boolean): number {
  if (isStr) return utf8Cmp(a as string, b as string);
  const x = mapKeyBig(a), y = mapKeyBig(b);
  return x < y ? -1 : x > y ? 1 : 0;
}

// ---------------------------------------------------------------------------
// Encoder
// ---------------------------------------------------------------------------

class Encoder {
  schema: Schema;
  buf: number[] = [];
  constructor(schema: Schema) { this.schema = schema; }

  padTo(a: number): number { const t = alignUp(this.buf.length, a); while (this.buf.length < t) this.buf.push(0); return t; }
  patchU32(at: number, v: number) { for (let i = 0; i < 4; i++) this.buf[at + i] = (v >>> (8 * i)) & 0xff; }

  writeStruct(ti: number, value: StructVal): number {
    const sd = this.schema.structDef(ti);
    if (sd.mode === "packed") return this.writePacked(ti, value);
    const lay = this.schema.layout(ti) as FixedLayout;
    const base = this.padTo(lay.align);
    for (let i = 0; i < lay.size; i++) this.buf.push(0);
    this.fillFixed(base, ti, value);
    return base;
  }
  private fillFixed(base: number, ti: number, value: StructVal) {
    const sd = this.schema.structDef(ti);
    const lay = this.schema.layout(ti) as FixedLayout;
    const posOf = new Map(sd.fields.map((f, i) => [f.id, i]));
    const seen = new Set<number>();
    const heap: Array<[number, Value, Type]> = [];
    for (const [id, val] of value.$s) {
      const pos = posOf.get(id);
      if (pos === undefined) throw new VeritateError("unknown field id " + id);
      if (seen.has(id)) throw new VeritateError("duplicate field id " + id);
      seen.add(id);
      if (sd.mode !== "dense") this.buf[base + (pos >> 3)] |= 1 << (pos & 7);
      const slot = base + lay.slots[pos];
      const ty = sd.fields[pos].ty;
      if (isHeap(ty)) heap.push([slot, val, ty]);
      else this.storeScalar(slot, val, ty);
    }
    if (sd.mode === "dense" && seen.size !== sd.fields.length)
      throw new VeritateError("dense struct missing field");
    for (const [slot, val, ty] of heap) this.patchU32(slot, this.writeHeap(val, ty));
  }
  private writePacked(ti: number, value: StructVal): number {
    const sd = this.schema.structDef(ti);
    const lay = this.schema.layout(ti) as PackedLayout;
    const posOf = new Map(sd.fields.map((f, i) => [f.id, i]));
    let bitmap = 0n;
    const present: Array<[number, Value, Type]> = [];
    for (const [id, val] of value.$s) {
      const pos = posOf.get(id);
      if (pos === undefined) throw new VeritateError("unknown field id " + id);
      const bit = 1n << BigInt(pos);
      if (bitmap & bit) throw new VeritateError("duplicate field id " + id);
      bitmap |= bit;
      present.push([pos, val, sd.fields[pos].ty]);
    }
    const size = packedBlockSize(lay, bitmap);
    const base = this.padTo(lay.align);
    for (let i = 0; i < size; i++) this.buf.push(0);
    for (let i = 0; i < lay.bitmapBytes; i++) this.buf[base + i] = Number((bitmap >> BigInt(8 * i)) & 0xffn);
    const heap: Array<[number, Value, Type]> = [];
    for (const [pos, val, ty] of present) {
      const slot = base + packedFieldOffset(lay, bitmap, pos);
      if (isHeap(ty)) heap.push([slot, val, ty]);
      else this.storeScalar(slot, val, ty);
    }
    for (const [slot, val, ty] of heap) this.patchU32(slot, this.writeHeap(val, ty));
    return base;
  }

  private storeScalar(at: number, v: Value, ty: Type) { this.writeScalarBytes(at, false, v, ty); }
  private pushScalar(v: Value, ty: Type) { this.writeScalarBytes(0, true, v, ty); }
  private writeScalarBytes(at: number, push: boolean, v: Value, ty: Type) {
    const put = (bytes: number[]) => {
      if (push) for (const x of bytes) this.buf.push(x);
      else for (let i = 0; i < bytes.length; i++) this.buf[at + i] = bytes[i];
    };
    const putInt = (n: number) => {
      let big = typeof v === "bigint" ? v : BigInt(v as number);
      big &= (1n << BigInt(n * 8)) - 1n; // two's complement low bytes (signed too)
      const bytes: number[] = [];
      for (let i = 0; i < n; i++) bytes.push(Number((big >> BigInt(8 * i)) & 0xffn));
      put(bytes);
    };
    if (ty.k === "enum") { putInt(4); return; } // enums are a u32 class
    const s = (ty as { s: ScalarName }).s;
    if (s === "bool") { put([v ? 1 : 0]); return; }
    if (s === "f32") { put(f32Bytes(Number(v))); return; }
    if (s === "f64") { put(f64Bytes(Number(v))); return; }
    putInt(SIZE_ALIGN[s][0]);
  }

  private writeHeap(v: Value, ty: Type): number {
    if (ty.k === "scalar" && ty.s === "string") return this.writeBlob(enc.encode(v as string));
    if (ty.k === "scalar" && ty.s === "bytes") return this.writeBlob(v as Uint8Array);
    if (ty.k === "struct") return this.writeStruct(ty.i, v as StructVal);
    if (ty.k === "list") return this.writeList(ty.elem, v as Value[]);
    if (ty.k === "map") return this.writeMap(ty.key, ty.value, (v as MapVal).$m);
    if (ty.k === "union") return this.writeUnion(ty.variants, (v as UnionVal).$u);
    throw new VeritateError("not a heap type");
  }

  private writeUnion(variants: Type[], tv: [number, Value]): number {
    const [tag, inner] = tv;
    if (tag < 0 || tag >= variants.length) throw new VeritateError("union tag out of range");
    const vty = variants[tag];
    const [pslot, palign] = slotSizeAlign(vty);
    const payloadOff = alignUp(4, palign);
    const blockAlign = Math.max(4, palign);
    const blockSize = alignUp(payloadOff + pslot, blockAlign);
    const base = this.padTo(blockAlign);
    for (let i = 0; i < blockSize; i++) this.buf.push(0);
    this.patchU32(base, tag);
    const slot = base + payloadOff;
    if (isHeap(vty)) this.patchU32(slot, this.writeHeap(inner, vty));
    else this.storeScalar(slot, inner, vty);
    return base;
  }

  private writeMap(keyTy: Type, valTy: Type, entries: Array<[Value, Value]>): number {
    const lay = computeFixed([{ id: 0, name: "", ty: keyTy }, { id: 1, name: "", ty: valTy }], true);
    const isStr = keyTy.k === "scalar" && keyTy.s === "string";
    const sorted = entries.slice().sort((a, b) => mapKeyCmp(a[0], b[0], isStr));
    for (let i = 1; i < sorted.length; i++)
      if (mapKeyCmp(sorted[i - 1][0], sorted[i][0], isStr) === 0) throw new VeritateError("duplicate map key");
    const off = this.padTo(4);
    for (let i = 0; i < 4; i++) this.buf.push((sorted.length >>> (8 * i)) & 0xff);
    const base = this.padTo(lay.align);
    for (let i = 0; i < lay.size * sorted.length; i++) this.buf.push(0);
    const heap: Array<[number, Value, Type]> = [];
    for (let r = 0; r < sorted.length; r++) {
      const entryBase = base + r * lay.size;
      const slots: Array<[number, Type, Value]> = [
        [lay.slots[0], keyTy, sorted[r][0]],
        [lay.slots[1], valTy, sorted[r][1]],
      ];
      for (const [slotOff, ty, val] of slots) {
        const slot = entryBase + slotOff;
        if (isHeap(ty)) heap.push([slot, val, ty]);
        else this.storeScalar(slot, val, ty);
      }
    }
    for (const [slot, val, ty] of heap) this.patchU32(slot, this.writeHeap(val, ty));
    return off;
  }
  private writeBlob(data: Uint8Array): number {
    const off = this.padTo(4);
    for (let i = 0; i < 4; i++) this.buf.push((data.length >>> (8 * i)) & 0xff);
    for (const x of data) this.buf.push(x);
    return off;
  }
  private elemInfo(elem: Type): [number, number, number] { // stride, align, 0=scalar 1=ref 2=inline
    if (elem.k === "struct") {
      const lay = this.schema.layout(elem.i);
      if (lay.packed) return [4, 4, 1];
      return [lay.size, lay.align, 2];
    }
    if (elem.k === "list" || elem.k === "map" || elem.k === "union" || (elem.k === "scalar" && (elem.s === "string" || elem.s === "bytes"))) return [4, 4, 1];
    const [sz, al] = slotSizeAlign(elem);
    return [sz, al, 0];
  }
  private writeList(elem: Type, items: Value[]): number {
    const [stride, elemAlign, kind] = this.elemInfo(elem);
    const off = this.padTo(4);
    for (let i = 0; i < 4; i++) this.buf.push((items.length >>> (8 * i)) & 0xff);
    this.padTo(elemAlign);
    if (kind === 0) { for (const it of items) this.pushScalar(it, elem); }
    else if (kind === 1) {
      const slotsBase = this.buf.length;
      for (let i = 0; i < items.length * 4; i++) this.buf.push(0);
      for (let i = 0; i < items.length; i++) this.patchU32(slotsBase + i * 4, this.writeHeap(items[i], elem));
    } else {
      // kind 2 is only produced for fixed-size struct elements, so `elem` is a
      // struct here. Narrow it explicitly rather than asserting: the check is
      // free, and if the invariant ever breaks this says so instead of reading
      // a field that does not exist.
      if (elem.k !== "struct") throw new VeritateError("inline element is not a struct");
      const base = this.buf.length;
      for (let i = 0; i < stride * items.length; i++) this.buf.push(0);
      for (let i = 0; i < items.length; i++) this.fillFixed(base + i * stride, elem.i, items[i] as StructVal);
    }
    return off;
  }
}

function isHeap(t: Type): boolean {
  return t.k === "list" || t.k === "struct" || t.k === "map" || t.k === "union" || (t.k === "scalar" && (t.s === "string" || t.s === "bytes"));
}
const _f = new DataView(new ArrayBuffer(8));
function f32Bytes(x: number): number[] { _f.setFloat32(0, x, true); return [_f.getUint8(0), _f.getUint8(1), _f.getUint8(2), _f.getUint8(3)]; }
function f64Bytes(x: number): number[] { _f.setFloat64(0, x, true); const o: number[] = []; for (let i = 0; i < 8; i++) o.push(_f.getUint8(i)); return o; }

export function encode(schema: Schema, root: Value, mode: SchemaMode = "hashOnly"): Uint8Array {
  if (!isStructVal(root)) throw new VeritateError("root must be a struct");
  const e = new Encoder(schema);
  const inline = mode === "inline";
  for (const ch of enc.encode(MESSAGE_MAGIC)) e.buf.push(ch);
  pushBytes(e.buf, inline ? FLAG_INLINE_SCHEMA : 0, 2);
  pushBytes(e.buf, 0, 2); // reserved
  for (let i = 0; i < 16; i++) e.buf.push(schema.id[15 - i]); // u128 little-endian
  pushBytes(e.buf, 0, 4); // root offset placeholder
  const canon = inline ? schema.canonical : new Uint8Array(0);
  pushBytes(e.buf, canon.length, 4);
  for (const x of canon) e.buf.push(x);
  e.padTo(8);
  const rootOff = e.writeStruct(schema.root, root);
  e.patchU32(24, rootOff);
  return new Uint8Array(e.buf);
}

// ---------------------------------------------------------------------------
// Resolver
// ---------------------------------------------------------------------------

type Load =
  | { t: "bool" }
  | { t: "num"; from: ScalarName; to: ScalarName }
  | { t: "enum" } | { t: "str" } | { t: "bytes" }
  | { t: "struct"; plan: number }
  | { t: "list"; elem: ElemPlan }
  | { t: "map"; key: Load; value: Load; stride: number; align: number; keyOff: number; valueOff: number }
  | { t: "union"; variants: Array<{ load: Load; payloadOff: number }> };
interface ElemPlan { load: Load; stride: number; align: number; inline: boolean; }
type FieldSource =
  | { s: "absent" }
  | { s: "slot"; offset: number; pbyte: number; pmask: number; load: Load }
  | { s: "packed"; wpos: number; load: Load };
interface StructPlan { readerType: number; writerType: number; writerPacked: boolean; fields: Array<[number, FieldSource]>; }

const WIDEN = new Set([
  "u8>u16", "u8>u32", "u8>u64", "u16>u32", "u16>u64", "u32>u64",
  "i8>i16", "i8>i32", "i8>i64", "i16>i32", "i16>i64", "i32>i64", "f32>f64",
]);
function numKind(t: Type): ScalarName | null { return t.k === "scalar" && NUM_KINDS.includes(t.s) ? t.s : null; }

export class Resolver {
  writer: Schema;
  reader: Schema;
  plans: StructPlan[] = [];
  rootPlan: number;
  private memo = new Map<string, number>();

  constructor(writer: Schema, reader: Schema) {
    this.writer = writer;
    this.reader = reader;
    this.rootPlan = this.pair(writer.root, reader.root, 0);
  }
  static identity(s: Schema): Resolver { return new Resolver(s, s); }
  get writerId(): Uint8Array { return this.writer.id; }

  private pair(wi: number, ri: number, depth: number): number {
    if (depth > MAX_RESOLVE_DEPTH) throw new VeritateError("schema resolution exceeds depth limit");
    const key = wi + ":" + ri;
    const cached = this.memo.get(key);
    if (cached !== undefined) return cached;
    const idx = this.plans.length;
    const wsd = this.writer.structDef(wi);
    const plan: StructPlan = { readerType: ri, writerType: wi, writerPacked: wsd.mode === "packed", fields: [] };
    this.plans.push(plan);
    this.memo.set(key, idx);
    const rsd = this.reader.structDef(ri);
    const wlay = this.writer.layout(wi);
    for (const rf of rsd.fields) {
      const wpos = wsd.fields.findIndex((f) => f.id === rf.id);
      let src: FieldSource;
      if (wpos < 0) src = { s: "absent" };
      else {
        const load = this.compat(wsd.fields[wpos].ty, rf.ty, rf, depth + 1);
        if (plan.writerPacked) src = { s: "packed", wpos, load };
        else {
          const fl = wlay as FixedLayout;
          src = { s: "slot", offset: fl.slots[wpos], pbyte: wsd.mode === "dense" ? 0 : wpos >> 3, pmask: wsd.mode === "dense" ? 0 : 1 << (wpos & 7), load };
        }
      }
      plan.fields.push([rf.id, src]);
    }
    plan.fields = plan.fields; // (already set)
    this.plans[idx].fields = plan.fields;
    return idx;
  }
  private compat(w: Type, r: Type, rf: FieldDef, depth: number): Load {
    if (depth > MAX_RESOLVE_DEPTH) throw new VeritateError("schema resolution exceeds depth limit");
    const wk = numKind(w), rk = numKind(r);
    if (wk && rk) {
      if (wk === rk || WIDEN.has(wk + ">" + rk)) return { t: "num", from: wk, to: rk };
      throw new VeritateError(`field ${rf.name}: cannot widen ${wk} to ${rk}`);
    }
    if (w.k === "scalar" && r.k === "scalar" && w.s === "bool" && r.s === "bool") return { t: "bool" };
    if (w.k === "scalar" && r.k === "scalar" && w.s === "string" && r.s === "string") return { t: "str" };
    if (w.k === "scalar" && r.k === "scalar" && w.s === "bytes" && r.s === "bytes") return { t: "bytes" };
    if (w.k === "enum" && r.k === "enum") return { t: "enum" };
    if (w.k === "struct" && r.k === "struct") return { t: "struct", plan: this.pair(w.i, r.i, depth + 1) };
    if (w.k === "list" && r.k === "list") {
      const load = this.compat(w.elem, r.elem, rf, depth + 1);
      const [stride, align, inline] = writerElem(this.writer, w.elem);
      return { t: "list", elem: { load, stride, align, inline } };
    }
    if (w.k === "map" && r.k === "map") {
      if (!typeEq(w.key, r.key)) throw new VeritateError(`field ${rf.name}: map key type changed`);
      const key = this.compat(w.key, r.key, rf, depth + 1);
      const value = this.compat(w.value, r.value, rf, depth + 1);
      const lay = computeFixed([{ id: 0, name: "", ty: w.key }, { id: 1, name: "", ty: w.value }], true);
      return { t: "map", key, value, stride: lay.size, align: lay.align, keyOff: lay.slots[0], valueOff: lay.slots[1] };
    }
    if (w.k === "union" && r.k === "union") {
      if (w.variants.length !== r.variants.length) throw new VeritateError(`field ${rf.name}: union variant count changed`);
      const variants = w.variants.map((wv, i) => ({
        load: this.compat(wv, r.variants[i], rf, depth + 1),
        payloadOff: unionPayloadOffset(wv),
      }));
      return { t: "union", variants };
    }
    throw new VeritateError(`field ${rf.name}: incompatible types`);
  }
}
function writerElem(writer: Schema, elem: Type): [number, number, boolean] {
  if (elem.k === "struct") { const lay = writer.layout(elem.i); return lay.packed ? [4, 4, false] : [lay.size, lay.align, true]; }
  if (elem.k === "list" || (elem.k === "scalar" && (elem.s === "string" || elem.s === "bytes"))) return [4, 4, false];
  const [sz, al] = slotSizeAlign(elem);
  return [sz, al, false];
}

// ---------------------------------------------------------------------------
// Reader (bytes zero-copy; JS strings copy on decode)
// ---------------------------------------------------------------------------

export type RefValue = boolean | number | bigint | string | Uint8Array | StructReader | ListReader | MapReader | UnionReader;

function reqBounds(len: number, off: number, n: number) { if (off < 0 || off + n > len) throw new VeritateError("out of bounds"); }
function rdU32(b: Uint8Array, off: number): number { reqBounds(b.length, off, 4); return (b[off] | (b[off + 1] << 8) | (b[off + 2] << 16) | (b[off + 3] << 24)) >>> 0; }
function rdUintBig(b: Uint8Array, off: number, n: number): bigint { reqBounds(b.length, off, n); let v = 0n; for (let i = 0; i < n; i++) v |= BigInt(b[off + i]) << BigInt(8 * i); return v; }

/** Per-read traversal budget (the wire spec §5.2): an opt-in guard against
 * amplification-DoS on untrusted messages. Offsets are absolute and may
 * alias, so a small hostile message can point many fields at one large
 * sub-object; a bounded read charges every byte it touches (aliased re-reads
 * recharge), capping total work with a typed error. Use with
 * `Message.rootBounded` / `Message.verify`; `undefined` = unbounded (the
 * trusted, zero-cost path). */
export class Budget {
  remaining: number;
  constructor(limit: number) { this.remaining = limit; }
  charge(n: number) {
    if (n > this.remaining) throw new VeritateError("traversal budget exceeded");
    this.remaining -= n;
  }
}
function charge(budget: Budget | undefined, n: number) { if (budget) budget.charge(n); }

export class StructReader {
  buf: Uint8Array;
  base: number;
  plan: StructPlan;
  resolver: Resolver;
  budget?: Budget;
  constructor(buf: Uint8Array, base: number, plan: StructPlan, resolver: Resolver, budget?: Budget) {
    this.buf = buf; this.base = base; this.plan = plan; this.resolver = resolver; this.budget = budget;
  }
  structDef(): StructDef { return this.resolver.reader.structDef(this.plan.readerType); }
  get(id: number): RefValue | null {
    const entry = this.plan.fields.find((f) => f[0] === id);
    if (!entry) throw new VeritateError("unknown field id " + id);
    const src = entry[1];
    if (src.s === "absent") return null;
    if (src.s === "slot") {
      if (src.pmask !== 0) { charge(this.budget, 1); reqBounds(this.buf.length, this.base + src.pbyte, 1); if ((this.buf[this.base + src.pbyte] & src.pmask) === 0) return null; }
      return loadAt(this.buf, this.resolver, src.load, this.base + src.offset, this.budget);
    }
    const lay = this.resolver.writer.layout(this.plan.writerType) as PackedLayout;
    charge(this.budget, lay.bitmapBytes);
    const bmp = rdUintBig(this.buf, this.base, lay.bitmapBytes);
    if ((bmp & (1n << BigInt(src.wpos))) === 0n) return null;
    return loadAt(this.buf, this.resolver, src.load, this.base + packedFieldOffset(lay, bmp, src.wpos), this.budget);
  }
  /** Like get(), but returns the reader schema's custom default when the field
   * is absent. Presence (get) is unchanged. */
  getOrDefault(id: number): RefValue | null {
    const v = this.get(id);
    if (v !== null) return v;
    const f = this.structDef().fields.find((f) => f.id === id);
    return f && f.default !== undefined ? f.default : null;
  }
  toValue(): StructVal {
    const out: Array<[number, Value]> = [];
    for (const f of this.structDef().fields) {
      const v = this.get(f.id);
      if (v !== null) out.push([f.id, refToValue(v)]);
    }
    return st(out);
  }
}

export class ListReader {
  buf: Uint8Array;
  resolver: Resolver;
  elem: ElemPlan;
  elemsBase: number;
  count: number;
  budget?: Budget;
  constructor(buf: Uint8Array, resolver: Resolver, elem: ElemPlan, elemsBase: number, count: number, budget?: Budget) {
    this.buf = buf; this.resolver = resolver; this.elem = elem; this.elemsBase = elemsBase; this.count = count; this.budget = budget;
  }
  get length(): number { return this.count; }
  get(i: number): RefValue {
    if (i < 0 || i >= this.count) throw new VeritateError("list index out of bounds");
    const at = this.elemsBase + i * this.elem.stride;
    if (this.elem.load.t === "struct" && this.elem.inline)
      return new StructReader(this.buf, at, this.resolver.plans[this.elem.load.plan], this.resolver, this.budget);
    return loadAt(this.buf, this.resolver, this.elem.load, at, this.budget);
  }
}

/** A map<K, V> read lazily; entries are stored sorted by key, so `get` yields
 * them in canonical order as [key, value] pairs. */
export class MapReader {
  buf: Uint8Array;
  resolver: Resolver;
  load: Extract<Load, { t: "map" }>;
  entriesBase: number;
  count: number;
  budget?: Budget;
  constructor(buf: Uint8Array, resolver: Resolver, load: Extract<Load, { t: "map" }>, entriesBase: number, count: number, budget?: Budget) {
    this.buf = buf; this.resolver = resolver; this.load = load; this.entriesBase = entriesBase; this.count = count; this.budget = budget;
  }
  get length(): number { return this.count; }
  get(i: number): [RefValue, RefValue] {
    if (i < 0 || i >= this.count) throw new VeritateError("map index out of bounds");
    const entry = this.entriesBase + i * this.load.stride;
    const key = loadAt(this.buf, this.resolver, this.load.key, entry + this.load.keyOff, this.budget);
    const value = loadAt(this.buf, this.resolver, this.load.value, entry + this.load.valueOff, this.budget);
    return [key, value];
  }
}

/** A union<…> value read lazily: a variant `tag` and the selected variant's
 * `value`. */
export class UnionReader {
  buf: Uint8Array;
  resolver: Resolver;
  load: Extract<Load, { t: "union" }>;
  base: number;
  tag: number;
  budget?: Budget;
  constructor(buf: Uint8Array, resolver: Resolver, load: Extract<Load, { t: "union" }>, base: number, tag: number, budget?: Budget) {
    this.buf = buf; this.resolver = resolver; this.load = load; this.base = base; this.tag = tag; this.budget = budget;
  }
  value(): RefValue {
    const vp = this.load.variants[this.tag];
    if (!vp) throw new VeritateError("union tag out of range");
    return loadAt(this.buf, this.resolver, vp.load, this.base + vp.payloadOff, this.budget);
  }
}

// On a bounded read (budget set) every byte touched is charged before/at the
// read, so aliased offsets recharge on each visit and total work is capped
// (the wire spec §5.2).
function loadAt(buf: Uint8Array, r: Resolver, load: Load, at: number, budget?: Budget): RefValue {
  switch (load.t) {
    case "bool": charge(budget, 1); reqBounds(buf.length, at, 1); return buf[at] !== 0;
    case "num": {
      const [sz] = SIZE_ALIGN[load.from];
      charge(budget, sz);
      if (load.from === "f32") { reqBounds(buf.length, at, 4); _f.setUint8(0, buf[at]); _f.setUint8(1, buf[at + 1]); _f.setUint8(2, buf[at + 2]); _f.setUint8(3, buf[at + 3]); return _f.getFloat32(0, true); }
      if (load.from === "f64") { reqBounds(buf.length, at, 8); for (let i = 0; i < 8; i++) _f.setUint8(i, buf[at + i]); return _f.getFloat64(0, true); }
      const raw = rdUintBig(buf, at, sz);
      const signed = load.from[0] === "i";
      let val: bigint;
      if (signed) { const bits = BigInt(sz * 8); const m = 1n << (bits - 1n); val = (raw ^ m) - m; }
      else val = raw;
      // Present as bigint for 64-bit *reader* types, number otherwise. The
      // width read is the writer's (`from`); the presentation follows `to`.
      return load.to === "u64" || load.to === "i64" ? val : Number(val);
    }
    case "enum": charge(budget, 4); return rdU32(buf, at);
    case "str": { charge(budget, 8); const off = rdU32(buf, at); const n = rdU32(buf, off); charge(budget, n); reqBounds(buf.length, off + 4, n); return utf8(buf.subarray(off + 4, off + 4 + n)); }
    case "bytes": { charge(budget, 8); const off = rdU32(buf, at); const n = rdU32(buf, off); charge(budget, n); reqBounds(buf.length, off + 4, n); return buf.subarray(off + 4, off + 4 + n); }
    case "struct": { charge(budget, 4); const off = rdU32(buf, at); return new StructReader(buf, off, r.plans[load.plan], r, budget); }
    case "list": {
      charge(budget, 8);
      const off = rdU32(buf, at);
      const count = rdU32(buf, off);
      const elemsBase = alignUp(off + 4, load.elem.align);
      return new ListReader(buf, r, load.elem, elemsBase, count, budget);
    }
    case "map": {
      charge(budget, 8);
      const off = rdU32(buf, at);
      const count = rdU32(buf, off);
      const entriesBase = alignUp(off + 4, load.align);
      return new MapReader(buf, r, load, entriesBase, count, budget);
    }
    case "union": {
      charge(budget, 8);
      const off = rdU32(buf, at);
      const tag = rdU32(buf, off);
      return new UnionReader(buf, r, load, off, tag, budget);
    }
  }
}

function refToValue(v: RefValue): Value {
  if (v instanceof StructReader) return v.toValue();
  if (v instanceof ListReader) { const out: Value[] = []; for (let i = 0; i < v.length; i++) out.push(refToValue(v.get(i))); return out; }
  if (v instanceof MapReader) { const out: Array<[Value, Value]> = []; for (let i = 0; i < v.length; i++) { const [k, val] = v.get(i); out.push([refToValue(k), refToValue(val)]); } return mp(out); }
  if (v instanceof UnionReader) return un(v.tag, refToValue(v.value()));
  return v as Value;
}

// ---------------------------------------------------------------------------
// Message
// ---------------------------------------------------------------------------

export class Message {
  buf: Uint8Array;
  flags: number;
  schemaId: Uint8Array;
  rootOffset: number;
  private schemaRange: [number, number] | null;
  private constructor(buf: Uint8Array) {
    if (buf.length < HEADER_LEN) throw new VeritateError("truncated");
    // Magic is "VRT" + version digit (the wire spec §1): a wrong version digit is a
    // distinct, explicit error so a vN message is never misread as vM.
    const magic = MESSAGE_MAGIC;
    if (buf[0] !== magic.charCodeAt(0) || buf[1] !== magic.charCodeAt(1) ||
        buf[2] !== magic.charCodeAt(2) || buf[3] !== magic.charCodeAt(3)) {
      if (buf[0] === magic.charCodeAt(0) && buf[1] === magic.charCodeAt(1) && buf[2] === magic.charCodeAt(2)) {
        throw new VeritateError(
          "unsupported wire version: message is v" + String.fromCharCode(buf[3]) +
          ", this build is v" + magic[3]);
      }
      throw new VeritateError("bad magic");
    }
    this.buf = buf;
    this.flags = buf[4] | (buf[5] << 8);
    // Reject undefined flag bits and a nonzero reserved field (the wire spec §1.3).
    if (this.flags & ~FLAG_INLINE_SCHEMA) throw new VeritateError("malformed header: unknown flag bit set");
    if ((buf[6] | (buf[7] << 8)) !== 0) throw new VeritateError("malformed header: reserved field is not zero");
    const id = new Uint8Array(16);
    for (let i = 0; i < 16; i++) id[i] = buf[8 + 15 - i]; // little-endian -> big-endian
    this.schemaId = id;
    this.rootOffset = rdU32(buf, 24);
    const slen = rdU32(buf, 28);
    if (this.flags & FLAG_INLINE_SCHEMA) {
      const end = HEADER_LEN + slen;
      if (end > buf.length) throw new VeritateError("truncated inline schema");
      this.schemaRange = [HEADER_LEN, end];
    } else this.schemaRange = null;
  }
  static parse(buf: Uint8Array): Message { return new Message(buf); }
  hasInlineSchema(): boolean { return this.schemaRange !== null; }
  writerSchema(): Schema | null {
    if (!this.schemaRange) return null;
    const s = Schema.fromCanonical(this.buf.subarray(this.schemaRange[0], this.schemaRange[1]));
    if (!idEq(s.id, this.schemaId)) throw new VeritateError("inline schema id mismatch");
    return s;
  }
  /** Open the root struct. Unbounded: memory-safe on any input, but no cap on
   * total traversal work — for trusted data, or untrusted data behind
   * `rootBounded` / an upstream size cap. */
  root(resolver: Resolver): StructReader {
    return this.openRoot(resolver, undefined);
  }
  /** Open the root with a Budget that caps total traversal work — the
   * amplification-DoS guard for untrusted input (the wire spec §5.2). */
  rootBounded(resolver: Resolver, budget: Budget): StructReader {
    return this.openRoot(resolver, budget);
  }
  private openRoot(resolver: Resolver, budget?: Budget): StructReader {
    if (!idEq(resolver.writerId, this.schemaId)) throw new VeritateError("schema id mismatch");
    return new StructReader(this.buf, this.rootOffset, resolver.plans[resolver.rootPlan], resolver, budget);
  }
  /** Default traversal limit: max(64 KiB, 64 × message length). */
  suggestedBudget(): number {
    return Math.max(64 * 1024, 64 * this.buf.length);
  }
  /** Walk every reachable field/element once under `budget` (and a depth
   * limit). If it returns cleanly, a subsequent single full read of the same
   * bytes cannot exceed the budget — check untrusted bytes once, then read
   * normally. */
  verify(resolver: Resolver, budget: Budget): void {
    verifyStruct(this.rootBounded(resolver, budget), 0);
  }
}

const MAX_VERIFY_DEPTH = 128;
function verifyStruct(sr: StructReader, depth: number): void {
  if (depth > MAX_VERIFY_DEPTH) throw new VeritateError("depth limit exceeded");
  for (const f of sr.structDef().fields) {
    const v = sr.get(f.id);
    if (v !== null) verifyRef(v, depth);
  }
}
function verifyRef(v: RefValue, depth: number): void {
  if (v instanceof StructReader) verifyStruct(v, depth + 1);
  else if (v instanceof ListReader) {
    for (let i = 0; i < v.length; i++) verifyRef(v.get(i), depth + 1);
  } else if (v instanceof MapReader) {
    for (let i = 0; i < v.length; i++) { const [k, val] = v.get(i); verifyRef(k, depth + 1); verifyRef(val, depth + 1); }
  } else if (v instanceof UnionReader) {
    verifyRef(v.value(), depth + 1);
  }
}

// ---------------------------------------------------------------------------
// dump_json
// ---------------------------------------------------------------------------

export function dumpJson(buf: Uint8Array): string {
  const msg = Message.parse(buf);
  const schema = msg.writerSchema();
  if (!schema) throw new VeritateError("message carries no inline schema");
  // The dump walks the entire message, so it is budgeted by default: a
  // crafted offset-aliasing message trips the traversal budget instead of
  // doing work super-linear in the buffer (the wire spec §5.2).
  const root = msg.rootBounded(Resolver.identity(schema), new Budget(msg.suggestedBudget()));
  const out: string[] = [];
  dumpStruct(out, schema, root, 0);
  return out.join("");
}
function jsonStr(out: string[], s: string) {
  out.push('"');
  for (const c of s) {
    const o = c.codePointAt(0)!;
    if (c === '"') out.push('\\"');
    else if (c === "\\") out.push("\\\\");
    else if (c === "\n") out.push("\\n");
    else if (c === "\r") out.push("\\r");
    else if (c === "\t") out.push("\\t");
    else if (o < 0x20) out.push("\\u" + o.toString(16).padStart(4, "0"));
    else out.push(c);
  }
  out.push('"');
}
function mapKeyStr(k: RefValue): string {
  if (typeof k === "string") return k;
  if (typeof k === "boolean") return k ? "true" : "false";
  if (typeof k === "bigint") return k.toString();
  return String(k);
}
function fmtNum(x: number): string {
  if (!isFinite(x)) return "null";
  if (Number.isInteger(x)) return String(x);
  return String(x); // JS shortest round-trip matches Rust's shortest for our corpus
}
function dumpStruct(out: string[], schema: Schema, sr: StructReader, depth: number) {
  if (depth > MAX_DUMP_DEPTH) throw new VeritateError("depth limit exceeded");
  out.push("{");
  let first = true;
  for (const f of sr.structDef().fields) {
    const v = sr.getOrDefault(f.id);
    if (v === null) continue;
    if (!first) out.push(",");
    first = false;
    jsonStr(out, f.name);
    out.push(":");
    dumpValue(out, schema, f.ty, v, depth);
  }
  out.push("}");
}
function dumpValue(out: string[], schema: Schema, ty: Type, v: RefValue, depth: number) {
  if (depth > MAX_DUMP_DEPTH) throw new VeritateError("depth limit exceeded");
  if (v instanceof StructReader) { dumpStruct(out, schema, v, depth + 1); return; }
  if (v instanceof ListReader) {
    const elem = (ty as { k: "list"; elem: Type }).elem;
    out.push("[");
    for (let i = 0; i < v.length; i++) { if (i) out.push(","); dumpValue(out, schema, elem, v.get(i), depth + 1); }
    out.push("]");
    return;
  }
  if (v instanceof MapReader) {
    const valTy = (ty as { k: "map"; value: Type }).value;
    out.push("{");
    for (let i = 0; i < v.length; i++) { if (i) out.push(","); const [k, val] = v.get(i); jsonStr(out, mapKeyStr(k)); out.push(":"); dumpValue(out, schema, valTy, val, depth + 1); }
    out.push("}");
    return;
  }
  if (v instanceof UnionReader) {
    const variants = (ty as { k: "union"; variants: Type[] }).variants;
    out.push("{");
    jsonStr(out, String(v.tag));
    out.push(":");
    dumpValue(out, schema, variants[v.tag], v.value(), depth + 1);
    out.push("}");
    return;
  }
  if (typeof v === "boolean") { out.push(v ? "true" : "false"); return; }
  if (typeof v === "bigint") { out.push(v.toString()); return; }
  if (typeof v === "string") { jsonStr(out, v); return; }
  if (v instanceof Uint8Array) { out.push('"' + Array.from(v, (b) => b.toString(16).padStart(2, "0")).join("") + '"'); return; }
  // number: either a scalar int/float or an enum value
  if (ty.k === "enum") {
    const name = schema.enumDef(ty.i).variants.find((kv) => kv[0] === v);
    if (name) jsonStr(out, name[1]); else out.push(String(v));
    return;
  }
  if (ty.k === "scalar" && (ty.s === "f32" || ty.s === "f64")) { out.push(fmtNum(v as number)); return; }
  out.push(String(v));
}

// ---------------------------------------------------------------------------
// The `.verit` file (VRTF) — see the File Format Specification
// ---------------------------------------------------------------------------
//
// One self-contained, appendable file holding many messages plus the schemas to
// read them. FileView and FileBuilder are pure Uint8Array — no I/O, so they run
// in the browser too. On-disk mutation (append/commit/compact with fsync) is
// Node-only and lives in veritfile_node.ts.

export const FILE_MAGIC = "VRTF";
export const FILE_VERSION = 1;
export const FILE_HEADER_LEN = 32;
/** One cache line, with eight reserved bytes so the next footer field does not
 * require a version bump. */
export const FOOTER_LEN = 64;
/** id(8) + offset(8) + length(8) + schemaId(16). */
export const INDEX_ENTRY_LEN = 40;
/** Record ids start at 1, so 0 is available as "no record". */
export const FIRST_RECORD_ID = 1n;
export const BUNDLE_MAGIC = "VRSB";
export const BUNDLE_VERSION = 1;
const BUNDLE_HEADER_LEN = 12;
const FILE_ALIGN = 8n;

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

/** CRC-32 (IEEE, reflected, poly 0xEDB88320) — the footer's commit check. */
export function crc32(data: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < data.length; i++) c = CRC_TABLE[(c ^ data[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function rdU64(b: Uint8Array, off: number): bigint {
  reqBounds(b.length, off, 8);
  let v = 0n;
  for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(b[off + i]);
  return v;
}
function wrU64(b: Uint8Array, off: number, v: bigint) {
  for (let i = 0; i < 8; i++) b[off + i] = Number((v >> BigInt(8 * i)) & 0xffn);
}
function wrU32(b: Uint8Array, off: number, v: number) {
  b[off] = v & 0xff; b[off + 1] = (v >>> 8) & 0xff;
  b[off + 2] = (v >>> 16) & 0xff; b[off + 3] = (v >>> 24) & 0xff;
}
const fileAlignUp = (x: bigint): bigint => (x + FILE_ALIGN - 1n) & ~(FILE_ALIGN - 1n);

/** One index entry: a record's identity, extent, and schema.
 *
 * Named `FileRecord`, not `Record`: the latter is a built-in TypeScript utility
 * type, and shadowing it silently broke type-checking everywhere this file uses
 * `Record<K, V>`. Nothing caught it because Node's type stripping erases types
 * without checking them, and the port had no `tsc` step. It does now. */
export interface FileRecord {
  /** Monotonic, never reused, preserved across removal and compaction — unlike
   * its position. */
  id: bigint;
  offset: bigint;
  length: bigint;
  schemaId: Uint8Array;
}

/** The authoritative statement of a file's committed state (spec §7). */
export interface Footer {
  generation: bigint;
  indexOffset: bigint;
  schemaOffset: bigint;
  schemaLen: number;
  recordCount: number;
  fileLen: bigint;
  /** Persisted rather than derived: deriving it as max+1 would reissue an id
   * after the highest-id record is removed. */
  nextRecordId: bigint;
}

function encodeFooter(f: Footer): Uint8Array {
  const b = new Uint8Array(FOOTER_LEN);
  wrU64(b, 0, f.generation);
  wrU64(b, 8, f.indexOffset);
  wrU64(b, 16, f.schemaOffset);
  wrU32(b, 24, f.schemaLen);
  wrU32(b, 28, f.recordCount);
  wrU64(b, 32, f.fileLen);
  wrU64(b, 40, f.nextRecordId);
  // b[48..56] reserved, stays zero.
  wrU32(b, 56, crc32(b.subarray(0, 56)));
  for (let i = 0; i < 4; i++) b[60 + i] = FILE_MAGIC.charCodeAt(i);
  return b;
}

/** A footer candidate at absolute offset `at`, or null.
 *
 * Accepted only if the trailing magic, the CRC, the zero reserved field, and
 * the self-referential fileLen === at + FOOTER_LEN all agree. That last check
 * pins a footer to its own position, so VRTF bytes inside record data cannot be
 * mistaken for one (spec §7.2). */
function decodeFooterAt(buf: Uint8Array, at: number): Footer | null {
  if (at + FOOTER_LEN > buf.length) return null;
  const f = buf.subarray(at, at + FOOTER_LEN);
  for (let i = 0; i < 4; i++) if (f[60 + i] !== FILE_MAGIC.charCodeAt(i)) return null;
  if (rdU32(f, 56) !== crc32(f.subarray(0, 56))) return null;
  if (rdU64(f, 48) !== 0n) return null;
  const fileLen = rdU64(f, 32);
  if (fileLen !== BigInt(at) + BigInt(FOOTER_LEN)) return null;
  return {
    generation: rdU64(f, 0),
    indexOffset: rdU64(f, 8),
    schemaOffset: rdU64(f, 16),
    schemaLen: rdU32(f, 24),
    recordCount: rdU32(f, 28),
    fileLen,
    nextRecordId: rdU64(f, 40),
  };
}

function fileHeaderBytes(): Uint8Array {
  const h = new Uint8Array(FILE_HEADER_LEN);
  for (let i = 0; i < 4; i++) h[i] = FILE_MAGIC.charCodeAt(i);
  h[4] = FILE_VERSION;
  return h;
}

/** Decode a VRSB schema bundle into a map keyed by lowercase hex id. Every
 * schema is decoded from its canonical bytes and its id recomputed, so a
 * tampered bundle is rejected rather than trusted. */
export { fileHeaderBytes, fileAlignUp };

export function parseBundle(data: Uint8Array): Map<string, Schema> {
  if (data.length < BUNDLE_HEADER_LEN) throw new VeritateError("schema bundle truncated");
  for (let i = 0; i < 4; i++) {
    if (data[i] !== BUNDLE_MAGIC.charCodeAt(i)) throw new VeritateError("bad schema-bundle magic");
  }
  if (data[4] !== BUNDLE_VERSION) throw new VeritateError("unsupported schema-bundle version");
  const count = rdU32(data, 8);
  const out = new Map<string, Schema>();
  let pos = BUNDLE_HEADER_LEN;
  for (let i = 0; i < count; i++) {
    if (pos + 4 > data.length) throw new VeritateError("schema bundle truncated");
    const n = rdU32(data, pos);
    pos += 4;
    if (pos + n > data.length) throw new VeritateError("schema bundle entry out of bounds");
    const s = Schema.fromCanonical(data.subarray(pos, pos + n));
    out.set(idHex(s.id), s);
    pos += n;
  }
  if (pos !== data.length) throw new VeritateError("trailing bytes after schema bundle");
  return out;
}

/** Serialize schemas into a VRSB bundle, ordered by id so the bytes are
 * deterministic and independent of insertion order. */
export function toBundle(schemas: Map<string, Schema>): Uint8Array {
  // Ids are stored big-endian, so ordering by u128 value is lexicographic on
  // the hex string.
  const keys = Array.from(schemas.keys()).sort();
  const parts: Uint8Array[] = [];
  const head = new Uint8Array(BUNDLE_HEADER_LEN);
  for (let i = 0; i < 4; i++) head[i] = BUNDLE_MAGIC.charCodeAt(i);
  head[4] = BUNDLE_VERSION;
  wrU32(head, 8, keys.length);
  parts.push(head);
  for (const k of keys) {
    const c = schemas.get(k)!.canonical;
    const len = new Uint8Array(4);
    wrU32(len, 0, c.length);
    parts.push(len, c);
  }
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}

/** A read-only, zero-copy view over a `.verit` file image.
 *
 * `open` validates the header, footer, schema section, and every index entry up
 * front, so each later `get` is a bounds-free subarray. */
export class FileView {
  buf: Uint8Array;
  footer: Footer;
  schemas: Map<string, Schema>;

  private constructor(buf: Uint8Array) {
    this.buf = buf;
    checkFileHeader(buf);
    if (buf.length < FILE_HEADER_LEN + FOOTER_LEN) throw new VeritateError("truncated");
    this.footer = findFooter(buf);
    const f = this.footer;

    // Geometry (spec §6, §7).
    if (f.fileLen > BigInt(buf.length)) {
      throw new VeritateError("bad .verit file: footer claims more bytes than the image has");
    }
    if (f.schemaOffset % FILE_ALIGN !== 0n || f.indexOffset % FILE_ALIGN !== 0n) {
      throw new VeritateError("bad .verit file: misaligned schema or index offset");
    }
    if (f.schemaOffset < BigInt(FILE_HEADER_LEN)) {
      throw new VeritateError("bad .verit file: schema section overlaps the header");
    }
    const schemaEnd = f.schemaOffset + BigInt(f.schemaLen);
    if (schemaEnd > f.indexOffset) {
      throw new VeritateError("bad .verit file: schema section overlaps the index");
    }
    // recordCount is attacker-controlled: proven by arithmetic before anything
    // is allocated or indexed (spec §10).
    const indexEnd = f.indexOffset + BigInt(f.recordCount) * BigInt(INDEX_ENTRY_LEN);
    if (indexEnd !== f.fileLen - BigInt(FOOTER_LEN)) {
      throw new VeritateError("bad .verit file: index does not end at the footer");
    }

    this.schemas = parseBundle(buf.subarray(Number(f.schemaOffset), Number(schemaEnd)));

    // Every entry, once (spec §6).
    let prevId = 0n;
    for (let i = 0; i < this.length; i++) {
      const r = this.record(i);
      if (r.id === 0n) throw new VeritateError("bad .verit file: record id 0 is reserved");
      if (r.id <= prevId) {
        throw new VeritateError("bad .verit file: record ids are not strictly ascending");
      }
      prevId = r.id;
      if (r.offset % FILE_ALIGN !== 0n) throw new VeritateError("bad .verit file: misaligned record");
      if (r.offset < BigInt(FILE_HEADER_LEN)) {
        throw new VeritateError("bad .verit file: record overlaps the header");
      }
      if (r.offset + r.length > f.schemaOffset) {
        throw new VeritateError("bad .verit file: record outside the record region");
      }
      if (!this.schemas.has(idHex(r.schemaId))) {
        throw new VeritateError(
          `bad .verit file: index references schema ${idHex(r.schemaId)}, which its schema section does not contain`);
      }
    }
    if (f.nextRecordId <= prevId) {
      throw new VeritateError("bad .verit file: next_record_id does not exceed every record id");
    }
  }

  static open(buf: Uint8Array): FileView { return new FileView(buf); }

  get length(): number { return this.footer.recordCount; }
  get generation(): bigint { return this.footer.generation; }
  get nextRecordId(): bigint { return this.footer.nextRecordId; }
  get fileLen(): bigint { return this.footer.fileLen; }

  record(i: number): FileRecord {
    if (i < 0 || i >= this.length) throw new VeritateError("list index out of bounds");
    const base = Number(this.footer.indexOffset) + i * INDEX_ENTRY_LEN;
    // The index stores the schema id little-endian, like every other multi-byte
    // integer on the wire; Schema.id is big-endian here, exactly as Message
    // handles the header.
    const schemaId = new Uint8Array(16);
    for (let k = 0; k < 16; k++) schemaId[k] = this.buf[base + 24 + 15 - k];
    return { id: rdU64(this.buf, base), offset: rdU64(this.buf, base + 8), length: rdU64(this.buf, base + 16), schemaId };
  }

  records(): FileRecord[] {
    const out: FileRecord[] = [];
    for (let i = 0; i < this.length; i++) out.push(this.record(i));
    return out;
  }

  /** Record i's raw message bytes, borrowing the image. */
  get(i: number): Uint8Array {
    const r = this.record(i);
    return this.buf.subarray(Number(r.offset), Number(r.offset + r.length));
  }

  /** Read from the index — no record bytes are touched, so filtering a large
   * file by type stays in one contiguous region. */
  schemaIdOf(i: number): Uint8Array { return this.record(i).schemaId; }

  schemaOf(i: number): Schema {
    const s = this.schemas.get(idHex(this.schemaIdOf(i)));
    if (!s) throw new VeritateError("schema missing from the file's schema section");
    return s;
  }

  messageAt(i: number): Message { return Message.parse(this.get(i)); }

  /** The position of the record with this id, or -1.
   *
   * A binary search: ids ascend with the index (appends are monotonic and
   * neither removal nor compaction reorders), and `open` proved it. */
  findById(id: bigint): number {
    let lo = 0, hi = this.length;
    while (lo < hi) {
      const mid = lo + ((hi - lo) >> 1);
      const midId = this.record(mid).id;
      if (midId === id) return mid;
      if (midId < id) lo = mid + 1; else hi = mid;
    }
    return -1;
  }

  /** Every record whose id exceeds `id`, in order — a tailing reader's
   * "everything since my checkpoint". Pass 0n for the whole file. */
  recordsAfter(id: bigint): FileRecord[] {
    let lo = 0, hi = this.length;
    while (lo < hi) {
      const mid = lo + ((hi - lo) >> 1);
      if (this.record(mid).id <= id) lo = mid + 1; else hi = mid;
    }
    const out: FileRecord[] = [];
    for (let i = lo; i < this.length; i++) out.push(this.record(i));
    return out;
  }

  /** Builds a resolver on every call. Resolution is a per-schema-pair cost, so
   * use `resolvers()` when looping over a large file. */
  resolverFor(i: number, reader: Schema): Resolver {
    return new Resolver(this.schemaOf(i), reader);
  }

  /** Resolve every schema this file's records use into `reader`, once each.
   * Schemas that do not resolve are simply absent, so a reader can walk a
   * mixed-schema file and skip what is not for it. */
  resolvers(reader: Schema): Map<string, Resolver> {
    const out = new Map<string, Resolver>();
    for (const r of this.records()) {
      const key = idHex(r.schemaId);
      if (out.has(key)) continue;
      const w = this.schemas.get(key);
      if (!w) continue;
      try { out.set(key, new Resolver(w, reader)); } catch { /* not for this reader */ }
    }
    return out;
  }

  /** Render record i as JSON using only this file's bytes. */
  dumpJson(i: number): string {
    const schema = this.schemaOf(i);
    const msg = this.messageAt(i);
    if (idHex(msg.schemaId) !== idHex(schema.id)) throw new VeritateError("schema id mismatch");
    const root = msg.rootBounded(Resolver.identity(schema), new Budget(msg.suggestedBudget()));
    const out: string[] = [];
    dumpStruct(out, schema, root, 0);
    return out.join("");
  }
}

function checkFileHeader(buf: Uint8Array) {
  if (buf.length < FILE_HEADER_LEN) throw new VeritateError("truncated");
  let magicOk = true;
  for (let i = 0; i < 4; i++) if (buf[i] !== FILE_MAGIC.charCodeAt(i)) magicOk = false;
  if (!magicOk) {
    if (buf[0] === 0x56 && buf[1] === 0x52 && buf[2] === 0x54 && buf[3] === 0x43) {
      throw new VeritateError("bad .verit file: this is a deprecated .vertc container");
    }
    throw new VeritateError("bad .verit file: bad magic (not a .verit file)");
  }
  if (buf[4] !== FILE_VERSION) throw new VeritateError("bad .verit file: unsupported .verit file version");
  if (buf[5] !== 0 || (buf[6] | (buf[7] << 8)) !== 0) {
    throw new VeritateError("bad .verit file: nonzero reserved header field");
  }
  const required = rdU32(buf, 8);
  if (required !== 0) {
    throw new VeritateError(`.verit file requires feature bits 0x${required.toString(16).padStart(8, "0")} this build does not implement`);
  }
  // buf[12..16] is optionalFeatures: unknown bits are ignored by design.
  if (rdU64(buf, 16) !== 0n || rdU64(buf, 24) !== 0n) {
    throw new VeritateError("bad .verit file: nonzero reserved header field");
  }
}

/** Scan back from the end over 8-aligned offsets for the newest valid footer.
 * An intact file resolves on the first candidate; one torn mid-commit
 * transparently opens at the previous generation (spec §7.2). */
function findFooter(buf: Uint8Array): Footer {
  let pos = (buf.length - FOOTER_LEN) & ~7;
  for (;;) {
    const f = decodeFooterAt(buf, pos);
    if (f) return f;
    if (pos < FILE_HEADER_LEN + 8) throw new VeritateError("no valid footer in .verit file");
    pos -= 8;
  }
}

/** The tail of a commit: the schema section and index, then the footer that
 * commits them.
 *
 * Kept in two pieces on purpose. Spec §7.1 requires everything the footer points
 * at to be durable *before* the footer exists, so an on-disk writer must be able
 * to flush between them. Skipping that is the one way this design corrupts a
 * file. */
export interface CommitTail {
  /** Schema section, alignment padding, and the index. */
  body: Uint8Array;
  /** The 64-byte commit point, written only after `body` is durable. */
  footer: Uint8Array;
  /** Total committed extent this tail produces. */
  fileLen: bigint;
}

/** Serialize the tail for records already placed below `tailStart` (8-aligned).
 *
 * Shared by {@link FileBuilder} and the on-disk writer in `veritfile_node.ts`,
 * so the in-memory and incremental writers cannot produce different bytes. */
export function buildCommitTail(
  index: FileRecord[],
  schemas: Map<string, Schema>,
  tailStart: bigint,
  generation: bigint,
  nextRecordId: bigint,
): CommitTail {
  const live = new Map<string, Schema>();
  for (const r of index) {
    const key = idHex(r.schemaId);
    const s = schemas.get(key);
    if (!s) throw new VeritateError(`schema ${key} missing for record ${r.id}`);
    live.set(key, s);
  }
  const section = toBundle(live);
  const schemaOffset = tailStart;
  const indexOffset = fileAlignUp(schemaOffset + BigInt(section.length));
  const fileLen = indexOffset + BigInt(index.length * INDEX_ENTRY_LEN) + BigInt(FOOTER_LEN);

  const body = new Uint8Array(Number(fileLen - tailStart - BigInt(FOOTER_LEN)));
  body.set(section, 0);
  let at = Number(indexOffset - schemaOffset);
  for (const r of index) {
    wrU64(body, at, r.id);
    wrU64(body, at + 8, r.offset);
    wrU64(body, at + 16, r.length);
    for (let k = 0; k < 16; k++) body[at + 24 + k] = r.schemaId[15 - k]; // BE id -> LE wire
    at += INDEX_ENTRY_LEN;
  }
  const footer = encodeFooter({
    generation, indexOffset, schemaOffset, schemaLen: section.length,
    recordCount: index.length, fileLen, nextRecordId,
  });
  return { body, footer, fileLen };
}

/** Build a complete generation-1 `.verit` file in memory.
 *
 * Deterministic: the same records added in the same order always produce the
 * same bytes, which is what makes it checkable against the golden corpus
 * (spec §11.5). */
export class FileBuilder {
  private parts: Uint8Array[] = [fileHeaderBytes()];
  private size = BigInt(FILE_HEADER_LEN);
  private index: FileRecord[] = [];
  private schemas = new Map<string, Schema>();
  private nextId = FIRST_RECORD_ID;

  /** The record ids placed so far, in order. */
  get recordIds(): bigint[] { return this.index.map((r) => r.id); }

  /** Encode `value` against `schema` and append it, returning its record id.
   * Written hash-only — the schema goes to the file's schema section once. */
  append(schema: Schema, value: Value): bigint {
    return this.appendMessage(schema, encode(schema, value, "hashOnly"));
  }

  appendMessage(schema: Schema, data: Uint8Array): bigint {
    return this.appendMessageWithId(schema, data, this.nextId);
  }

  /** Append under an explicit id — the compaction path, where ids are preserved
   * rather than reassigned. Ids must ascend strictly. */
  appendMessageWithId(schema: Schema, data: Uint8Array, id: bigint): bigint {
    if (id < this.nextId) throw new VeritateError("record ids must be strictly ascending");
    const msg = Message.parse(data);
    if (idHex(msg.schemaId) !== idHex(schema.id)) throw new VeritateError("schema id mismatch");
    this.schemas.set(idHex(schema.id), schema);
    return this.push(data, schema.id, id);
  }

  /** Append an inline-schema message, lifting its schema out of the message. */
  appendSelfDescribing(data: Uint8Array): bigint {
    const msg = Message.parse(data);
    const schema = msg.writerSchema();
    if (!schema) throw new VeritateError("message carries no inline schema");
    this.schemas.set(idHex(schema.id), schema);
    return this.push(data, schema.id, this.nextId);
  }

  private push(data: Uint8Array, schemaId: Uint8Array, id: bigint): bigint {
    const offset = fileAlignUp(this.size);
    const pad = Number(offset - this.size);
    if (pad > 0) { this.parts.push(new Uint8Array(pad)); this.size = offset; }
    this.parts.push(data);
    this.size += BigInt(data.length);
    this.index.push({ id, offset, length: BigInt(data.length), schemaId });
    this.nextId = id + 1n;
    return id;
  }

  /** Ensure the finished file's nextRecordId is at least `n` — how compaction
   * carries the id counter across a rewrite, so a purged record's id is never
   * reissued. */
  reserveNextRecordId(n: bigint): this {
    if (n > this.nextId) this.nextId = n;
    return this;
  }

  get length(): number { return this.index.length; }

  /** Append the schema section, index, and generation-1 footer. */
  finish(): Uint8Array {
    const tailStart = fileAlignUp(this.size);
    const pad = Number(tailStart - this.size);
    if (pad > 0) { this.parts.push(new Uint8Array(pad)); this.size = tailStart; }

    const { body, footer, fileLen } = buildCommitTail(
      this.index, this.schemas, tailStart, 1n, this.nextId);
    const tail = new Uint8Array(body.length + footer.length);
    tail.set(body, 0);
    tail.set(footer, body.length);
    this.parts.push(tail);
    const out = new Uint8Array(Number(fileLen));
    let cur = 0;
    for (const p of this.parts) { out.set(p, cur); cur += p.length; }
    return out;
  }
}
