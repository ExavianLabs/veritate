// Veritate — on-disk `.verit` writing for Node.
//
//   import { FileView, FileBuilder } from "./veritate.ts";        // anywhere
//   import { FileWriter } from "./veritfile_node.ts";             // Node only
//
// **A separate module on purpose.** `veritate.ts` is pure `Uint8Array` and runs
// in a browser; importing `node:fs` there would end that for every consumer,
// including ones that only ever read. Crash safety needs `fsyncSync`, which
// only exists in Node — so the platform-coupled half lives here and is opt-in.
//
// Nothing about the format lives in this file. The layout, the tail bytes, and
// the footer all come from `veritate.ts`, so this writer and `FileBuilder`
// cannot disagree.

import {
  closeSync, fsyncSync, ftruncateSync, openSync, readFileSync,
  renameSync, writeFileSync, writeSync,
} from "node:fs";

import {
  buildCommitTail, encode, FILE_HEADER_LEN, FileBuilder, FileView,
  FIRST_RECORD_ID, fileAlignUp, fileHeaderBytes, idHex, Message, VeritateError,
  type FileRecord, type Schema, type Value,
} from "./veritate.ts";

/** Where a record's bytes are: committed at a known offset, or staged in memory
 * awaiting the next commit. */
interface Slot {
  id: bigint;
  offset: bigint;
  length: bigint;
  schemaId: Uint8Array;
  /** Index into the staged list, or -1 when committed. */
  staged: number;
}

/** A `.verit` file on disk, mutated by crash-safe append-only commits.
 *
 * `append` and the removal methods stage changes; `commit` makes them durable
 * and atomic. A crash mid-commit rolls the file back to the previous
 * generation, so a batch of appends and removals is a transaction.
 *
 * Records are addressed by **id**, not position: `append` returns the id it
 * assigned, and `removeId` is the safe removal. Positions shift; ids do not.
 *
 * One writer at a time. Concurrent readers need no coordination at all. */
export class FileWriter {
  readonly path: string;
  private gen = 0n;
  private committedLen = BigInt(FILE_HEADER_LEN);
  private nextId = FIRST_RECORD_ID;
  private slots: Slot[] = [];
  private staged: Uint8Array[] = [];
  private schemas = new Map<string, Schema>();

  private constructor(path: string) {
    this.path = path;
  }

  /** Create a new file, truncating any existing one, and commit an empty
   * generation 1 so the path is immediately a valid `.verit` file. */
  static create(path: string): FileWriter {
    writeFileSync(path, fileHeaderBytes());
    const w = new FileWriter(path);
    w.commit();
    return w;
  }

  /** Open an existing file, recovering the newest valid commit. Any uncommitted
   * tail from a crash is left in place until the next commit truncates it, so
   * opening never destroys evidence. */
  static open(path: string): FileWriter {
    const view = FileView.open(new Uint8Array(readFileSync(path)));
    const w = new FileWriter(path);
    w.gen = view.generation;
    w.committedLen = view.fileLen;
    w.nextId = view.nextRecordId;
    w.schemas = new Map(view.schemas);
    w.slots = view.records().map((r) => ({
      id: r.id, offset: r.offset, length: r.length, schemaId: r.schemaId, staged: -1,
    }));
    return w;
  }

  static openOrCreate(path: string): FileWriter {
    try {
      readFileSync(path);
    } catch {
      return FileWriter.create(path);
    }
    return FileWriter.open(path);
  }

  /** Stage a record, returning the id it was assigned. The id is stable from
   * this moment — it is what a consumer should checkpoint against. */
  append(schema: Schema, value: Value): bigint {
    return this.appendMessage(schema, encode(schema, value, "hashOnly"));
  }

  appendMessage(schema: Schema, data: Uint8Array): bigint {
    // The message must actually be written against this schema, or the file's
    // index would point at a schema that does not describe the record.
    const msg = Message.parse(data);
    if (idHex(msg.schemaId) !== idHex(schema.id)) {
      throw new VeritateError("schema id mismatch");
    }
    this.schemas.set(idHex(schema.id), schema);
    const id = this.nextId;
    this.nextId += 1n;
    this.staged.push(data);
    this.slots.push({
      id, offset: 0n, length: BigInt(data.length), schemaId: schema.id,
      staged: this.staged.length - 1,
    });
    return id;
  }

  /** Stage the removal of a record by id — the safe removal, since an id does
   * not shift when its neighbours go away.
   *
   * Removal UNLINKS; it does not erase. The bytes stay in the file and remain
   * recoverable until `compact` rewrites it (spec §8.2). Use `purgeIds` when
   * the data genuinely has to go. */
  removeId(id: bigint): void {
    const at = this.slots.findIndex((s) => s.id === id);
    if (at < 0) throw new VeritateError("list index out of bounds");
    this.slots.splice(at, 1);
  }

  /** Stage removal of every listed id, returning how many were live. Unknown
   * ids are ignored, so this is idempotent and safe to retry. */
  removeIds(ids: bigint[]): number {
    const doomed = new Set(ids.map(String));
    const before = this.slots.length;
    this.slots = this.slots.filter((s) => !doomed.has(String(s.id)));
    return before - this.slots.length;
  }

  /** Keep only records for which `keep(id, schemaId)` is true. */
  retain(keep: (id: bigint, schemaId: Uint8Array) => boolean): number {
    const before = this.slots.length;
    this.slots = this.slots.filter((s) => keep(s.id, s.schemaId));
    return before - this.slots.length;
  }

  /** Remove every listed id AND erase it — one commit, then one compaction.
   * The call to reach for when the data has to actually go. */
  purgeIds(ids: bigint[]): number {
    const removed = this.removeIds(ids);
    this.commit();
    this.compact();
    return removed;
  }

  get length(): number { return this.slots.length; }
  get generation(): bigint { return this.gen; }
  get nextRecordId(): bigint { return this.nextId; }
  ids(): bigint[] { return this.slots.map((s) => s.id); }

  /** Make every staged change durable and atomic (spec §7.1).
   *
   * Truncate the uncommitted tail, append the new records, append the schema
   * section and index, **synchronise**, then append the footer and synchronise
   * again. The intermediate sync is load-bearing: it guarantees a durable
   * footer never points at records that never reached the disk. */
  commit(): bigint {
    const fd = openSync(this.path, "r+");
    try {
      // 1. Discard any uncommitted tail from an earlier crash.
      ftruncateSync(fd, Number(this.committedLen));

      // 2. Place staged records, 8-aligned, after the last committed byte.
      let cursor = this.committedLen;
      const chunks: Uint8Array[] = [];
      let bodyLen = 0n;
      const index: FileRecord[] = [];
      for (const s of this.slots) {
        if (s.staged < 0) {
          index.push({ id: s.id, offset: s.offset, length: s.length, schemaId: s.schemaId });
          continue;
        }
        const data = this.staged[s.staged];
        const offset = fileAlignUp(cursor);
        const pad = Number(offset - this.committedLen - bodyLen);
        if (pad > 0) { chunks.push(new Uint8Array(pad)); bodyLen += BigInt(pad); }
        chunks.push(data);
        bodyLen += BigInt(data.length);
        cursor = offset + BigInt(data.length);
        index.push({ id: s.id, offset, length: BigInt(data.length), schemaId: s.schemaId });
      }

      // 3-4. Schema section and index, both rewritten in full.
      const tailStart = fileAlignUp(cursor);
      const pad = Number(tailStart - this.committedLen - bodyLen);
      if (pad > 0) { chunks.push(new Uint8Array(pad)); bodyLen += BigInt(pad); }
      const generation = this.gen + 1n;
      const tail = buildCommitTail(index, this.schemas, tailStart, generation, this.nextId);
      chunks.push(tail.body);

      let at = Number(this.committedLen);
      for (const c of chunks) {
        if (c.length > 0) writeSync(fd, c, 0, c.length, at);
        at += c.length;
      }
      // 5. Everything the footer will point at is durable BEFORE the footer
      //    exists. Skipping this is the one way this design corrupts a file.
      fsyncSync(fd);

      // 6-7. The footer is the commit point.
      writeSync(fd, tail.footer, 0, tail.footer.length, at);
      fsyncSync(fd);

      this.slots = index.map((r) => ({
        id: r.id, offset: r.offset, length: r.length, schemaId: r.schemaId, staged: -1,
      }));
      this.staged = [];
      this.gen = generation;
      this.committedLen = tail.fileLen;
      return generation;
    } finally {
      closeSync(fd);
    }
  }

  /** Rewrite the file with only its live records, at generation 1 — the only
   * operation that reclaims space, and the only one that ERASES removed
   * records (spec §8.3).
   *
   * Record ids and the id counter are preserved, so a consumer's checkpoint
   * stays valid; positions are not. Performed out of place then renamed, so a
   * crash during compaction leaves the original intact and readable. */
  compact(): void {
    if (this.staged.length > 0) this.commit();
    const view = FileView.open(new Uint8Array(readFileSync(this.path)));
    const b = new FileBuilder();
    for (let i = 0; i < view.length; i++) {
      b.appendMessageWithId(view.schemaOf(i), view.get(i), view.record(i).id);
    }
    b.reserveNextRecordId(this.nextId);
    const out = b.finish();

    const tmp = `${this.path}.compact`;
    const fd = openSync(tmp, "w");
    try {
      writeSync(fd, out, 0, out.length, 0);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(tmp, this.path);

    const fresh = FileWriter.open(this.path);
    this.gen = fresh.gen;
    this.committedLen = fresh.committedLen;
    this.nextId = fresh.nextId;
    this.slots = fresh.slots;
    this.staged = [];
    this.schemas = fresh.schemas;
  }
}
