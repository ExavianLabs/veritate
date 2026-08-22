"""`.verit` file conformance harness (Python side).

    python ports/python/files.py verify engine/tests/files

Runs the committed corpus — the same three obligations every port's reader must
satisfy (File Format Specification 11):

  good/   open it, and match every file-level and per-record fact in the
          manifest, including the JSON each record yields from the file's own
          bytes with no schema supplied from outside.
  torn/   a commit truncated mid-write must open at the PREVIOUS generation and
          its records must still decode.
  bad/    one file per rejection rule — each refused with a typed error, never
          a crash and never a partial read.

Exits non-zero if anything fails.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import veritate as v  # noqa: E402


def rows(path):
    with open(path, "r", encoding="utf-8") as fh:
        return [line.rstrip("\n").split("\t")
                for line in fh
                if line.strip() and not line.startswith("#")]


def verify(root):
    passed = failed = 0

    def check(ok, what, detail=""):
        nonlocal passed, failed
        if ok:
            passed += 1
            print("files verify: %-28s PASS" % what)
        else:
            failed += 1
            print("files verify: %-28s FAIL  %s" % (what, detail))

    # --- good --------------------------------------------------------------
    good = os.path.join(root, "good")
    for name, records, generation, next_id in rows(os.path.join(good, "manifest.tsv")):
        records, generation, next_id = int(records), int(generation), int(next_id)
        try:
            f = v.FileView.open_path(os.path.join(good, name + ".verit"))
        except v.VeritateError as e:
            check(False, "good/" + name, "open failed: %s" % e)
            continue

        detail = ""
        ok = True
        if len(f) != records:
            ok, detail = False, "records %d != %d" % (len(f), records)
        elif f.generation != generation:
            ok, detail = False, "generation %d != %d" % (f.generation, generation)
        elif f.next_record_id != next_id:
            ok, detail = False, "next_record_id %d != %d" % (f.next_record_id, next_id)

        if ok:
            expected = rows(os.path.join(good, name + ".records.tsv"))
            for i, (rid, schema_hex, dump) in enumerate(expected):
                rid = int(rid)
                rec = f.record(i)
                if rec.id != rid:
                    ok, detail = False, "record %d id %d != %d" % (i, rec.id, rid)
                    break
                # Addressed by identity, not position.
                if f.find_by_id(rid) != i:
                    ok, detail = False, "find_by_id(%d) != %d" % (rid, i)
                    break
                if "%032x" % f.schema_id(i) != schema_hex:
                    ok, detail = False, "record %d schema id" % i
                    break
                got = f.dump_json(i)
                if got != dump:
                    ok, detail = False, "record %d dump:\n    got %s\n    want %s" % (i, got, dump)
                    break
        check(ok, "good/" + name, detail)

    # --- transcode: rebuild each generation-1 file and compare bytes --------
    # Spec 11.5: a conforming WRITER must reproduce a golden file byte-for-byte
    # given the same records in the same order. Files at generation > 1 are
    # excluded — rebuilding them produces a generation-1 file by definition.
    for name, records, generation, next_id in rows(os.path.join(good, "manifest.tsv")):
        if int(generation) != 1:
            continue
        with open(os.path.join(good, name + ".verit"), "rb") as fh:
            src = fh.read()
        f = v.FileView.open(src)
        b = v.FileBuilder()
        for i in range(len(f)):
            r = f.record(i)
            b.append_message_with_id(f.schemas[r.schema_id], bytes(f.get(i)), r.id)
        b.reserve_next_record_id(f.next_record_id)
        out = b.finish()
        check(out == src, "transcode/" + name,
              "" if out == src else "rebuilt %d B vs %d B" % (len(out), len(src)))

    # --- torn --------------------------------------------------------------
    torn = os.path.join(root, "torn")
    for name, generation, records in rows(os.path.join(torn, "manifest.tsv")):
        generation, records = int(generation), int(records)
        try:
            f = v.FileView.open_path(os.path.join(torn, name + ".verit"))
        except v.VeritateError as e:
            check(False, "torn/" + name, "must recover, but failed: %s" % e)
            continue
        ok = f.generation == generation and len(f) == records
        detail = "" if ok else "generation %d/%d, records %d/%d" % (
            f.generation, generation, len(f), records)
        if ok:
            # Not merely openable — the rolled-back records must still read.
            try:
                for i in range(len(f)):
                    f.dump_json(i)
            except v.VeritateError as e:
                ok, detail = False, "rolled-back record does not decode: %s" % e
        check(ok, "torn/" + name, detail)

    # --- bad ---------------------------------------------------------------
    bad = os.path.join(root, "bad")
    for name, rule in rows(os.path.join(bad, "manifest.tsv")):
        path = os.path.join(bad, name + ".verit")
        try:
            f = v.FileView.open_path(path)
            for i in range(len(f)):
                f.get(i)
            check(False, "bad/" + name, "accepted, but violates: %s" % rule)
        except v.VeritateError:
            check(True, "bad/" + name)
        except Exception as e:  # noqa: BLE001 — an untyped failure IS the bug
            check(False, "bad/" + name,
                  "raised %s instead of VeritateError: %s" % (type(e).__name__, e))

    verify_writer(check)
    print("files verify: %d passed, %d failed" % (passed, failed))
    return failed == 0


def verify_writer(check):
    """The on-disk writer, per the shared torn-write procedure (spec 11.9).

    Every writer must prove the same four things about its own output, rather
    than inheriting the claim from another implementation."""
    import shutil
    import tempfile

    work = tempfile.mkdtemp(prefix="verit-py-")
    try:
        schema = (v.SchemaBuilder()
                  .add_struct("R", [(1, "n", "i32")])
                  .build("R"))
        path = os.path.join(work, "w.verit")

        # 1. Append and commit.
        w = v.FileWriter.create(path)
        ids = [w.append(schema, {1: i}) for i in range(5)]
        w.commit()
        check(w.generation == 2 and len(w) == 5, "writer/append",
              "generation %d, %d records" % (w.generation, len(w)))

        # 2. Removal unlinks but does not erase (spec 8.2).
        w.remove_ids([ids[0], ids[4]])
        w.commit()
        with open(path, "rb") as fh:
            after = v.FileView.open(fh.read())
        check(len(after) == 3 and after.record(0).id == ids[1], "writer/remove",
              "%d records" % len(after))

        # 3. Compaction preserves ids AND the counter, so a checkpoint stays valid.
        w.compact()
        with open(path, "rb") as fh:
            done = v.FileView.open(fh.read())
        check(done.generation == 1 and done.next_record_id == 6
              and done.record(0).id == 2 and done.record(2).id == 4,
              "writer/compact",
              "gen %d, next %d" % (done.generation, done.next_record_id))

        # 4. A commit torn at EVERY byte rolls back to the previous generation.
        torn = os.path.join(work, "torn.verit")
        w2 = v.FileWriter.create(torn)
        w2.append(schema, {1: 1})
        w2.append(schema, {1: 2})
        w2.commit()
        with open(torn, "rb") as fh:
            good = fh.read()
        for i in range(8):
            w2.append(schema, {1: 100 + i})
        w2.commit()
        with open(torn, "rb") as fh:
            full = fh.read()

        bad = ""
        rollbacks = 0
        for cut in range(len(good), len(full)):
            try:
                view = v.FileView.open(full[:cut])
            except v.VeritateError as e:
                bad = "cut %d unopenable: %s" % (cut, e)
                break
            if view.generation != 2 or len(view) != 2:
                bad = "cut %d: generation %d, %d records" % (
                    cut, view.generation, len(view))
                break
            rollbacks += 1
        check(bad == "" and rollbacks > 0, "writer/torn-commit",
              bad or "%d truncations rolled back" % rollbacks)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    if len(sys.argv) != 3 or sys.argv[1] != "verify":
        print(__doc__)
        sys.exit(2)
    sys.exit(0 if verify(sys.argv[2]) else 1)


if __name__ == "__main__":
    main()
