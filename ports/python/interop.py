"""Cross-language interop harness (Python side). Mirrors examples/interop.rs.

    python py/interop.py emit   <dir>
    python py/interop.py verify <dir>

The corpus below is the same set of cases the Rust harness defines, with
fields in the same (id-ascending) order so encodings are byte-identical.
`verify` transcodes each foreign fixture (decode -> re-encode) and asserts the
bytes reproduce exactly, plus schema-id and dump_json agreement.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import veritate as v  # noqa: E402

named = v.named
list_of = v.list_of


def corpus():
    cases = []

    scalars = (v.SchemaBuilder().add_struct("Rec", [
        (1, "flag", "bool"), (2, "n", "u32"), (3, "big", "u64"),
        (4, "sign", "i32"), (5, "ratio", "f64"), (6, "name", "str"),
        (7, "blob", "bytes"),
    ]).build("Rec"))
    cases.append(("scalars", scalars, {
        1: True, 2: 42, 3: 0xFFFFFFFF0000, 4: -12345, 5: 2.5,
        6: "veritate", 7: b"\xde\xad",
    }))

    nested = (v.SchemaBuilder()
              .add_enum("Level", [(0, "Debug"), (1, "Info"), (2, "Error")])
              .add_dense_struct("Point", [(1, "x", "f64"), (2, "y", "f64")])
              .add_struct("Doc", [
                  (1, "title", "str"), (2, "level", named("Level")),
                  (3, "origin", named("Point")), (4, "path", list_of(named("Point"))),
                  (5, "tags", list_of("str")),
              ]).build("Doc"))
    cases.append(("nested", nested, {
        1: "doc", 2: 2, 3: {1: 1.5, 2: -2.5},
        4: [{1: 0.0, 2: 0.0}, {1: 1.0, 2: 1.0}], 5: ["a", "bb"],
    }))

    packed = (v.SchemaBuilder().add_packed_struct("Wide", [
        (1, "a", "u8"), (2, "b", "u64"), (3, "c", "str"),
        (4, "d", "u32"), (5, "e", "bool"), (6, "f", "f64"),
    ]).build("Wide"))
    cases.append(("packed", packed, {2: 9, 3: "packed", 6: 3.25}))

    nestedlists = (v.SchemaBuilder().add_struct("M", [
        (1, "grid", list_of(list_of("u16"))), (2, "words", list_of("str")),
    ]).build("M"))
    cases.append(("nestedlists", nestedlists, {
        1: [[1, 2, 3], [], [9]], 2: ["x", "yy", "zzz"],
    }))

    maps = v.SchemaBuilder().add_struct("Maps", [
        (1, "labels", v.map_of("u32", "string")), (2, "ratios", v.map_of("string", "f64"))]).build("Maps")
    cases.append(("maps", maps, {
        1: {10: "ten", 2: "two", 7: "seven"},
        2: {"half": 0.5, "quarter": 0.25}}))

    unions = (v.SchemaBuilder()
              .add_dense_struct("Point", [(1, "x", "f64"), (2, "y", "f64")])
              .add_struct("Variants", [(1, "a", v.union_of(["u32", "string"])),
                                       (2, "b", v.union_of([v.named("Point"), "bool"]))])
              .build("Variants"))
    cases.append(("unions", unions, {1: (1, "hi"), 2: (0, {1: 1.5, 2: -2.5})}))

    defaults = (v.SchemaBuilder()
                .add_struct("Cfg", [(1, "retries", "u32"), (2, "name", "str")])
                .set_default("Cfg", 1, 3).build("Cfg"))
    cases.append(("defaults", defaults, {2: "svc"}))

    empty = v.SchemaBuilder().add_struct("E", [(1, "a", "u32"), (2, "b", "str")]).build("E")
    cases.append(("empty", empty, {}))

    return cases


def emit(dirpath):
    os.makedirs(dirpath, exist_ok=True)
    lines = []
    cases = corpus()
    for name, schema, value in cases:
        data = v.encode(schema, value, v.INLINE)
        with open(os.path.join(dirpath, name + ".bin"), "wb") as f:
            f.write(data)
        dump = v.dump_json(data)
        lines.append("%s\t%032x\t%s" % (name, schema.id, dump))
    manifest = "\n".join(lines) + "\n"
    with open(os.path.join(dirpath, "manifest.tsv"), "wb") as f:
        f.write(manifest.encode("utf-8"))
    print("python: emitted %d cases to %s" % (len(cases), dirpath))


def verify(dirpath):
    with open(os.path.join(dirpath, "manifest.tsv"), "r", encoding="utf-8") as f:
        manifest = f.read()
    npass = nfail = 0
    for line in manifest.splitlines():
        if not line:
            continue
        name, id_hex, want_dump = line.split("\t", 2)
        with open(os.path.join(dirpath, name + ".bin"), "rb") as f:
            data = f.read()
        errs = []
        expected_id = int(id_hex, 16)
        try:
            msg = v.Message.parse(data)
            if msg.schema_id != expected_id:
                errs.append("envelope schema id != manifest")
            schema = msg.writer_schema()
            if schema is None:
                errs.append("no inline schema")
            else:
                if schema.id != expected_id:
                    errs.append("re-derived schema id != manifest")
                resolver = v.Resolver.identity(schema)
                root = msg.root(resolver)
                value = root.to_value()
                reenc = v.encode(schema, value, v.INLINE)
                if reenc != data:
                    errs.append("transcode not byte-identical (%d vs %d bytes)"
                                % (len(reenc), len(data)))
                d = v.dump_json(data)
                if d != want_dump:
                    errs.append("dump mismatch: %s != %s" % (d, want_dump))
        except v.VeritateError as e:
            errs.append("error: %s" % e)

        if errs:
            nfail += 1
            print("python verify: %-12s FAIL — %s" % (name, "; ".join(errs)))
        else:
            npass += 1
            print("python verify: %-12s PASS" % name)
    print("python verify: %d passed, %d failed" % (npass, nfail))
    return nfail == 0


def main(argv):
    if len(argv) != 3 or argv[1] not in ("emit", "verify"):
        print("usage: interop.py <emit|verify> <dir>", file=sys.stderr)
        return 2
    if argv[1] == "emit":
        emit(argv[2])
        return 0
    return 0 if verify(argv[2]) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
