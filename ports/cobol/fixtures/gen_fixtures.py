#!/usr/bin/env python3
# Regenerate the COBOL-local regression fixtures using the Python port as the
# reference encoder. These are NOT part of the shared five-language golden corpus
# (engine/tests/vectors/) — they are extra shapes that pin COBOL-specific
# correctness the shared corpus happens not to exercise.
#
#   python3 ports/cobol/fixtures/gen_fixtures.py
#
# Currently one fixture:
#   packedsparse — a packed struct with the large (8-byte) fields ABSENT, so the
#     per-message popcount slot offsets diverge from the naive all-present layout.
#     A reader that computes packed slots statically reads garbage here; this
#     fixture makes that bug fail the conformance harness.
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "python"))
import veritate as v  # noqa: E402


def id_hex_be(schema_id: int) -> str:
    # Big-endian hex, matching the golden manifest / COBOL `id` mode convention.
    return "".join(f"{b:02x}" for b in schema_id.to_bytes(16, "big"))


def main() -> None:
    rows = []

    # packedsparse: Wide packed, only d(u32) and e(bool) set; b(u64) and f(f64)
    # absent -> popcount layout != all-present layout.
    wide = (v.SchemaBuilder().add_packed_struct("Wide", [
        (1, "a", "u8"), (2, "b", "u64"), (3, "c", "str"),
        (4, "d", "u32"), (5, "e", "bool"), (6, "f", "f64"),
    ]).build("Wide"))
    buf = bytes(v.encode(wide, {4: 1000000, 5: True}, v.INLINE))
    with open(os.path.join(HERE, "packedsparse.bin"), "wb") as f:
        f.write(buf)
    msg = v.Message.parse(buf)
    rows.append(("packedsparse", id_hex_be(msg.schema_id), v.dump_json(buf)))

    with open(os.path.join(HERE, "manifest.tsv"), "w") as f:
        for name, idh, dump in rows:
            f.write(f"{name}\t{idh}\t{dump}\n")
    print(f"wrote {len(rows)} fixture(s) to {HERE}")


if __name__ == "__main__":
    main()
