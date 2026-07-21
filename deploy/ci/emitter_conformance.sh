#!/usr/bin/env bash
# Cross-language emitter conformance: prove that `verit build --lang {ts,go,cpp,
# python}` produces bindings whose wire bytes are byte-identical to each other
# (and therefore to the Rust writer, whose byte-identity with the ports is
# proven by run_all.ps1). We generate bindings for one schema exercising every
# shape — scalars, string, bytes, enum, nested struct, list<string>,
# list<struct>, and nested list<list<…>> — then in each language build the same
# value, encode hash-only, round-trip it back, and diff the bytes.
#
#   ./deploy/ci/emitter_conformance.sh
#
# Toolchains: python3, node (>=22, for --experimental-strip-types), go, and a
# C++17 compiler ($CXX, default g++). Skips any language whose toolchain is
# absent, and fails if fewer than two languages ran (nothing was cross-checked).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PORTS="$ROOT/ports"
CXX="${CXX:-g++}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "== building verit CLI =="
cargo build -q -p verit-cli --manifest-path "$ROOT/Cargo.toml"
BIN="$ROOT/target/debug/verit"

cat > "$WORK/schema.verit" <<'EOF'
enum Level { 0: Debug  1: Info  2: Error }
dense struct Point { 1: x f64  2: y f64 }
struct Order {
  1: id     u64
  2: item   string
  3: qty    u32
  4: tags   list<string>
  5: origin Point
  6: level  Level
  7: blob   bytes
  8: grid   list<list<u16>>
  9: path   list<Point>
}
root Order
EOF

ran=()

# ---- Python ----
if command -v python3 >/dev/null; then
  mkdir -p "$WORK/py"
  cp "$PORTS/python/veritate.py" "$WORK/py/"
  "$BIN" build "$WORK/schema.verit" --lang python > "$WORK/py/order_gen.py"
  cat > "$WORK/py/driver.py" <<'EOF'
import sys, os
sys.path.insert(0, os.path.dirname(__file__))
import order_gen as g
o = g.Order(id=42, item="widget", qty=7, tags=["a", "bb"], origin=g.Point(x=1.5, y=-2.5),
            level=2, blob=b"\xde\xad\xbe\xef", grid=[[1, 2, 3], [], [9]],
            path=[g.Point(x=0.0, y=0.0), g.Point(x=1.0, y=1.0)])
b = o.to_verit(g._v.HASH_ONLY)
open(sys.argv[1], "wb").write(b)
back = g.Order.from_verit(b)
assert back.grid == [[1, 2, 3], [], [9]] and back.blob == b"\xde\xad\xbe\xef" and back.path[1].x == 1.0
assert back.to_verit(g._v.HASH_ONLY) == b, "python round-trip differs"
EOF
  ( cd "$WORK/py" && python3 driver.py out.bin )
  ran+=("$WORK/py/out.bin"); echo "python ok"
fi

# ---- TypeScript (Node type stripping) ----
if command -v node >/dev/null; then
  mkdir -p "$WORK/ts"
  cp "$PORTS/ts/veritate.ts" "$WORK/ts/"
  "$BIN" build "$WORK/schema.verit" --lang ts > "$WORK/ts/order_gen.ts"
  cat > "$WORK/ts/driver.ts" <<'EOF'
import { Order, Point } from "./order_gen.ts";
import { writeFileSync } from "node:fs";
const o = new Order();
o.id = 42n; o.item = "widget"; o.qty = 7; o.tags = ["a", "bb"];
const p = new Point(); p.x = 1.5; p.y = -2.5; o.origin = p; o.level = 2;
o.blob = new Uint8Array([0xde, 0xad, 0xbe, 0xef]); o.grid = [[1, 2, 3], [], [9]];
const p0 = new Point(); p0.x = 0; p0.y = 0;
const p1 = new Point(); p1.x = 1; p1.y = 1; o.path = [p0, p1];
const b = o.toVerit("hashOnly");
writeFileSync(process.argv[2], b);
const back = Order.fromVerit(b);
if (JSON.stringify(back.grid) !== JSON.stringify([[1, 2, 3], [], [9]])) throw new Error("ts grid");
if (back.path![1].x !== 1) throw new Error("ts path");
if (Buffer.compare(Buffer.from(back.toVerit("hashOnly")), Buffer.from(b)) !== 0) throw new Error("ts round-trip");
EOF
  ( cd "$WORK/ts" && node --experimental-strip-types driver.ts out.bin )
  ran+=("$WORK/ts/out.bin"); echo "ts ok"
fi

# ---- C++ ----
if command -v ${CXX%% *} >/dev/null; then
  mkdir -p "$WORK/cpp"
  cp "$PORTS/cpp/veritate.hpp" "$WORK/cpp/"
  "$BIN" build "$WORK/schema.verit" --lang cpp > "$WORK/cpp/order_gen.hpp"
  cat > "$WORK/cpp/driver.cpp" <<'EOF'
#include "order_gen.hpp"
#include <fstream>
#include <cstdio>
int main(int argc, char** argv) {
  veritgen::Order o;
  o.id = uint64_t(42); o.item = std::string("widget"); o.qty = uint32_t(7);
  o.tags = std::vector<std::string>{"a", "bb"};
  veritgen::Point p; p.x = 1.5; p.y = -2.5; o.origin = p; o.level = uint32_t(2);
  o.blob = std::vector<uint8_t>{0xde, 0xad, 0xbe, 0xef};
  o.grid = std::vector<std::vector<uint16_t>>{{1, 2, 3}, {}, {9}};
  veritgen::Point a, b2; a.x = 0; a.y = 0; b2.x = 1; b2.y = 1;
  o.path = std::vector<veritgen::Point>{a, b2};
  auto by = o.to_verit(veritate::SchemaMode::HashOnly);
  std::ofstream f(argv[1], std::ios::binary); f.write((const char*)by.data(), by.size()); f.close();
  auto back = veritgen::Order::from_verit(by);
  if ((*back.grid).size() != 3 || (*back.grid)[0][2] != 3 || (*back.path)[1].x != 1.0) { std::puts("cpp values"); return 1; }
  if (back.to_verit(veritate::SchemaMode::HashOnly) != by) { std::puts("cpp round-trip"); return 1; }
}
EOF
  ( cd "$WORK/cpp" && $CXX -std=c++17 -I. driver.cpp -o driver && ./driver out.bin )
  ran+=("$WORK/cpp/out.bin"); echo "cpp ok"
fi

# ---- Go ----
if command -v go >/dev/null; then
  mkdir -p "$WORK/go/veritgen" "$WORK/go/veritateport"
  cp "$PORTS/go/veritate.go" "$WORK/go/veritateport/veritate.go"
  printf 'module veritate\ngo 1.22\n' > "$WORK/go/veritateport/go.mod"
  printf 'module harness\ngo 1.22\nrequire veritate v0.0.0\nreplace veritate => ./veritateport\n' > "$WORK/go/go.mod"
  "$BIN" build "$WORK/schema.verit" --lang go > "$WORK/go/veritgen/order_gen.go"
  cat > "$WORK/go/main.go" <<'EOF'
package main
import (
	"bytes"
	"os"
	g "harness/veritgen"
	v "veritate"
)
func fp(f float64) *float64 { return &f }
func main() {
	u := uint64(42); it := "widget"; q := uint32(7); lv := uint32(2)
	o := &g.Order{Id: &u, Item: &it, Qty: &q, Tags: []string{"a", "bb"},
		Origin: &g.Point{X: fp(1.5), Y: fp(-2.5)}, Level: &lv,
		Blob: []byte{0xde, 0xad, 0xbe, 0xef}, Grid: [][]uint16{{1, 2, 3}, {}, {9}},
		Path: []g.Point{{X: fp(0), Y: fp(0)}, {X: fp(1), Y: fp(1)}}}
	b, err := o.ToVerit(v.HashOnly)
	if err != nil { panic(err) }
	if err := os.WriteFile(os.Args[1], b, 0644); err != nil { panic(err) }
	back, err := g.OrderFromVerit(b)
	if err != nil { panic(err) }
	if len(back.Grid) != 3 || back.Grid[0][2] != 3 || *back.Path[1].X != 1.0 { panic("go values") }
	re, _ := back.ToVerit(v.HashOnly)
	if !bytes.Equal(re, b) { panic("go round-trip") }
}
EOF
  ( cd "$WORK/go" && go run . out.bin )
  ran+=("$WORK/go/out.bin"); echo "go ok"
fi

if [ "${#ran[@]}" -lt 2 ]; then
  echo "FAIL: fewer than two language toolchains available — nothing cross-checked" >&2
  exit 1
fi

uniq_count="$(md5sum "${ran[@]}" | awk '{print $1}' | sort -u | wc -l)"
if [ "$uniq_count" -ne 1 ]; then
  echo "FAIL: emitted bytes differ across languages:" >&2
  md5sum "${ran[@]}" >&2
  exit 1
fi
echo "PASS: ${#ran[@]} languages, byte-identical output ($(stat -c%s "${ran[0]}") bytes)"
