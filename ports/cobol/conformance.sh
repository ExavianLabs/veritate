#!/usr/bin/env bash
# COBOL conformance: build the GnuCOBOL implementation and prove it agrees with
# the committed golden vectors (engine/tests/vectors/) — the same corpus the
# other five implementations agree on byte-for-byte. Per shape:
#   READ   — dump_json AND the 128-bit schema id (from the envelope) match.
#   GENID  — the schema id re-derived from scratch (canonical schema re-encoded
#            from the decoded tables, then a from-scratch COBOL SHA-256) matches
#            the manifest — proving the id computation, not just its extraction.
#   WRITE  — reencode reproduces the original message byte-for-byte. The encoder
#            rebuilds EVERYTHING (header, canonical schema, SHA-256 id, and value
#            arena) from the decoded schema + values; only leaf value data comes
#            from the source. This is the transcode identity the five ports'
#            interop `verify` asserts, plus independent id + schema reconstruction.
#
# Then a second pass over COBOL-local regression fixtures (fixtures/) — extra
# shapes that pin COBOL-specific correctness the shared corpus does not exercise
# (e.g. packed structs with large fields absent → per-message popcount offsets).
#
#   ./ports/cobol/conformance.sh
#
# Toolchain: GnuCOBOL `cobc` on PATH (Debian/Ubuntu: `apt-get install gnucobol`).
# Skips (exit 0) if cobc is absent, so CI on a runner without it stays green;
# set COBOL_REQUIRED=1 to make absence a hard failure.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SRC="$ROOT/ports/cobol/veritdump.cob"

if ! command -v cobc >/dev/null 2>&1; then
  if [ "${COBOL_REQUIRED:-0}" = "1" ]; then
    echo "cobc not found and COBOL_REQUIRED=1" >&2
    exit 1
  fi
  echo "cobc not found — skipping COBOL conformance (set COBOL_REQUIRED=1 to fail)"
  exit 0
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
BIN="$WORK/veritdump"

echo "== building COBOL implementation ($(cobc --version | head -1)) =="
cobc -x -free -O2 -o "$BIN" "$SRC"

# SHA-256 FIPS 180-4 self-test (the schema id depends on it).
echo "== SHA-256 self-test =="
sha_out="$("$BIN" x 0 shatest)"
sha_want=$'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
if [ "$sha_out" = "$sha_want" ]; then
  echo "cobol verify: sha256        PASS"
else
  echo "cobol verify: sha256        FAIL"; echo "$sha_out"; exit 1
fi

pass=0 fail=0

# verify_dir <bin-dir> <manifest> — read (dump+id) and write (reencode) for each
# manifest row, byte-comparing against the committed message.
verify_dir() {
  local dir="$1" manifest="$2" name id want_dump bin sz got_dump got_id errs
  while IFS=$'\t' read -r name id want_dump; do
    [ -n "$name" ] || continue
    bin="$dir/$name.bin"
    [ -f "$bin" ] || { echo "MISSING $name.bin"; fail=$((fail+1)); continue; }
    sz=$(stat -c%s "$bin")

    got_dump="$("$BIN" "$bin" "$sz")"
    got_id="$("$BIN" "$bin" "$sz" id)"
    got_genid="$("$BIN" "$bin" "$sz" genid)"
    "$BIN" "$bin" "$sz" reencode "$WORK/$name.out" 2>/dev/null

    errs=""
    [ "$got_dump" = "$want_dump" ] || errs="dump mismatch: got [$got_dump] want [$want_dump]"
    [ "$got_id" = "$id" ] || errs="${errs:+$errs; }id mismatch: got [$got_id] want [$id]"
    [ "$got_genid" = "$id" ] || errs="${errs:+$errs; }genid mismatch: got [$got_genid] want [$id]"
    cmp -s "$bin" "$WORK/$name.out" || errs="${errs:+$errs; }reencode not byte-identical"

    if [ -z "$errs" ]; then
      printf 'cobol verify: %-12s PASS\n' "$name"
      pass=$((pass+1))
    else
      printf 'cobol verify: %-12s FAIL — %s\n' "$name" "$errs"
      fail=$((fail+1))
    fi
  done < "$manifest"
}

echo "== golden vectors (shared five-language corpus) =="
verify_dir "$ROOT/engine/tests/vectors" "$ROOT/engine/tests/vectors/manifest.tsv"

echo "== COBOL-local regression fixtures =="
verify_dir "$ROOT/ports/cobol/fixtures" "$ROOT/ports/cobol/fixtures/manifest.tsv"

# --- .verit file conformance (File Format Specification 11) ------------------
# The same three obligations every port's reader satisfies, against the same
# committed corpus. Skipped if the corpus has not been generated.
FILES="$ROOT/engine/tests/files"

verify_files() {
  local name records generation next_id got want line rid schema dump i errs

  # good/ — open it and match every file-level and per-record fact.
  while IFS=$'\t' read -r name records generation next_id; do
    [ -n "$name" ] && [ "${name#\#}" = "$name" ] || continue
    local f="$FILES/good/$name.verit"
    local sz; sz=$(stat -c%s "$f")
    errs=""
    got="$("$BIN" "$f" "$sz" fileinfo 2>&1)" || errs="fileinfo failed: $got"
    want="$records $generation $next_id"
    [ -n "$errs" ] || [ "$got" = "$want" ] || errs="info: got [$got] want [$want]"
    if [ -z "$errs" ] && [ "$records" -gt 0 ]; then
      i=0
      while IFS=$'\t' read -r rid schema dump; do
        [ -n "$rid" ] && [ "${rid#\#}" = "$rid" ] || continue
        got="$("$BIN" "$f" "$sz" filerec "$i" 2>&1)" || { errs="record $i failed: $got"; break; }
        want="$(printf '%s\t%s\t%s' "$rid" "$schema" "$dump")"
        if [ "$got" != "$want" ]; then
          errs="record $i: got [$got] want [$want]"; break
        fi
        i=$((i+1))
      done < "$FILES/good/$name.records.tsv"
    fi
    if [ -z "$errs" ]; then
      printf 'cobol verify: %-22s PASS\n' "good/$name"; pass=$((pass+1))
    else
      printf 'cobol verify: %-22s FAIL — %s\n' "good/$name" "$errs"; fail=$((fail+1))
    fi
  done < "$FILES/good/manifest.tsv"

  # torn/ — a commit truncated mid-write must open at the PREVIOUS generation.
  while IFS=$'\t' read -r name generation records; do
    [ -n "$name" ] && [ "${name#\#}" = "$name" ] || continue
    local f="$FILES/torn/$name.verit"
    local sz; sz=$(stat -c%s "$f")
    got="$("$BIN" "$f" "$sz" fileinfo 2>&1)"
    want="$records $generation $((records + 9))"
    # next_record_id is not in the torn manifest; compare the first two columns.
    if [ "${got% *}" = "$records $generation" ]; then
      printf 'cobol verify: %-22s PASS\n' "torn/$name"; pass=$((pass+1))
    else
      printf 'cobol verify: %-22s FAIL — got [%s] want [%s ...]\n' \
        "torn/$name" "$got" "$records $generation"; fail=$((fail+1))
    fi
  done < "$FILES/torn/manifest.tsv"

  # bad/ — every rejection rule refused with a nonzero status, never a crash.
  while IFS=$'\t' read -r name rule; do
    [ -n "$name" ] && [ "${name#\#}" = "$name" ] || continue
    local f="$FILES/bad/$name.verit"
    local sz; sz=$(stat -c%s "$f")
    if "$BIN" "$f" "$sz" fileinfo >/dev/null 2>&1; then
      printf 'cobol verify: %-22s FAIL — accepted, but violates: %s\n' \
        "bad/$name" "$rule"; fail=$((fail+1))
    else
      printf 'cobol verify: %-22s PASS\n' "bad/$name"; pass=$((pass+1))
    fi
  done < "$FILES/bad/manifest.tsv"
}

if [ -d "$FILES/good" ]; then
  echo "== .verit file corpus (good / torn / bad) =="
  verify_files
else
  echo "== .verit file corpus not generated — skipping =="
fi

echo "cobol verify: $pass passed, $fail failed"
[ "$fail" -eq 0 ] && [ "$pass" -gt 0 ]
