// Command files is the `.verit` file conformance harness (Go side).
//
//	go run ./cmd/files verify <corpus-dir>
//
// Runs the committed corpus — the same three obligations every port's reader
// must satisfy (File Format Specification §11):
//
//	good/       open it, and match every file-level and per-record fact,
//	            including the JSON each record yields from the file's own bytes
//	            with no schema supplied from outside.
//	transcode/  rebuild each generation-1 file and compare bytes (the writer
//	            obligation, spec §11.5).
//	torn/       a commit truncated mid-write must open at the PREVIOUS
//	            generation, and its records must still decode.
//	bad/        one file per rejection rule — refused with a typed error, never
//	            a panic and never a partial read.
//
// Exits non-zero if anything fails.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	v "github.com/exavianlabs/veritate/ports/go"
)

var passed, failed int

func check(ok bool, what, detail string) {
	if ok {
		passed++
		fmt.Printf("files verify: %-28s PASS\n", what)
	} else {
		failed++
		fmt.Printf("files verify: %-28s FAIL  %s\n", what, detail)
	}
}

func rows(path string) [][]string {
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", path, err)
		os.Exit(2)
	}
	var out [][]string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, strings.Split(line, "\t"))
	}
	return out
}

func atoi(s string) uint64 {
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		panic(err)
	}
	return n
}

func verifyGood(dir string) {
	for _, row := range rows(filepath.Join(dir, "manifest.tsv")) {
		name := row[0]
		records, generation, nextID := int(atoi(row[1])), atoi(row[2]), atoi(row[3])
		f, err := v.OpenFilePath(filepath.Join(dir, name+".verit"))
		if err != nil {
			check(false, "good/"+name, fmt.Sprintf("open failed: %v", err))
			continue
		}
		ok, detail := true, ""
		switch {
		case f.Len() != records:
			ok, detail = false, fmt.Sprintf("records %d != %d", f.Len(), records)
		case f.Generation() != generation:
			ok, detail = false, fmt.Sprintf("generation %d != %d", f.Generation(), generation)
		case f.NextRecordID() != nextID:
			ok, detail = false, fmt.Sprintf("next_record_id %d != %d", f.NextRecordID(), nextID)
		}
		if ok {
			for i, r := range rows(filepath.Join(dir, name+".records.tsv")) {
				wantID, wantSchema, wantDump := atoi(r[0]), r[1], r[2]
				rec := f.Record(i)
				if rec.ID != wantID {
					ok, detail = false, fmt.Sprintf("record %d id %d != %d", i, rec.ID, wantID)
					break
				}
				// Addressed by identity, not position.
				if f.FindByID(wantID) != i {
					ok, detail = false, fmt.Sprintf("FindByID(%d) != %d", wantID, i)
					break
				}
				id, _ := f.SchemaIDOf(i)
				if got := hex16(id); got != wantSchema {
					ok, detail = false, fmt.Sprintf("record %d schema id %s != %s", i, got, wantSchema)
					break
				}
				got, err := f.DumpJSONAt(i)
				if err != nil || got != wantDump {
					ok, detail = false, fmt.Sprintf("record %d dump:\n    got  %s\n    want %s (%v)", i, got, wantDump, err)
					break
				}
			}
		}
		check(ok, "good/"+name, detail)
	}
}

// verifyTranscode is the writer obligation: rebuilding a generation-1 file from
// its own records must reproduce it byte-for-byte. Files at generation > 1 are
// excluded — rebuilding one produces a generation-1 file by definition.
func verifyTranscode(dir string) {
	for _, row := range rows(filepath.Join(dir, "manifest.tsv")) {
		name := row[0]
		if atoi(row[2]) != 1 {
			continue
		}
		src, err := os.ReadFile(filepath.Join(dir, name+".verit"))
		if err != nil {
			check(false, "transcode/"+name, err.Error())
			continue
		}
		f, err := v.OpenFile(src)
		if err != nil {
			check(false, "transcode/"+name, err.Error())
			continue
		}
		b := v.NewFileBuilder()
		bad := ""
		for i := 0; i < f.Len(); i++ {
			r := f.Record(i)
			data, _ := f.Get(i)
			if _, err := b.AppendMessageWithID(f.Schemas[r.SchemaID], data, r.ID); err != nil {
				bad = err.Error()
				break
			}
		}
		if bad != "" {
			check(false, "transcode/"+name, bad)
			continue
		}
		b.ReserveNextRecordID(f.NextRecordID())
		out, err := b.Finish()
		if err != nil {
			check(false, "transcode/"+name, err.Error())
			continue
		}
		same := len(out) == len(src)
		if same {
			for i := range out {
				if out[i] != src[i] {
					same = false
					break
				}
			}
		}
		check(same, "transcode/"+name, fmt.Sprintf("rebuilt %d B vs %d B", len(out), len(src)))
	}
}

func verifyTorn(dir string) {
	for _, row := range rows(filepath.Join(dir, "manifest.tsv")) {
		name, generation, records := row[0], atoi(row[1]), int(atoi(row[2]))
		f, err := v.OpenFilePath(filepath.Join(dir, name+".verit"))
		if err != nil {
			check(false, "torn/"+name, fmt.Sprintf("must recover, but failed: %v", err))
			continue
		}
		ok := f.Generation() == generation && f.Len() == records
		detail := ""
		if !ok {
			detail = fmt.Sprintf("generation %d/%d, records %d/%d", f.Generation(), generation, f.Len(), records)
		} else {
			// Not merely openable — the rolled-back records must still read.
			for i := 0; i < f.Len(); i++ {
				if _, err := f.DumpJSONAt(i); err != nil {
					ok, detail = false, fmt.Sprintf("rolled-back record does not decode: %v", err)
					break
				}
			}
		}
		check(ok, "torn/"+name, detail)
	}
}

func verifyBad(dir string) {
	for _, row := range rows(filepath.Join(dir, "manifest.tsv")) {
		name, rule := row[0], row[1]
		func() {
			defer func() {
				if r := recover(); r != nil {
					check(false, "bad/"+name, fmt.Sprintf("panicked: %v", r))
				}
			}()
			f, err := v.OpenFilePath(filepath.Join(dir, name+".verit"))
			if err != nil {
				check(true, "bad/"+name, "")
				return
			}
			for i := 0; i < f.Len(); i++ {
				_, _ = f.Get(i)
			}
			check(false, "bad/"+name, "accepted, but violates: "+rule)
		}()
	}
}

func hex16(id [16]byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 32)
	for i, b := range id {
		out[i*2] = digits[b>>4]
		out[i*2+1] = digits[b&0xf]
	}
	return string(out)
}

func main() {
	if len(os.Args) != 3 || os.Args[1] != "verify" {
		fmt.Fprintln(os.Stderr, "usage: files verify <corpus-dir>")
		os.Exit(2)
	}
	root := os.Args[2]
	verifyGood(filepath.Join(root, "good"))
	verifyTranscode(filepath.Join(root, "good"))
	verifyTorn(filepath.Join(root, "torn"))
	verifyBad(filepath.Join(root, "bad"))
	fmt.Printf("files verify: %d passed, %d failed\n", passed, failed)
	if failed > 0 {
		os.Exit(1)
	}
}
