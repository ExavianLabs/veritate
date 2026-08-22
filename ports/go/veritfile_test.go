package veritate

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// corpusDir is the committed conformance corpus, shared by every port.
func corpusDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join("..", "..", "engine", "tests", "files")
	if _, err := os.Stat(dir); err != nil {
		t.Skipf("corpus not present at %s", dir)
	}
	return dir
}

func readingSchema(t *testing.T) *Schema {
	t.Helper()
	s, err := NewBuilder().AddStruct("Reading", []DraftField{
		F(1, "sensor", Sc("str")), F(2, "celsius", Sc("f32")),
	}).Build("Reading")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestGoldenGoodCorpus is the reader obligation: open every good file and read
// it correctly, using nothing but the file's own bytes.
func TestGoldenGoodCorpus(t *testing.T) {
	dir := filepath.Join(corpusDir(t), "good")
	for _, name := range []string{"empty", "single", "many", "mixed", "inline", "appended", "removed", "compacted"} {
		f, err := OpenFilePath(filepath.Join(dir, name+".verit"))
		if err != nil {
			t.Fatalf("good/%s: %v", name, err)
		}
		var prev uint64
		for i := 0; i < f.Len(); i++ {
			r := f.Record(i)
			if r.ID <= prev {
				t.Fatalf("good/%s: ids not ascending at %d", name, i)
			}
			prev = r.ID
			if got := f.FindByID(r.ID); got != i {
				t.Fatalf("good/%s: FindByID(%d) = %d, want %d", name, r.ID, got, i)
			}
			if _, err := f.DumpJSONAt(i); err != nil {
				t.Fatalf("good/%s[%d]: %v", name, i, err)
			}
		}
		if f.NextRecordID() <= prev {
			t.Fatalf("good/%s: next_record_id does not exceed every id", name)
		}
	}
}

// TestGoldenTornCorpus is the crash-safety obligation: a commit truncated
// mid-write must open at the PREVIOUS generation, and its records must decode.
func TestGoldenTornCorpus(t *testing.T) {
	dir := filepath.Join(corpusDir(t), "torn")
	entries, err := filepath.Glob(filepath.Join(dir, "*.verit"))
	if err != nil || len(entries) == 0 {
		t.Fatalf("no torn fixtures: %v", err)
	}
	for _, path := range entries {
		f, err := OpenFilePath(path)
		if err != nil {
			t.Fatalf("%s must recover, got %v", filepath.Base(path), err)
		}
		if f.Generation() != 2 || f.Len() != 2 {
			t.Fatalf("%s: generation %d, %d records; want 2/2", filepath.Base(path), f.Generation(), f.Len())
		}
		for i := 0; i < f.Len(); i++ {
			if _, err := f.DumpJSONAt(i); err != nil {
				t.Fatalf("%s[%d]: rolled-back record does not decode: %v", filepath.Base(path), i, err)
			}
		}
	}
}

// TestGoldenBadCorpus is the safety obligation: every rejection rule refused
// with a typed error, never a panic.
func TestGoldenBadCorpus(t *testing.T) {
	dir := filepath.Join(corpusDir(t), "bad")
	entries, _ := filepath.Glob(filepath.Join(dir, "*.verit"))
	if len(entries) < 15 {
		t.Fatalf("expected the full bad corpus, found %d", len(entries))
	}
	for _, path := range entries {
		name := filepath.Base(path)
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("%s panicked instead of erroring: %v", name, r)
				}
			}()
			if f, err := OpenFilePath(path); err == nil {
				for i := 0; i < f.Len(); i++ {
					_, _ = f.Get(i)
				}
				t.Fatalf("%s was accepted", name)
			}
		}()
	}
}

// TestTranscodeIsByteIdentical is the writer obligation (spec §11.5): rebuilding
// a generation-1 file from its own records reproduces it byte-for-byte.
func TestTranscodeIsByteIdentical(t *testing.T) {
	dir := filepath.Join(corpusDir(t), "good")
	for _, name := range []string{"empty", "single", "many", "mixed", "inline", "compacted"} {
		src, err := os.ReadFile(filepath.Join(dir, name+".verit"))
		if err != nil {
			t.Fatal(err)
		}
		f, err := OpenFile(src)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		b := NewFileBuilder()
		for i := 0; i < f.Len(); i++ {
			r := f.Record(i)
			data, _ := f.Get(i)
			if _, err := b.AppendMessageWithID(f.Schemas[r.SchemaID], data, r.ID); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		b.ReserveNextRecordID(f.NextRecordID())
		out, err := b.Finish()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !bytes.Equal(out, src) {
			t.Fatalf("%s: rebuilt %d B differs from committed %d B", name, len(out), len(src))
		}
	}
}

// TestIdentitySurvivesRemovalAndCompaction pins the property a position cannot
// give: a consumer's checkpoint stays valid across both.
func TestIdentitySurvivesRemovalAndCompaction(t *testing.T) {
	schema := readingSchema(t)
	path := filepath.Join(t.TempDir(), "ids.verit")
	w, err := CreateFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var ids []uint64
	for i := 0; i < 5; i++ {
		id, err := w.Append(schema, St(KV{ID: 1, V: "s"}, KV{ID: 2, V: float32(i)}))
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if _, err := w.Commit(); err != nil {
		t.Fatal(err)
	}

	// Remove the first and, critically, the HIGHEST-id record.
	if n := w.RemoveIDs([]uint64{ids[0], ids[4]}); n != 2 {
		t.Fatalf("removed %d, want 2", n)
	}
	if _, err := w.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := w.Compact(); err != nil {
		t.Fatal(err)
	}

	f, err := OpenFilePath(path)
	if err != nil {
		t.Fatal(err)
	}
	if f.Generation() != 1 {
		t.Fatalf("compaction should reset to generation 1, got %d", f.Generation())
	}
	got := []uint64{f.Record(0).ID, f.Record(1).ID, f.Record(2).ID}
	if got[0] != 2 || got[1] != 3 || got[2] != 4 {
		t.Fatalf("ids %v, want [2 3 4] — ids must survive compaction", got)
	}
	// The counter carried across: id 5 is retired even though its record is gone.
	if f.NextRecordID() != 6 {
		t.Fatalf("next_record_id %d, want 6 — a purged id must never be reissued", f.NextRecordID())
	}
}

// TestTornCommitRollsBack truncates a real commit at every byte offset and
// asserts the previous generation still opens and reads.
func TestTornCommitRollsBack(t *testing.T) {
	schema := readingSchema(t)
	path := filepath.Join(t.TempDir(), "torn.verit")
	w, err := CreateFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := w.Append(schema, St(KV{ID: 1, V: "a"}, KV{ID: 2, V: float32(i)})); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.Commit(); err != nil {
		t.Fatal(err)
	}
	safe, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		if _, err := w.Append(schema, St(KV{ID: 1, V: "b"}, KV{ID: 2, V: float32(i)})); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.Commit(); err != nil {
		t.Fatal(err)
	}
	full, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	for cut := len(safe); cut < len(full); cut++ {
		f, err := OpenFile(full[:cut])
		if err != nil {
			t.Fatalf("truncation at %d left an unopenable file: %v", cut, err)
		}
		if f.Generation() != 2 || f.Len() != 2 {
			t.Fatalf("truncation at %d: generation %d, %d records; want 2/2", cut, f.Generation(), f.Len())
		}
	}
	f, err := OpenFile(full)
	if err != nil {
		t.Fatal(err)
	}
	if f.Generation() != 3 || f.Len() != 10 {
		t.Fatalf("intact file: generation %d, %d records; want 3/10", f.Generation(), f.Len())
	}
}

// TestRemovalUnlinksButDoesNotErase asserts spec §8.2 rather than trusting it.
func TestRemovalUnlinksButDoesNotErase(t *testing.T) {
	schema := readingSchema(t)
	path := filepath.Join(t.TempDir(), "erase.verit")
	w, err := CreateFile(path)
	if err != nil {
		t.Fatal(err)
	}
	const secret = "sensor-with-a-very-distinctive-name"
	if _, err := w.Append(schema, St(KV{ID: 1, V: "public"}, KV{ID: 2, V: float32(1)})); err != nil {
		t.Fatal(err)
	}
	doomed, err := w.Append(schema, St(KV{ID: 1, V: secret}, KV{ID: 2, V: float32(2)}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := w.RemoveID(doomed); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Commit(); err != nil {
		t.Fatal(err)
	}

	img, _ := os.ReadFile(path)
	if !bytes.Contains(img, []byte(secret)) {
		t.Fatal("removal erased data — spec §8.2 says it must only unlink")
	}
	if err := w.Compact(); err != nil {
		t.Fatal(err)
	}
	img, _ = os.ReadFile(path)
	if bytes.Contains(img, []byte(secret)) {
		t.Fatal("compaction failed to erase a removed record")
	}
}

// TestRecordsAfterResumesFromACheckpoint is the tailing-consumer primitive.
func TestRecordsAfterResumesFromACheckpoint(t *testing.T) {
	schema := readingSchema(t)
	b := NewFileBuilder()
	for i := 0; i < 6; i++ {
		if _, err := b.Append(schema, St(KV{ID: 1, V: "s"}, KV{ID: 2, V: float32(i)})); err != nil {
			t.Fatal(err)
		}
	}
	img, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	f, err := OpenFile(img)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(f.RecordsAfter(0)); got != 6 {
		t.Fatalf("RecordsAfter(0) = %d, want 6", got)
	}
	after := f.RecordsAfter(3)
	if len(after) != 3 || after[0].ID != 4 {
		t.Fatalf("RecordsAfter(3) = %v, want ids 4,5,6", after)
	}
	if got := len(f.RecordsAfter(6)); got != 0 {
		t.Fatalf("RecordsAfter(6) = %d, want 0", got)
	}
}
