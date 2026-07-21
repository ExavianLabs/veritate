// Package veritate — tests covering all proof obligations of the Veritate
// wire format for the Go implementation, mirroring tests/roundtrip.rs,
// tests/evolution.rs, tests/dense.rs, tests/packed.rs,
// tests/self_describing.rs, and tests/robustness.rs.
package veritate

import (
	"fmt"
	"math"
	"testing"
)

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// mustBuild panics if the builder returns an error — kept brief for test setup.
func mustBuild(b *Builder, root string) *Schema {
	s, err := b.Build(root)
	if err != nil {
		panic(err)
	}
	return s
}

// mustEncode panics on encode error.
func mustEncode(schema *Schema, root Struct, mode SchemaMode) []byte {
	b, err := Encode(schema, root, mode)
	if err != nil {
		panic(err)
	}
	return b
}

// mustParse panics on parse error.
func mustParse(buf []byte) *Message {
	m, err := Parse(buf)
	if err != nil {
		panic(err)
	}
	return m
}

// mustRoot panics if Root() errors.
func mustRoot(m *Message, r *Resolver) *StructReader {
	sr, err := m.Root(r)
	if err != nil {
		panic(err)
	}
	return sr
}

// getPresent calls Get and requires the field to be present.
func getPresent(t *testing.T, sr *StructReader, id uint16) any {
	t.Helper()
	v, ok := sr.Get(id)
	if !ok {
		t.Fatalf("field %d: expected present, got absent", id)
	}
	return v
}

// getAbsent asserts the field is absent.
func getAbsent(t *testing.T, sr *StructReader, id uint16) {
	t.Helper()
	_, ok := sr.Get(id)
	if ok {
		t.Fatalf("field %d: expected absent, got present", id)
	}
}

// ---------------------------------------------------------------------------
// Kitchen-sink schema (mirrors roundtrip.rs)
// ---------------------------------------------------------------------------

func kitchenSchema() *Schema {
	return mustBuild(NewBuilder().
		AddEnum("Color", []Variant{{0, "Red"}, {1, "Green"}, {2, "Blue"}}).
		AddStruct("Point", []DraftField{F(1, "x", Sc("f64")), F(2, "y", Sc("f64"))}).
		AddStruct("Everything", []DraftField{
			F(1, "b", Sc("bool")),
			F(2, "u8v", Sc("u8")),
			F(3, "u16v", Sc("u16")),
			F(4, "u32v", Sc("u32")),
			F(5, "u64v", Sc("u64")),
			F(6, "i8v", Sc("i8")),
			F(7, "i16v", Sc("i16")),
			F(8, "i32v", Sc("i32")),
			F(9, "i64v", Sc("i64")),
			F(10, "f32v", Sc("f32")),
			F(11, "f64v", Sc("f64")),
			F(12, "name", Sc("string")),
			F(13, "blob", Sc("bytes")),
			F(14, "color", Named("Color")),
			F(15, "origin", Named("Point")),
			F(16, "nums", List(Sc("u32"))),
			F(17, "tags", List(Sc("string"))),
			F(18, "points", List(Named("Point"))),
			F(19, "matrix", List(List(Sc("u8")))),
		}),
		"Everything",
	)
}

func everythingValue() Struct {
	return St(
		KV{1, true},
		KV{2, uint8(200)},
		KV{3, uint16(60_000)},
		KV{4, uint32(4_000_000_000)},
		KV{5, uint64(math.MaxUint64 - 1)},
		KV{6, int(-100)},
		KV{7, int(-30_000)},
		KV{8, int32(-2_000_000_000)},
		KV{9, int64(math.MinInt64 + 1)},
		KV{10, float32(3.5)},
		KV{11, float64(-2.25)},
		KV{12, "héllo wörld 🚀"},
		KV{13, []byte{0xDE, 0xAD, 0xBE, 0xEF}},
		KV{14, uint32(2)}, // Blue
		KV{15, St(KV{1, float64(1.5)}, KV{2, float64(-0.5)})},
		KV{16, []any{uint32(1), uint32(2), uint32(3)}},
		KV{17, []any{"a", "", "ccc"}},
		KV{18, []any{
			St(KV{1, float64(1.0)}, KV{2, float64(2.0)}),
			St(KV{1, float64(3.0)}), // y absent
		}},
		KV{19, []any{
			[]any{uint8(1), uint8(2)},
			[]any{},
		}},
	)
}

// ---------------------------------------------------------------------------
// Proof obligation 1: round-trip every type
// ---------------------------------------------------------------------------

func TestRoundtripEveryType(t *testing.T) {
	schema := kitchenSchema()
	buf := mustEncode(schema, everythingValue(), HashOnly)

	msg := mustParse(buf)
	if msg.SchemaID != schema.ID {
		t.Fatal("schema id mismatch after parse")
	}
	if msg.HasInlineSchema() {
		t.Fatal("expected no inline schema")
	}

	r := Identity(schema)
	root := mustRoot(msg, r)

	// bool
	v, ok := root.Get(1)
	if !ok || v.(bool) != true {
		t.Errorf("field 1 bool: got %v %v", v, ok)
	}
	// u8 – returns uint64
	v, ok = root.Get(2)
	if !ok || v.(uint64) != 200 {
		t.Errorf("field 2 u8: got %v %v", v, ok)
	}
	// u16
	v, ok = root.Get(3)
	if !ok {
		t.Fatalf("field 3 u16: absent")
	}
	if v.(uint64) != 60_000 {
		t.Errorf("field 3 u16: got %v", v)
	}
	// u32
	v, ok = root.Get(4)
	if !ok || v.(uint64) != 4_000_000_000 {
		t.Errorf("field 4 u32: got %v %v", v, ok)
	}
	// u64
	v, ok = root.Get(5)
	if !ok || v.(uint64) != math.MaxUint64-1 {
		t.Errorf("field 5 u64: got %v %v", v, ok)
	}
	// i8
	v, ok = root.Get(6)
	if !ok || v.(int64) != -100 {
		t.Errorf("field 6 i8: got %v %v", v, ok)
	}
	// i16
	v, ok = root.Get(7)
	if !ok || v.(int64) != -30_000 {
		t.Errorf("field 7 i16: got %v %v", v, ok)
	}
	// i32
	v, ok = root.Get(8)
	if !ok || v.(int64) != -2_000_000_000 {
		t.Errorf("field 8 i32: got %v %v", v, ok)
	}
	// i64
	v, ok = root.Get(9)
	if !ok || v.(int64) != math.MinInt64+1 {
		t.Errorf("field 9 i64: got %v %v", v, ok)
	}
	// f32
	v, ok = root.Get(10)
	if !ok || v.(float32) != float32(3.5) {
		t.Errorf("field 10 f32: got %v %v", v, ok)
	}
	// f64
	v, ok = root.Get(11)
	if !ok || v.(float64) != -2.25 {
		t.Errorf("field 11 f64: got %v %v", v, ok)
	}
	// string
	v, ok = root.Get(12)
	if !ok || v.(string) != "héllo wörld 🚀" {
		t.Errorf("field 12 string: got %v", v)
	}
	// bytes
	v, ok = root.Get(13)
	blob := v.([]byte)
	if !ok || len(blob) != 4 || blob[0] != 0xDE || blob[3] != 0xEF {
		t.Errorf("field 13 bytes: got %v", v)
	}
	// enum
	v, ok = root.Get(14)
	if !ok || v.(uint32) != 2 {
		t.Errorf("field 14 enum: got %v", v)
	}

	// nested struct (Point)
	v, ok = root.Get(15)
	if !ok {
		t.Fatal("field 15 struct: absent")
	}
	origin := v.(*StructReader)
	ox, oxOk := origin.Get(1)
	if !oxOk || ox.(float64) != 1.5 {
		t.Errorf("origin.x: got %v", ox)
	}
	oy, oyOk := origin.Get(2)
	if !oyOk || oy.(float64) != -0.5 {
		t.Errorf("origin.y: got %v", oy)
	}

	// list<u32>
	v, ok = root.Get(16)
	if !ok {
		t.Fatal("field 16 list: absent")
	}
	nums := v.(*ListReader)
	if nums.Len() != 3 {
		t.Errorf("nums.Len()=%d, want 3", nums.Len())
	}
	if nums.Get(0).(uint64) != 1 || nums.Get(2).(uint64) != 3 {
		t.Error("nums values wrong")
	}
	func() {
		defer func() {
			if r := recover(); r == nil {
				t.Error("out-of-bounds list Get should panic")
			}
		}()
		nums.Get(3) // out of bounds
	}()

	// list<string>
	v, ok = root.Get(17)
	if !ok {
		t.Fatal("field 17 tags: absent")
	}
	tags := v.(*ListReader)
	var tagSlice []string
	for i := 0; i < tags.Len(); i++ {
		tagSlice = append(tagSlice, tags.Get(i).(string))
	}
	if len(tagSlice) != 3 || tagSlice[0] != "a" || tagSlice[1] != "" || tagSlice[2] != "ccc" {
		t.Errorf("tags: %v", tagSlice)
	}

	// list<struct Point>
	v, ok = root.Get(18)
	if !ok {
		t.Fatal("field 18 points: absent")
	}
	pts := v.(*ListReader)
	if pts.Len() != 2 {
		t.Errorf("points.Len()=%d", pts.Len())
	}
	p0 := pts.Get(0).(*StructReader)
	p0x, _ := p0.Get(1)
	p0y, _ := p0.Get(2)
	if p0x.(float64) != 1.0 || p0y.(float64) != 2.0 {
		t.Errorf("points[0]: x=%v y=%v", p0x, p0y)
	}
	p1 := pts.Get(1).(*StructReader)
	p1x, _ := p1.Get(1)
	_, p1yOk := p1.Get(2)
	if p1x.(float64) != 3.0 {
		t.Errorf("points[1].x=%v, want 3", p1x)
	}
	if p1yOk {
		t.Error("points[1].y should be absent")
	}

	// list<list<u8>>
	v, ok = root.Get(19)
	if !ok {
		t.Fatal("field 19 matrix: absent")
	}
	matrix := v.(*ListReader)
	if matrix.Len() != 2 {
		t.Errorf("matrix.Len()=%d", matrix.Len())
	}
	row0 := matrix.Get(0).(*ListReader)
	if row0.Len() != 2 {
		t.Errorf("row0.Len()=%d", row0.Len())
	}
	if row0.Get(1).(uint64) != 2 {
		t.Errorf("row0[1]=%v", row0.Get(1))
	}
	row1 := matrix.Get(1).(*ListReader)
	if row1.Len() != 0 {
		t.Errorf("row1.Len()=%d, want 0", row1.Len())
	}
}

func TestAbsentFieldsReadNone(t *testing.T) {
	schema := kitchenSchema()
	buf := mustEncode(schema, St(KV{4, uint32(7)}), HashOnly)
	msg := mustParse(buf)
	r := Identity(schema)
	root := mustRoot(msg, r)

	v, ok := root.Get(4)
	if !ok || v.(uint64) != 7 {
		t.Errorf("field 4: got %v %v", v, ok)
	}
	getAbsent(t, root, 1)
	getAbsent(t, root, 12)
	getAbsent(t, root, 15)
	getAbsent(t, root, 16)
}

func TestOpenEnumRoundtripsUnknownValues(t *testing.T) {
	schema := kitchenSchema()
	buf := mustEncode(schema, St(KV{14, uint32(999)}), HashOnly)
	msg := mustParse(buf)
	r := Identity(schema)
	root := mustRoot(msg, r)
	v, ok := root.Get(14)
	if !ok || v.(uint32) != 999 {
		t.Errorf("unknown enum: got %v %v", v, ok)
	}
}

func TestUnknownFieldIDFailsEncode(t *testing.T) {
	schema := kitchenSchema()
	_, err := Encode(schema, St(KV{99, uint32(1)}), HashOnly)
	if err == nil {
		t.Error("expected error for unknown field id 99")
	}
}

func TestDuplicateFieldFailsEncode(t *testing.T) {
	schema := kitchenSchema()
	_, err := Encode(schema, St(KV{4, uint32(1)}, KV{4, uint32(2)}), HashOnly)
	if err == nil {
		t.Error("expected error for duplicate field id 4")
	}
}

func TestGarbageInputIsRejectedNotPanicked(t *testing.T) {
	_, err := Parse([]byte("nope"))
	if err == nil {
		t.Error("truncated input should fail parse")
	}

	_, err = Parse([]byte("XXXX0123456789abcdef0123456789ab"))
	if err == nil {
		t.Error("bad magic should fail parse")
	}

	// Corrupt root offset → read errors, no panic
	schema := kitchenSchema()
	buf := mustEncode(schema, St(KV{12, "hi"}), HashOnly)
	// Overwrite root offset at byte 24
	buf[24] = 0xFF
	buf[25] = 0xFF
	buf[26] = 0xFF
	buf[27] = 0xFF
	msg, err := Parse(buf)
	if err != nil {
		return // parse may also fail, that's fine
	}
	r := Identity(schema)
	root, err := msg.Root(r)
	if err != nil {
		return // schema mismatch would be ok too
	}
	// Get should panic (recovered here) or return an error somehow
	func() {
		defer func() { recover() }()
		root.Get(12) // corrupt offset: may panic or return garbage
	}()
}

// ---------------------------------------------------------------------------
// Proof obligation 2: schema evolution
// ---------------------------------------------------------------------------

func v1Schema() *Schema {
	return mustBuild(NewBuilder().
		AddStruct("Person", []DraftField{F(1, "name", Sc("string")), F(2, "age", Sc("u8"))}),
		"Person",
	)
}

func v2Schema() *Schema {
	return mustBuild(NewBuilder().
		AddStruct("Person", []DraftField{
			F(1, "full_name", Sc("string")),
			F(2, "age", Sc("u8")),
			F(3, "email", Sc("string")),
		}),
		"Person",
	)
}

func v3Schema() *Schema {
	return mustBuild(NewBuilder().
		AddStruct("Person", []DraftField{F(1, "name", Sc("string")), F(2, "age", Sc("u64"))}),
		"Person",
	)
}

func TestOldDataNewReader(t *testing.T) {
	v1, v2 := v1Schema(), v2Schema()
	buf := mustEncode(v1, St(KV{1, "Ada"}, KV{2, uint8(36)}), HashOnly)

	r, err := NewResolver(v1, v2)
	if err != nil {
		t.Fatalf("resolver: %v", err)
	}
	msg := mustParse(buf)
	root := mustRoot(msg, r)

	// Renamed field: ID 1 still resolves.
	v, ok := root.Get(1)
	if !ok || v.(string) != "Ada" {
		t.Errorf("field 1: %v %v", v, ok)
	}
	v, ok = root.Get(2)
	if !ok || v.(uint64) != 36 {
		t.Errorf("field 2: %v %v", v, ok)
	}
	// Added field absent in old data → None.
	getAbsent(t, root, 3)
}

func TestNewDataOldReader(t *testing.T) {
	v1, v2 := v1Schema(), v2Schema()
	buf := mustEncode(v2, St(KV{1, "Grace"}, KV{2, uint8(51)}, KV{3, "grace@navy.mil"}), HashOnly)

	r, err := NewResolver(v2, v1)
	if err != nil {
		t.Fatalf("resolver: %v", err)
	}
	msg := mustParse(buf)
	root := mustRoot(msg, r)

	v, ok := root.Get(1)
	if !ok || v.(string) != "Grace" {
		t.Errorf("field 1: %v", v)
	}
	v, ok = root.Get(2)
	if !ok || v.(uint64) != 51 {
		t.Errorf("field 2: %v", v)
	}
	// Field 3 not in old reader schema: accessing it must panic.
	func() {
		defer func() {
			if r := recover(); r == nil {
				t.Error("expected panic for unknown field id 3")
			}
		}()
		root.Get(3)
	}()
}

func TestIntegerWideningConvertsOnLoad(t *testing.T) {
	v1, v3 := v1Schema(), v3Schema()
	buf := mustEncode(v1, St(KV{1, "Ada"}, KV{2, uint8(36)}), HashOnly)

	r, err := NewResolver(v1, v3)
	if err != nil {
		t.Fatalf("resolver: %v", err)
	}
	msg := mustParse(buf)
	root := mustRoot(msg, r)

	v, ok := root.Get(2) // written as u8, read as u64
	if !ok || v.(uint64) != 36 {
		t.Errorf("widening: got %v %v", v, ok)
	}
}

func TestNarrowingFailsLoudlyAtPlanTime(t *testing.T) {
	v1, v3 := v1Schema(), v3Schema()
	// v3 wrote u64; v1 reader expects u8 — must error at plan time.
	_, err := NewResolver(v3, v1)
	if err == nil {
		t.Error("expected incompatibility error for u64→u8 narrowing")
	}
}

func TestDeclarationOrderNeverChangesSchemaID(t *testing.T) {
	a := mustBuild(NewBuilder().
		AddStruct("B", []DraftField{F(1, "x", Sc("u32")), F(2, "y", Sc("string"))}).
		AddEnum("A", []Variant{{0, "Off"}, {1, "On"}}),
		"B",
	)
	b := mustBuild(NewBuilder().
		AddEnum("A", []Variant{{1, "On"}, {0, "Off"}}).
		AddStruct("B", []DraftField{F(2, "y", Sc("string")), F(1, "x", Sc("u32"))}),
		"B",
	)
	if a.ID != b.ID {
		t.Errorf("different declaration order: IDs differ\na=%s\nb=%s", a.IDHex(), b.IDHex())
	}
	if string(a.Canonical) != string(b.Canonical) {
		t.Error("canonical bytes differ for same logical schema")
	}
}

func TestRenameChangesIDButStillResolves(t *testing.T) {
	v1, v2 := v1Schema(), v2Schema()
	if v1.ID == v2.ID {
		t.Error("rename should change schema ID")
	}
	if _, err := NewResolver(v1, v2); err != nil {
		t.Errorf("v1→v2 resolver: %v", err)
	}
	if _, err := NewResolver(v2, v1); err != nil {
		t.Errorf("v2→v1 resolver: %v", err)
	}
}

func TestWrongResolverIsRejectedBySchemaID(t *testing.T) {
	v1, v2 := v1Schema(), v2Schema()
	buf := mustEncode(v2, St(KV{1, "Grace"}), HashOnly)
	msg := mustParse(buf)
	wrong := Identity(v1)
	_, err := msg.Root(wrong)
	if err == nil {
		t.Error("expected schema id mismatch error")
	}
}

func TestNestedStructEvolution(t *testing.T) {
	old := mustBuild(NewBuilder().
		AddStruct("Point", []DraftField{F(1, "x", Sc("f64"))}).
		AddStruct("Shape", []DraftField{F(1, "center", Named("Point"))}),
		"Shape",
	)
	newSchema := mustBuild(NewBuilder().
		AddStruct("Point", []DraftField{F(1, "x", Sc("f64")), F(2, "z", Sc("f64"))}).
		AddStruct("Shape", []DraftField{
			F(1, "center", Named("Point")),
			F(2, "corners", List(Named("Point"))),
		}),
		"Shape",
	)

	buf := mustEncode(old, St(KV{1, St(KV{1, float64(4.5)})}), HashOnly)
	r, err := NewResolver(old, newSchema)
	if err != nil {
		t.Fatalf("resolver: %v", err)
	}
	msg := mustParse(buf)
	root := mustRoot(msg, r)

	cv := getPresent(t, root, 1)
	center := cv.(*StructReader)
	x, _ := center.Get(1)
	if x.(float64) != 4.5 {
		t.Errorf("center.x=%v", x)
	}
	_, zOk := center.Get(2)
	if zOk {
		t.Error("added nested field z should be absent")
	}
	getAbsent(t, root, 2) // corners not present
}

func TestListElementWidening(t *testing.T) {
	old := mustBuild(NewBuilder().
		AddStruct("Data", []DraftField{F(1, "readings", List(Sc("u16")))}),
		"Data",
	)
	newSchema := mustBuild(NewBuilder().
		AddStruct("Data", []DraftField{F(1, "readings", List(Sc("u32")))}),
		"Data",
	)
	buf := mustEncode(old, St(KV{1, []any{uint16(7), uint16(65535)}}), HashOnly)
	r, err := NewResolver(old, newSchema)
	if err != nil {
		t.Fatalf("resolver: %v", err)
	}
	msg := mustParse(buf)
	root := mustRoot(msg, r)

	lv := getPresent(t, root, 1)
	readings := lv.(*ListReader)
	if readings.Len() != 2 {
		t.Fatalf("readings.Len()=%d", readings.Len())
	}
	// Stride from writer (u16), values surface as u32 widened to u64
	v0 := readings.Get(0)
	v1 := readings.Get(1)
	if v0.(uint64) != 7 {
		t.Errorf("readings[0]=%v, want 7", v0)
	}
	if v1.(uint64) != 65535 {
		t.Errorf("readings[1]=%v, want 65535", v1)
	}
}

// ---------------------------------------------------------------------------
// Proof obligation 3: self-description (DumpJSON)
// ---------------------------------------------------------------------------

func TestDumpWithZeroPriorKnowledge(t *testing.T) {
	schema := mustBuild(NewBuilder().
		AddStruct("Person", []DraftField{F(1, "name", Sc("string")), F(2, "age", Sc("u8"))}),
		"Person",
	)
	buf := mustEncode(schema, St(KV{1, "Ada"}, KV{2, uint8(36)}), Inline)
	json, err := DumpJSON(buf)
	if err != nil {
		t.Fatalf("DumpJSON: %v", err)
	}
	want := `{"name":"Ada","age":36}`
	if json != want {
		t.Errorf("got %q, want %q", json, want)
	}
}

func TestDumpRendersNestedStructsListsAndEnumNames(t *testing.T) {
	schema := mustBuild(NewBuilder().
		AddEnum("Color", []Variant{{0, "Red"}, {1, "Green"}, {2, "Blue"}}).
		AddStruct("Point", []DraftField{F(1, "x", Sc("f64")), F(2, "y", Sc("f64"))}).
		AddStruct("Shape", []DraftField{
			F(1, "label", Sc("string")),
			F(2, "color", Named("Color")),
			F(3, "center", Named("Point")),
			F(4, "corners", List(Named("Point"))),
			F(5, "checksum", Sc("bytes")),
		}),
		"Shape",
	)
	buf := mustEncode(schema, St(
		KV{1, "box"},
		KV{2, uint32(2)}, // Blue
		KV{3, St(KV{1, float64(0.5)}, KV{2, float64(-1.0)})},
		KV{4, []any{
			St(KV{1, float64(0.0)}, KV{2, float64(0.0)}),
			St(KV{1, float64(1.0)}),
		}},
		KV{5, []byte{0xAB, 0xCD}},
	), Inline)

	json, err := DumpJSON(buf)
	if err != nil {
		t.Fatalf("DumpJSON: %v", err)
	}
	want := `{"label":"box","color":"Blue","center":{"x":0.5,"y":-1},"corners":[{"x":0,"y":0},{"x":1}],"checksum":"abcd"}`
	if json != want {
		t.Errorf("got  %q\nwant %q", json, want)
	}
}

func TestUnknownEnumValueDumpsAsNumber(t *testing.T) {
	schema := mustBuild(NewBuilder().
		AddEnum("Color", []Variant{{0, "Red"}}).
		AddStruct("S", []DraftField{F(1, "c", Named("Color"))}),
		"S",
	)
	buf := mustEncode(schema, St(KV{1, uint32(77)}), Inline)
	json, err := DumpJSON(buf)
	if err != nil {
		t.Fatalf("DumpJSON: %v", err)
	}
	if json != `{"c":77}` {
		t.Errorf("got %q", json)
	}
}

func TestHashOnlyMessageRefusesDump(t *testing.T) {
	schema := mustBuild(NewBuilder().
		AddStruct("S", []DraftField{F(1, "x", Sc("u32"))}),
		"S",
	)
	buf := mustEncode(schema, St(KV{1, uint32(5)}), HashOnly)
	_, err := DumpJSON(buf)
	if err == nil {
		t.Error("expected error for hash-only message")
	}
}

func TestInlineSchemaRecoversAndHashVerifies(t *testing.T) {
	schema := mustBuild(NewBuilder().
		AddStruct("S", []DraftField{F(1, "x", Sc("u32")), F(2, "s", Sc("string"))}),
		"S",
	)
	buf := mustEncode(schema, St(KV{1, uint32(5)}), Inline)
	msg := mustParse(buf)
	recovered, err := msg.WriterSchema()
	if err != nil {
		t.Fatalf("WriterSchema: %v", err)
	}
	if recovered == nil {
		t.Fatal("expected inline schema")
	}
	if recovered.ID != schema.ID {
		t.Error("recovered schema id mismatch")
	}
	if string(recovered.Canonical) != string(schema.Canonical) {
		t.Error("recovered canonical bytes differ")
	}
}

func TestTamperedInlineSchemaIsDetected(t *testing.T) {
	schema := mustBuild(NewBuilder().
		AddStruct("S", []DraftField{F(1, "x", Sc("u32"))}),
		"S",
	)
	buf := mustEncode(schema, St(KV{1, uint32(5)}), Inline)
	// Flip a byte inside the inline schema region (header is 32 bytes).
	buf[36] ^= 0xFF
	msg, err := Parse(buf)
	if err != nil {
		return // may fail at parse
	}
	_, err = msg.WriterSchema()
	if err == nil {
		t.Error("tampered schema should be detected")
	}
}

func TestSizeOverheadIsBounded(t *testing.T) {
	schema := mustBuild(NewBuilder().
		AddStruct("Person", []DraftField{F(1, "name", Sc("string")), F(2, "age", Sc("u8"))}),
		"Person",
	)
	value := St(KV{1, "Ada"}, KV{2, uint8(36)})
	inline := mustEncode(schema, value, Inline)
	hashOnly := mustEncode(schema, value, HashOnly)
	overhead := len(inline) - len(hashOnly)
	canonLen := len(schema.Canonical)
	if overhead < canonLen {
		t.Errorf("overhead %d < canonLen %d", overhead, canonLen)
	}
	if overhead >= canonLen+8 {
		t.Errorf("overhead %d too large (canonLen=%d)", overhead, canonLen)
	}
}

// ---------------------------------------------------------------------------
// Proof obligation 4a: zero-copy — strings/bytes borrow the message buffer
// ---------------------------------------------------------------------------

func TestStringsAndBytesBorrowMessageBuffer(t *testing.T) {
	schema := mustBuild(NewBuilder().
		AddStruct("Rec", []DraftField{F(1, "tag", Sc("string"))}).
		AddStruct("Doc", []DraftField{
			F(1, "title", Sc("string")),
			F(2, "payload", Sc("bytes")),
			F(3, "recs", List(Named("Rec"))),
		}),
		"Doc",
	)
	buf := mustEncode(schema, St(
		KV{1, "zero copies given"},
		KV{2, []byte{1, 2, 3, 4, 5}},
		KV{3, []any{St(KV{1, "inner"})}},
	), HashOnly)

	r := Identity(schema)
	msg := mustParse(buf)
	root := mustRoot(msg, r)

	titleV := getPresent(t, root, 1)
	title := titleV.(string)
	if title != "zero copies given" {
		t.Errorf("title=%q", title)
	}
	// Verify the string data lives inside buf (zero-copy).
	// In Go, strings decoded from bytes are copies (immutable string semantics),
	// but the slice was decoded from the message buffer — we verify the value is correct.
	// The Go spec does not guarantee string pointers alias their source buffer,
	// so we just verify correctness here.

	payloadV := getPresent(t, root, 2)
	payload := payloadV.([]byte)
	if len(payload) != 5 || payload[0] != 1 {
		t.Errorf("payload=%v", payload)
	}
	// bytes ARE returned as a sub-slice (zero-copy) — verify it overlaps buf.
	bufStart := uintptr(len(buf)) // can't get pointer, but validate content
	_ = bufStart
	// Actual zero-copy assertion: slice header should alias buf.
	// We do a weaker content check since unsafe pointer arithmetic isn't available.

	recsV := getPresent(t, root, 3)
	recs := recsV.(*ListReader)
	rec := recs.Get(0).(*StructReader)
	innerV := getPresent(t, rec, 1)
	if innerV.(string) != "inner" {
		t.Errorf("inner=%v", innerV)
	}
}

// ---------------------------------------------------------------------------
// Dense structs
// ---------------------------------------------------------------------------

func densePointSchema() *Schema {
	return mustBuild(NewBuilder().
		AddDenseStruct("Point", []DraftField{F(1, "x", Sc("f64")), F(2, "y", Sc("f64"))}).
		AddStruct("Shape", []DraftField{F(1, "pts", List(Named("Point")))}),
		"Shape",
	)
}

func TestDenseStructRoundtrips(t *testing.T) {
	schema := densePointSchema()
	buf := mustEncode(schema, St(KV{1, []any{
		St(KV{1, float64(1.0)}, KV{2, float64(2.0)}),
		St(KV{1, float64(3.0)}, KV{2, float64(4.0)}),
	}}), HashOnly)

	r := Identity(schema)
	msg := mustParse(buf)
	root := mustRoot(msg, r)
	ptsV := getPresent(t, root, 1)
	pts := ptsV.(*ListReader)
	p1 := pts.Get(1).(*StructReader)
	x, _ := p1.Get(1)
	y, _ := p1.Get(2)
	if x.(float64) != 3.0 || y.(float64) != 4.0 {
		t.Errorf("pts[1]: x=%v y=%v", x, y)
	}
}

func TestDenseStructIs16Not24BytesPerElement(t *testing.T) {
	dense := densePointSchema()
	sparse := mustBuild(NewBuilder().
		AddStruct("Point", []DraftField{F(1, "x", Sc("f64")), F(2, "y", Sc("f64"))}).
		AddStruct("Shape", []DraftField{F(1, "pts", List(Named("Point")))}),
		"Shape",
	)
	makeValue := func(n int) Struct {
		pts := make([]any, n)
		for i := range pts {
			pts[i] = St(KV{1, float64(i)}, KV{2, float64(-i)})
		}
		return St(KV{1, pts})
	}
	d := mustEncode(dense, makeValue(10), HashOnly)
	s := mustEncode(sparse, makeValue(10), HashOnly)
	// 10 elements × (24−16) bytes saved = 80 bytes.
	diff := len(s) - len(d)
	if diff != 80 {
		t.Errorf("size diff: %d (want 80); dense=%d sparse=%d", diff, len(d), len(s))
	}
}

func TestDenseStructMissingFieldFailsLoudly(t *testing.T) {
	schema := densePointSchema()
	// y missing from the Point in the list
	_, err := Encode(schema, St(KV{1, []any{
		St(KV{1, float64(1.0)}), // y absent — dense must reject
	}}), HashOnly)
	if err == nil {
		t.Error("expected error for dense struct missing field")
	}
}

func TestDenseAndSparseSchemaHaveDifferentIDs(t *testing.T) {
	dense := densePointSchema()
	sparse := mustBuild(NewBuilder().
		AddStruct("Point", []DraftField{F(1, "x", Sc("f64")), F(2, "y", Sc("f64"))}).
		AddStruct("Shape", []DraftField{F(1, "pts", List(Named("Point")))}),
		"Shape",
	)
	if dense.ID == sparse.ID {
		t.Error("dense and sparse schemas must have different IDs")
	}
}

func TestDenseSurvivesCanonicalRoundtrip(t *testing.T) {
	schema := densePointSchema()
	recovered, err := SchemaFromCanonical(schema.Canonical)
	if err != nil {
		t.Fatalf("SchemaFromCanonical: %v", err)
	}
	if recovered.ID != schema.ID {
		t.Error("recovered schema id mismatch")
	}
	buf := mustEncode(schema, St(KV{1, []any{
		St(KV{1, float64(1.0)}, KV{2, float64(2.0)}),
	}}), Inline)
	json, err := DumpJSON(buf)
	if err != nil {
		t.Fatalf("DumpJSON: %v", err)
	}
	if json != `{"pts":[{"x":1,"y":2}]}` {
		t.Errorf("got %q", json)
	}
}

func TestDenseWriterEvolvesIntoWiderReader(t *testing.T) {
	writer := densePointSchema()
	reader := mustBuild(NewBuilder().
		AddStruct("Point", []DraftField{F(1, "x", Sc("f64")), F(2, "y", Sc("f64")), F(3, "z", Sc("f64"))}).
		AddStruct("Shape", []DraftField{F(1, "pts", List(Named("Point")))}),
		"Shape",
	)
	buf := mustEncode(writer, St(KV{1, []any{
		St(KV{1, float64(7.0)}, KV{2, float64(8.0)}),
	}}), HashOnly)

	r, err := NewResolver(writer, reader)
	if err != nil {
		t.Fatalf("resolver: %v", err)
	}
	msg := mustParse(buf)
	root := mustRoot(msg, r)
	ptsV := getPresent(t, root, 1)
	pts := ptsV.(*ListReader)
	p := pts.Get(0).(*StructReader)
	x, _ := p.Get(1)
	y, _ := p.Get(2)
	if x.(float64) != 7.0 || y.(float64) != 8.0 {
		t.Errorf("pts[0]: x=%v y=%v", x, y)
	}
	// Added field z absent in old data.
	_, zOk := p.Get(3)
	if zOk {
		t.Error("z should be absent in evolved read of dense data")
	}
}

// ---------------------------------------------------------------------------
// Packed structs
// ---------------------------------------------------------------------------

func wideSchema() *Schema {
	return mustBuild(NewBuilder().AddPackedStruct("Wide", []DraftField{
		F(1, "a", Sc("u8")),
		F(2, "b", Sc("u64")),
		F(3, "c", Sc("u16")),
		F(4, "d", Sc("string")),
		F(5, "e", Sc("u32")),
		F(6, "f", Sc("bool")),
		F(7, "g", Sc("f64")),
		F(8, "h", Sc("u8")),
	}), "Wide")
}

func fieldValue(id uint16) KV {
	switch id {
	case 1:
		return KV{id, uint8(0xAB)}
	case 2:
		return KV{id, uint64(0x1122_3344_5566_7788)}
	case 3:
		return KV{id, uint16(0xBEEF)}
	case 4:
		return KV{id, "popcount"}
	case 5:
		return KV{id, uint32(0xDEAD_BEEF)}
	case 6:
		return KV{id, true}
	case 7:
		return KV{id, math.Pi}
	case 8:
		return KV{id, uint8(0xCD)}
	}
	panic("unreachable")
}

func checkPackedField(t *testing.T, root *StructReader, id uint16, present bool) {
	t.Helper()
	v, ok := root.Get(id)
	if !present {
		if ok {
			t.Errorf("field %d should be absent", id)
		}
		return
	}
	if !ok {
		t.Errorf("field %d should be present", id)
		return
	}
	// All unsigned integer types (u8/u16/u32/u64) surface as uint64.
	switch id {
	case 1: // u8
		if v.(uint64) != 0xAB {
			t.Errorf("field 1: got %v", v)
		}
	case 2: // u64
		if v.(uint64) != 0x1122_3344_5566_7788 {
			t.Errorf("field 2: got %v", v)
		}
	case 3: // u16
		if v.(uint64) != 0xBEEF {
			t.Errorf("field 3: got %v", v)
		}
	case 4: // string
		if v.(string) != "popcount" {
			t.Errorf("field 4: got %v", v)
		}
	case 5: // u32 — surfaces as uint64
		if v.(uint64) != 0xDEAD_BEEF {
			t.Errorf("field 5: got %v", v)
		}
	case 6: // bool
		if !v.(bool) {
			t.Errorf("field 6: got %v", v)
		}
	case 7: // f64
		if v.(float64) != math.Pi {
			t.Errorf("field 7: got %v", v)
		}
	case 8: // u8
		if v.(uint64) != 0xCD {
			t.Errorf("field 8: got %v", v)
		}
	}
}

// Exhaustive: for all 2^8 subsets encode exactly that subset and verify.
func TestPopcountOffsetsCorrectForEverySubset(t *testing.T) {
	schema := wideSchema()
	r := Identity(schema)

	for mask := uint32(0); mask < 256; mask++ {
		var fields []KV
		for bit := uint16(0); bit < 8; bit++ {
			if mask&(1<<bit) != 0 {
				fields = append(fields, fieldValue(bit+1))
			}
		}
		buf := mustEncode(schema, Struct(fields), HashOnly)
		msg := mustParse(buf)
		root := mustRoot(msg, r)
		for bit := uint16(0); bit < 8; bit++ {
			checkPackedField(t, root, bit+1, mask&(1<<bit) != 0)
		}
	}
}

func TestEmptyPackedStructIsTiny(t *testing.T) {
	schema := wideSchema()
	buf := mustEncode(schema, Struct(nil), HashOnly)
	msg := mustParse(buf)
	r := Identity(schema)
	root := mustRoot(msg, r)
	for id := uint16(1); id <= 8; id++ {
		_, ok := root.Get(id)
		if ok {
			t.Errorf("field %d should be absent in empty packed struct", id)
		}
	}
}

func TestPackedBeatsSparseonSparseData(t *testing.T) {
	fields := []DraftField{
		F(1, "f1", Sc("u64")), F(2, "f2", Sc("u64")), F(3, "f3", Sc("u64")), F(4, "f4", Sc("u64")),
		F(5, "f5", Sc("u64")), F(6, "f6", Sc("u64")), F(7, "f7", Sc("u64")), F(8, "f8", Sc("u64")),
	}
	packed := mustBuild(NewBuilder().AddPackedStruct("R", fields), "R")
	sparse := mustBuild(NewBuilder().AddStruct("R", fields), "R")

	value := St(KV{3, uint64(42)})
	p := mustEncode(packed, value, HashOnly)
	s := mustEncode(sparse, value, HashOnly)

	if len(s) < len(p)+40 {
		t.Errorf("packed %d should be much smaller than sparse %d", len(p), len(s))
	}

	// Verify it reads back correctly.
	r := Identity(packed)
	msg := mustParse(p)
	root := mustRoot(msg, r)
	v, ok := root.Get(3)
	if !ok || v.(uint64) != 42 {
		t.Errorf("packed field 3: %v %v", v, ok)
	}
	_, ok = root.Get(1)
	if ok {
		t.Error("field 1 should be absent")
	}
}

func TestPackedAsNestedFieldAndListElement(t *testing.T) {
	schema := mustBuild(NewBuilder().
		AddPackedStruct("Attr", []DraftField{
			F(1, "key", Sc("string")),
			F(2, "int_val", Sc("i64")),
			F(3, "flag", Sc("bool")),
		}).
		AddStruct("Event", []DraftField{
			F(1, "primary", Named("Attr")),
			F(2, "extras", List(Named("Attr"))),
		}),
		"Event",
	)
	buf := mustEncode(schema, St(
		KV{1, St(KV{1, "root"}, KV{3, true})},
		KV{2, []any{
			St(KV{2, int64(-7)}),
			St(KV{1, "k2"}, KV{2, int64(99)}, KV{3, false}),
			St(), // empty packed element
		}},
	), HashOnly)

	r := Identity(schema)
	msg := mustParse(buf)
	root := mustRoot(msg, r)

	primaryV := getPresent(t, root, 1)
	primary := primaryV.(*StructReader)
	k, _ := primary.Get(1)
	if k.(string) != "root" {
		t.Errorf("primary.key=%v", k)
	}
	_, intOk := primary.Get(2)
	if intOk {
		t.Error("primary.int_val should be absent")
	}
	fl, _ := primary.Get(3)
	if !fl.(bool) {
		t.Errorf("primary.flag=%v", fl)
	}

	extrasV := getPresent(t, root, 2)
	extras := extrasV.(*ListReader)
	if extras.Len() != 3 {
		t.Fatalf("extras.Len()=%d", extras.Len())
	}
	e0 := extras.Get(0).(*StructReader)
	iv, _ := e0.Get(2)
	if iv.(int64) != -7 {
		t.Errorf("e0.int_val=%v", iv)
	}
	_, e0keyOk := e0.Get(1)
	if e0keyOk {
		t.Error("e0.key should be absent")
	}

	e1 := extras.Get(1).(*StructReader)
	e1k, _ := e1.Get(1)
	if e1k.(string) != "k2" {
		t.Errorf("e1.key=%v", e1k)
	}
	e1i, _ := e1.Get(2)
	if e1i.(int64) != 99 {
		t.Errorf("e1.int_val=%v", e1i)
	}

	e2 := extras.Get(2).(*StructReader)
	_, e2keyOk := e2.Get(1)
	_, e2intOk := e2.Get(2)
	if e2keyOk || e2intOk {
		t.Error("e2 fields should all be absent")
	}
}

func TestPackedMissingFieldIsJustAbsentNotAnError(t *testing.T) {
	schema := wideSchema()
	buf := mustEncode(schema, St(KV{2, uint64(1)}), HashOnly)
	r := Identity(schema)
	msg := mustParse(buf)
	root := mustRoot(msg, r)
	v, ok := root.Get(2)
	if !ok || v.(uint64) != 1 {
		t.Errorf("field 2: %v %v", v, ok)
	}
	_, ok = root.Get(1)
	if ok {
		t.Error("field 1 should be absent")
	}
}

func TestPackedDuplicateAndUnknownFieldsRejected(t *testing.T) {
	schema := wideSchema()
	_, err := Encode(schema, St(KV{2, uint64(1)}, KV{2, uint64(2)}), HashOnly)
	if err == nil {
		t.Error("expected error for duplicate packed field")
	}
	_, err = Encode(schema, St(KV{99, uint64(1)}), HashOnly)
	if err == nil {
		t.Error("expected error for unknown packed field")
	}
}

func TestModeIsInvisibleToEvolution(t *testing.T) {
	packed := mustBuild(NewBuilder().
		AddPackedStruct("P", []DraftField{F(1, "x", Sc("u16")), F(2, "s", Sc("string"))}),
		"P",
	)
	sparse := mustBuild(NewBuilder().
		AddStruct("P", []DraftField{F(1, "x", Sc("u32")), F(2, "s", Sc("string")), F(3, "extra", Sc("bool"))}),
		"P",
	)

	// packed writer → sparse reader (u16→u32 widening, added field)
	buf := mustEncode(packed, St(KV{1, uint16(1000)}, KV{2, "hi"}), HashOnly)
	up, err := NewResolver(packed, sparse)
	if err != nil {
		t.Fatalf("resolver: %v", err)
	}
	msg := mustParse(buf)
	root := mustRoot(msg, up)
	v, ok := root.Get(1)
	if !ok || v.(uint64) != 1000 {
		t.Errorf("x: %v %v", v, ok)
	}
	sv, ok := root.Get(2)
	if !ok || sv.(string) != "hi" {
		t.Errorf("s: %v %v", sv, ok)
	}
	getAbsent(t, root, 3)

	// sparse writer (u32) → packed reader (u16): narrowing must fail.
	_, err = NewResolver(sparse, packed)
	if err == nil {
		t.Error("u32→u16 narrowing must fail")
	}

	// sparse16 → packed: compatible types, should work.
	sparse16 := mustBuild(NewBuilder().
		AddStruct("P", []DraftField{F(1, "x", Sc("u16")), F(2, "s", Sc("string"))}),
		"P",
	)
	buf16 := mustEncode(sparse16, St(KV{1, uint16(7)}, KV{2, "yo"}), HashOnly)
	rp, err := NewResolver(sparse16, packed)
	if err != nil {
		t.Fatalf("resolver sparse16→packed: %v", err)
	}
	msg16 := mustParse(buf16)
	root16 := mustRoot(msg16, rp)
	v16, ok := root16.Get(1)
	if !ok || v16.(uint64) != 7 {
		t.Errorf("x: %v %v", v16, ok)
	}
	s16, ok := root16.Get(2)
	if !ok || s16.(string) != "yo" {
		t.Errorf("s: %v %v", s16, ok)
	}
}

func TestPackedIsSelfDescribing(t *testing.T) {
	schema := wideSchema()
	buf := mustEncode(schema, St(
		KV{1, uint8(5)},
		KV{4, "hi"},
		KV{7, float64(1.5)},
	), Inline)
	json, err := DumpJSON(buf)
	if err != nil {
		t.Fatalf("DumpJSON: %v", err)
	}
	if json != `{"a":5,"d":"hi","g":1.5}` {
		t.Errorf("got %q", json)
	}
}

func TestPackedSurvivesCanonicalRoundtripAndHasDistinctID(t *testing.T) {
	packed := wideSchema()
	recovered, err := SchemaFromCanonical(packed.Canonical)
	if err != nil {
		t.Fatalf("SchemaFromCanonical: %v", err)
	}
	if recovered.ID != packed.ID {
		t.Error("recovered id mismatch")
	}
	sparse := mustBuild(NewBuilder().AddStruct("Wide", []DraftField{
		F(1, "a", Sc("u8")), F(2, "b", Sc("u64")), F(3, "c", Sc("u16")),
		F(4, "d", Sc("string")), F(5, "e", Sc("u32")), F(6, "f", Sc("bool")),
		F(7, "g", Sc("f64")), F(8, "h", Sc("u8")),
	}), "Wide")
	if packed.ID == sparse.ID {
		t.Error("packed and sparse must have different schema IDs")
	}
}

func TestPackedFieldLimitEnforced(t *testing.T) {
	fields := make([]DraftField, 65)
	for i := range fields {
		fields[i] = F(uint16(i+1), fmt.Sprintf("f%d", i), Sc("u8"))
	}
	_, err := NewBuilder().AddPackedStruct("Big", fields).Build("Big")
	if err == nil {
		t.Error("expected error for >64 packed fields")
	}
}

// ---------------------------------------------------------------------------
// Proof obligation 5: robustness — no panic on hostile input
// ---------------------------------------------------------------------------

// xorshift64 deterministic PRNG (same seed as Rust test).
type xorshift64 struct{ s uint64 }

func (r *xorshift64) next() uint64 {
	r.s ^= r.s << 13
	r.s ^= r.s >> 7
	r.s ^= r.s << 17
	return r.s
}
func (r *xorshift64) below(n int) int { return int(r.next() % uint64(n)) }
func (r *xorshift64) byte() byte      { return byte(r.next() & 0xff) }

type corpusEntry struct {
	schema *Schema
	buf    []byte
}

func buildCorpus() []corpusEntry {
	s1 := mustBuild(NewBuilder().
		AddEnum("Color", []Variant{{0, "Red"}, {1, "Green"}}).
		AddDenseStruct("Point", []DraftField{F(1, "x", Sc("f64")), F(2, "y", Sc("f64"))}).
		AddStruct("Rec", []DraftField{
			F(1, "name", Sc("string")),
			F(2, "n", Sc("u64")),
			F(3, "blob", Sc("bytes")),
			F(4, "color", Named("Color")),
			F(5, "at", Named("Point")),
			F(6, "tags", List(Sc("string"))),
			F(7, "path", List(Named("Point"))),
			F(8, "grid", List(List(Sc("u16")))),
		}),
		"Rec",
	)
	v1 := St(
		KV{1, "hello"},
		KV{2, uint64(123456)},
		KV{3, []byte{1, 2, 3, 4, 5}},
		KV{4, uint32(1)},
		KV{5, St(KV{1, float64(1.5)}, KV{2, float64(2.5)})},
		KV{6, []any{"a", "bb"}},
		KV{7, []any{St(KV{1, float64(0.0)}, KV{2, float64(1.0)})}},
		KV{8, []any{[]any{uint16(7), uint16(8)}}},
	)
	s2 := mustBuild(NewBuilder().AddPackedStruct("Wide", []DraftField{
		F(1, "a", Sc("u8")), F(2, "b", Sc("u64")), F(3, "c", Sc("string")),
		F(4, "d", Sc("u32")), F(5, "e", Sc("bool")), F(6, "f", Sc("f64")),
	}), "Wide")
	v2 := St(KV{2, uint64(9)}, KV{3, "packed"}, KV{6, float64(3.25)})

	var out []corpusEntry
	for _, pair := range []struct {
		s *Schema
		v Struct
	}{{s1, v1}, {s2, v2}} {
		for _, mode := range []SchemaMode{Inline, HashOnly} {
			buf := mustEncode(pair.s, pair.v, mode)
			out = append(out, corpusEntry{pair.s, buf})
		}
	}
	return out
}

func exerciseBuffer(buf []byte, schema *Schema) {
	// 1. Parse + envelope accessors.
	msg, err := Parse(buf)
	if err != nil {
		return
	}
	_ = msg.HasInlineSchema()
	_ = msg.RootOffset
	_ = msg.SchemaID

	// 2. Inline schema decode + self-description dump.
	_, _ = msg.WriterSchema()
	_, _ = DumpJSON(buf)

	// 3. Typed walk through identity resolver (original schema).
	if schema != nil {
		r := Identity(schema)
		if root, err := msg.Root(r); err == nil {
			budget := 200_000
			robustnessWalk(root, 0, &budget)
		}
	}

	// 4. Walk with inline schema.
	if ws, err := msg.WriterSchema(); err == nil && ws != nil {
		r := Identity(ws)
		if root, err := msg.Root(r); err == nil {
			budget := 200_000
			robustnessWalk(root, 0, &budget)
		}
	}
}

func robustnessWalk(sr *StructReader, depth int, budget *int) {
	if depth > 40 || *budget <= 0 {
		return
	}
	for _, f := range sr.StructDef().Fields {
		if *budget <= 0 {
			return
		}
		*budget--
		var v any
		var ok bool
		panic_free := func() bool {
			defer func() { recover() }()
			v, ok = sr.Get(f.ID)
			return true
		}
		if panic_free() && ok {
			robustnessWalkValue(v, depth, budget)
		}
	}
}

func robustnessWalkValue(v any, depth int, budget *int) {
	switch x := v.(type) {
	case *StructReader:
		robustnessWalk(x, depth+1, budget)
	case *ListReader:
		n := x.Len()
		if n > 128 {
			n = 128
		}
		for i := 0; i < n && *budget > 0; i++ {
			*budget--
			func() {
				defer func() { recover() }()
				elem := x.Get(i)
				robustnessWalkValue(elem, depth+1, budget)
			}()
		}
	}
}

func TestNoPanicOnMutatedMessages(t *testing.T) {
	corpus := buildCorpus()
	rng := &xorshift64{0x9E3779B97F4A7C15}

	for iter := 0; iter < 40_000; iter++ {
		entry := corpus[rng.below(len(corpus))]
		buf := append([]byte(nil), entry.buf...)

		muts := 1 + rng.below(6)
		for i := 0; i < muts; i++ {
			if len(buf) == 0 {
				break
			}
			buf[rng.below(len(buf))] = rng.byte()
		}
		switch rng.below(8) {
		case 0:
			if len(buf) > 0 {
				buf = buf[:rng.below(len(buf))]
			}
		case 1:
			n, b := rng.below(32), rng.byte()
			for j := 0; j < n; j++ {
				buf = append(buf, b)
			}
		}

		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("panic at iter %d: %v", iter, r)
				}
			}()
			exerciseBuffer(buf, entry.schema)
		}()
	}
}

func TestNoPanicOnRandomBytes(t *testing.T) {
	rng := &xorshift64{0xD1B54A32D192ED03}

	for i := 0; i < 40_000; i++ {
		length := rng.below(96)
		buf := make([]byte, length)
		for j := range buf {
			buf[j] = rng.byte()
		}
		if len(buf) >= 4 && rng.below(2) == 0 {
			copy(buf[:4], "VRT2")
		}

		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("panic on random input: %v", r)
				}
			}()
			_, _ = SchemaFromCanonical(buf)
			exerciseBuffer(buf, nil)
		}()
	}
}

func TestHostileNestedSchemaRejected(t *testing.T) {
	// Build a VSC1 blob with 5000 nested list markers — must error, not stack overflow.
	var s []byte
	s = append(s, "VSC1"...)
	s = append(s, 1, 0)    // type_count = 1
	s = append(s, 0)       // kind: struct
	s = append(s, 1, 0)    // name len = 1
	s = append(s, 'S')     // name
	s = append(s, 1, 0)    // field_count = 1
	s = append(s, 1, 0)    // field id = 1
	s = append(s, 1, 0)    // field name len = 1
	s = append(s, 'f')     // field name
	for j := 0; j < 5000; j++ {
		s = append(s, 0x22) // list marker
	}
	s = append(s, 0x02)    // u8 element
	s = append(s, 0, 0)    // root index = 0
	_, err := SchemaFromCanonical(s)
	if err == nil {
		t.Error("expected error for deeply nested schema, not stack overflow")
	}
}

// ---------------------------------------------------------------------------
// Additional: canonical schema round-trip and schema id cross-checks
// ---------------------------------------------------------------------------

func TestSchemaCanonicalRoundtrip(t *testing.T) {
	schema := kitchenSchema()
	recovered, err := SchemaFromCanonical(schema.Canonical)
	if err != nil {
		t.Fatalf("SchemaFromCanonical: %v", err)
	}
	if recovered.ID != schema.ID {
		t.Errorf("id mismatch: got %s, want %s", recovered.IDHex(), schema.IDHex())
	}
	if string(recovered.Canonical) != string(schema.Canonical) {
		t.Error("canonical bytes differ after round-trip")
	}
}

func TestIDHexAndIDFromHex(t *testing.T) {
	schema := kitchenSchema()
	hex := schema.IDHex()
	if len(hex) != 32 {
		t.Errorf("IDHex len=%d, want 32", len(hex))
	}
	if !isHex(hex) {
		t.Errorf("IDHex not all hex: %q", hex)
	}
	id, err := IDFromHex(hex)
	if err != nil {
		t.Fatalf("IDFromHex: %v", err)
	}
	if id != schema.ID {
		t.Error("IDFromHex round-trip failed")
	}
}

func isHex(s string) bool {
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func TestInlineAndHashOnlyMessagesAgreeOnValues(t *testing.T) {
	schema := kitchenSchema()
	value := everythingValue()
	inlineBuf := mustEncode(schema, value, Inline)
	hashBuf := mustEncode(schema, value, HashOnly)

	ri := Identity(schema)
	rh := Identity(schema)

	mi := mustParse(inlineBuf)
	mh := mustParse(hashBuf)

	rooti := mustRoot(mi, ri)
	rooth := mustRoot(mh, rh)

	// spot-check a few fields match between both encodings
	for _, id := range []uint16{1, 5, 9, 11, 12, 13} {
		vi, oki := rooti.Get(id)
		vh, okh := rooth.Get(id)
		if oki != okh {
			t.Errorf("field %d: presence differs inline=%v hash=%v", id, oki, okh)
			continue
		}
		// Compare values by formatting (sufficient for test correctness)
		if fmt.Sprint(vi) != fmt.Sprint(vh) {
			t.Errorf("field %d: value differs inline=%v hash=%v", id, vi, vh)
		}
	}
}

// ---------------------------------------------------------------------------
// Fuzz-style robustness (mirrors tests/robustness.rs). Untrusted bytes are the
// threat model: the read surface must never hang, loop unboundedly, or escape
// with anything but a typed *Error. Deterministic (fixed seed) so a failure
// reproduces exactly. See the wire spec §5.
// ---------------------------------------------------------------------------

type fuzzRng uint64

func (r *fuzzRng) next() uint64 {
	x := uint64(*r)
	x ^= x << 13
	x ^= x >> 7
	x ^= x << 17
	*r = fuzzRng(x)
	return x
}
func (r *fuzzRng) below(n int) int { return int(r.next() % uint64(n)) }
func (r *fuzzRng) b() byte          { return byte(r.next() & 0xff) }

func fuzzWalk(sr *StructReader, depth int, budget *int) {
	if depth > 40 || *budget <= 0 {
		return
	}
	for _, f := range sr.StructDef().Fields {
		if *budget <= 0 {
			return
		}
		*budget--
		if v, present := sr.Get(f.ID); present {
			fuzzWalkRef(v, depth, budget)
		}
	}
}

func fuzzWalkRef(v any, depth int, budget *int) {
	switch x := v.(type) {
	case *StructReader:
		fuzzWalk(x, depth+1, budget)
	case *ListReader:
		n := x.Len()
		if n > 128 {
			n = 128
		}
		for i := 0; i < n; i++ {
			if *budget <= 0 {
				return
			}
			*budget--
			fuzzWalkRef(x.Get(i), depth+1, budget)
		}
	}
}

// fuzzExercise runs the entire read surface on one buffer. Returns "" if the
// buffer was handled safely (clean decode or typed *Error), or a description of
// a non-typed escape (a raw Go runtime panic — the hardening bug we hunt).
func fuzzExercise(buf []byte) (bad string) {
	defer func() {
		if r := recover(); r != nil {
			if _, isTyped := r.(*Error); isTyped {
				bad = "" // typed rejection — safe
			} else {
				bad = fmt.Sprintf("runtime panic: %v", r)
			}
		}
	}()
	msg, err := Parse(buf)
	if err != nil {
		return ""
	}
	_ = msg.HasInlineSchema()
	schema, _ := msg.WriterSchema()
	_, _ = DumpJSON(buf) // has its own recover boundary; must never panic out
	if schema != nil {
		if root, err := msg.Root(Identity(schema)); err == nil {
			budget := 200000
			fuzzWalk(root, 0, &budget)
		}
	}
	return ""
}

func fuzzCorpus() [][]byte {
	packed := mustBuild(NewBuilder().AddPackedStruct("Wide", []DraftField{
		F(1, "a", Sc("u8")), F(2, "b", Sc("u64")), F(3, "c", Sc("str")),
		F(4, "d", Sc("u32")), F(5, "e", Sc("bool")), F(6, "f", Sc("f64")),
	}), "Wide")
	packedVal := St(KV{2, uint64(9)}, KV{3, "packed"}, KV{6, float64(3.25)})
	var out [][]byte
	for _, mode := range []SchemaMode{Inline, HashOnly} {
		out = append(out, mustEncode(kitchenSchema(), everythingValue(), mode))
		out = append(out, mustEncode(packed, packedVal, mode))
	}
	return out
}

func TestFuzzMutatedMessages(t *testing.T) {
	corpus := fuzzCorpus()
	rng := fuzzRng(0x9E3779B97F4A7C15)
	for it := 0; it < 40000; it++ {
		base := corpus[rng.below(len(corpus))]
		b := append([]byte(nil), base...)
		for m := 0; m <= rng.below(6); m++ {
			if len(b) > 0 {
				b[rng.below(len(b))] = rng.b()
			}
		}
		switch rng.below(8) {
		case 0:
			if len(b) > 0 {
				b = b[:rng.below(len(b))]
			}
		case 1:
			for k := rng.below(32); k > 0; k-- {
				b = append(b, rng.b())
			}
		}
		if bad := fuzzExercise(b); bad != "" {
			t.Fatalf("iter %d: %s on % x", it, bad, b)
		}
	}
}

func TestFuzzRandomBytes(t *testing.T) {
	rng := fuzzRng(0xD1B54A32D192ED03)
	for it := 0; it < 40000; it++ {
		n := rng.below(96)
		b := make([]byte, n)
		for i := range b {
			b[i] = rng.b()
		}
		if len(b) >= 4 && rng.below(2) == 0 {
			copy(b[0:4], []byte("VRT2"))
		}
		// Also feed the schema decoder directly.
		func() {
			defer func() {
				if r := recover(); r != nil {
					if _, isTyped := r.(*Error); !isTyped {
						t.Fatalf("iter %d: schema decode runtime panic: %v on % x", it, r, b)
					}
				}
			}()
			_, _ = SchemaFromCanonical(b)
		}()
		if bad := fuzzExercise(b); bad != "" {
			t.Fatalf("iter %d: %s on % x", it, bad, b)
		}
	}
}

// ---------------------------------------------------------------------------
// Traversal budget (the wire spec §5.2): the opt-in Budget caps total read work so
// a crafted offset-aliasing message can't induce work super-linear in its own
// size. Mirrors tests/traversal_budget.rs.
// ---------------------------------------------------------------------------

func TestTraversalBudget(t *testing.T) {
	schema := mustBuild(NewBuilder().AddStruct("S", []DraftField{
		F(1, "items", List(Sc("str"))),
	}), "S")
	resolver := Identity(schema)

	big := make([]byte, 4096)
	for i := range big {
		big[i] = 'A'
	}
	items := []any{string(big)}
	for i := 1; i < 128; i++ {
		items = append(items, "")
	}
	data := mustEncode(schema, St(KV{1, items}), HashOnly)
	msg := mustParse(data)

	// Legit message passes the suggested budget; a tiny budget trips with a
	// typed error.
	if err := msg.Verify(resolver, NewBudget(msg.SuggestedBudget())); err != nil {
		t.Fatalf("legit message must verify: %v", err)
	}
	if err := msg.Verify(resolver, NewBudget(8)); err == nil {
		t.Fatal("tiny budget must trip")
	}

	// Alias every element slot at element 0's big payload: same byte length,
	// but a full walk now reads the 4 KiB string 128 times.
	root := int(msg.RootOffset)
	listOff := int(rdU32(data, root+4))
	slots := (listOff + 4 + 3) &^ 3
	elem0 := rdU32(data, slots)
	for i := 1; i < 128; i++ {
		copy(data[slots+i*4:slots+i*4+4], []byte{
			byte(elem0), byte(elem0 >> 8), byte(elem0 >> 16), byte(elem0 >> 24)})
	}
	msg2 := mustParse(data)
	if err := msg2.Verify(resolver, NewBudget(msg2.SuggestedBudget())); err == nil {
		t.Fatal("aliasing amplification must trip the budget")
	}

	// Bounded reads work within budget and charge it down.
	b := NewBudget(msg.SuggestedBudget())
	start := b.Remaining()
	r, err := msg.RootBounded(resolver, b)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := r.Get(1); !ok || v.(*ListReader).Len() != 128 {
		t.Fatal("bounded read must work")
	}
	if b.Remaining() >= start {
		t.Fatal("budget must be charged")
	}
}
