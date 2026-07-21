// Package veritate is the Go port of the Veritate wire format (see
// the wire specification) — the fifth independent implementation, byte-for-byte
// interoperable with Rust/Python/C++/TypeScript: identical canonical schema
// bytes, identical 128-bit SHA-256 schema ids, and identical message bytes for
// the same value in the same field order.
//
// Standard library only (crypto/sha256, math, math/bits). Reads are zero-copy
// for bytes (returned as a sub-slice view); Go strings are immutable so string
// reads copy, as in most managed languages.
package veritate

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math"
	"math/bits"
	"sort"
	"strconv"
	"unicode/utf8"
)

// Error is returned/panicked for all malformed input and misuse.
type Error struct{ Msg string }

func (e *Error) Error() string { return e.Msg }
func verr(f string, a ...any) *Error { return &Error{Msg: fmt.Sprintf(f, a...)} }

const (
	MessageMagic   = "VRT2"
	SchemaMagic    = "VSC1"
	FlagInline     = 1
	HeaderLen      = 32
	maxTypeDepth   = 64
	maxDumpDepth   = 128
	// maxResolveDepth bounds pair/compat recursion so a hostile schema with a
	// long acyclic chain of distinct structs errors (typed) instead of
	// overflowing the goroutine stack. Mirrors the Rust MAX_RESOLVE_DEPTH.
	maxResolveDepth = 128
)

// Struct storage modes.
type Mode int

const (
	Sparse Mode = iota
	Dense
	Packed
)

// SchemaMode selects inline vs hash-only schema transport.
type SchemaMode int

const (
	Inline SchemaMode = iota
	HashOnly
)

// Type kinds (order mirrors the C++ Type::Kind for shared reasoning).
const (
	kBool = iota
	kU8
	kU16
	kU32
	kU64
	kI8
	kI16
	kI32
	kI64
	kF32
	kF64
	kString
	kBytes
	kStruct
	kEnum
	kList
	kMap
	kUnion
)

// Type is a field or element type.
type Type struct {
	Kind     int
	Index    uint16 // Struct / Enum
	Elem     *Type  // List element, or Map key
	Val      *Type  // Map value
	Variants []Type // Union
}

func scalar(k int) Type     { return Type{Kind: k} }
func structT(i uint16) Type { return Type{Kind: kStruct, Index: i} }
func enumT(i uint16) Type   { return Type{Kind: kEnum, Index: i} }
func listT(e Type) Type     { return Type{Kind: kList, Elem: &e} }
func mapT(k, v Type) Type   { return Type{Kind: kMap, Elem: &k, Val: &v} }
func unionT(vs []Type) Type { return Type{Kind: kUnion, Variants: vs} }
func (t Type) isNum() bool  { return t.Kind >= kU8 && t.Kind <= kF64 }
func (t Type) isHeap() bool {
	return t.Kind == kString || t.Kind == kBytes || t.Kind == kList || t.Kind == kStruct ||
		t.Kind == kMap || t.Kind == kUnion
}

// unionPayloadOffset: u32 tag at 0, then the payload at its natural alignment.
func unionPayloadOffset(variant Type) uint32 {
	_, a := slotSizeAlign(variant)
	return alignUp(4, a)
}

// Legal map key types: ones with a total canonical order.
func (t Type) isValidMapKey() bool {
	return t.Kind == kBool || (t.Kind >= kU8 && t.Kind <= kI64) || t.Kind == kString || t.Kind == kEnum
}

var scalarCode = map[int]byte{
	kBool: 0x01, kU8: 0x02, kU16: 0x03, kU32: 0x04, kU64: 0x05, kI8: 0x06, kI16: 0x07,
	kI32: 0x08, kI64: 0x09, kF32: 0x0A, kF64: 0x0B, kString: 0x10, kBytes: 0x11,
}
var codeScalar = func() map[byte]int {
	m := map[byte]int{}
	for k, v := range scalarCode {
		m[v] = k
	}
	return m
}()

func slotSizeAlign(t Type) (uint32, uint32) {
	switch t.Kind {
	case kBool, kU8, kI8:
		return 1, 1
	case kU16, kI16:
		return 2, 2
	case kU32, kI32, kF32, kEnum:
		return 4, 4
	case kU64, kI64, kF64:
		return 8, 8
	default:
		return 4, 4 // string/bytes/list/struct -> u32 offset slot
	}
}

// ---------------------------------------------------------------------------
// Schema model
// ---------------------------------------------------------------------------

type FieldDef struct {
	ID      uint16
	Name    string
	Ty      Type
	Default any // scalar custom default, or nil
}

// defaultSize is the byte width of a scalar default for `ty`, and whether `ty`
// can carry a default at all.
func defaultSize(ty Type) (int, bool) {
	switch ty.Kind {
	case kBool, kU8, kI8:
		return 1, true
	case kU16, kI16:
		return 2, true
	case kU32, kI32, kF32, kEnum:
		return 4, true
	case kU64, kI64, kF64:
		return 8, true
	default:
		return 0, false
	}
}

// normalizeDefault rewrites a user default to the representation the reader
// returns (unsigned->uint64, signed->int64, enum->uint32), so GetOrDefault and
// dump treat it exactly like a present value.
func normalizeDefault(ty Type, val any) any {
	switch ty.Kind {
	case kBool:
		return val.(bool)
	case kU8, kU16, kU32, kU64:
		return asUint(val)
	case kI8, kI16, kI32, kI64:
		return asInt(val)
	case kF32:
		return float32(asFloat(val))
	case kF64:
		return asFloat(val)
	case kEnum:
		return uint32(asUint(val))
	}
	return val
}

func pushDefault(b *[]byte, ty Type, val any) {
	switch ty.Kind {
	case kBool:
		if val.(bool) {
			pushU(b, 1, 1)
		} else {
			pushU(b, 0, 1)
		}
	case kF32:
		pushU(b, uint64(math.Float32bits(float32(asFloat(val)))), 4)
	case kF64:
		pushU(b, math.Float64bits(asFloat(val)), 8)
	case kEnum:
		pushU(b, asUint(val), 4)
	default:
		size, _ := defaultSize(ty)
		if ty.Kind >= kI8 && ty.Kind <= kI64 {
			pushU(b, uint64(asInt(val)), size)
		} else {
			pushU(b, asUint(val), size)
		}
	}
}

func readDefault(c *cur, ty Type) (any, error) {
	size, ok := defaultSize(ty)
	if !ok {
		return nil, verr("default on a non-scalar field")
	}
	raw, e := c.take(size)
	if e != nil {
		return nil, e
	}
	var u uint64
	for i := 0; i < size; i++ {
		u |= uint64(raw[i]) << (8 * i)
	}
	switch ty.Kind {
	case kBool:
		return u != 0, nil
	case kU8, kU16, kU32, kU64:
		return u, nil
	case kI8:
		return int64(int8(u)), nil
	case kI16:
		return int64(int16(u)), nil
	case kI32:
		return int64(int32(u)), nil
	case kI64:
		return int64(u), nil
	case kF32:
		return math.Float32frombits(uint32(u)), nil
	case kF64:
		return math.Float64frombits(u), nil
	case kEnum:
		return uint32(u), nil
	}
	return nil, verr("bad default")
}
type StructDef struct {
	Name   string
	Fields []FieldDef // sorted by id
	ModeV  Mode
}
type EnumDef struct {
	Name     string
	Variants []Variant // sorted by value
}
type Variant struct {
	Value uint32
	Name  string
}

// TypeDef is a struct or an enum.
type TypeDef struct {
	IsStruct bool
	Struct   StructDef
	Enum     EnumDef
}

func (t TypeDef) name() string {
	if t.IsStruct {
		return t.Struct.Name
	}
	return t.Enum.Name
}

// Layout
type packedField struct {
	size, align uint32
	cls         int
	sameLowMask uint64
}
type Layout struct {
	Packed bool
	// fixed
	bitmapBytes uint32
	slots       []uint32
	size, align uint32
	dense       bool
	// packed
	dataStart  uint32
	pfields    []packedField
	classMasks [4]uint64
}

func alignUp(x, a uint32) uint32 { return (x + a - 1) &^ (a - 1) }

func (l *Layout) fieldOffset(bitmap uint64, pos int) uint32 {
	cs := [4]uint32{8, 4, 2, 1}
	f := l.pfields[pos]
	off := l.dataStart
	for k := 0; k < f.cls; k++ {
		off += uint32(bits.OnesCount64(bitmap&l.classMasks[k])) * cs[k]
	}
	off += uint32(bits.OnesCount64(bitmap&f.sameLowMask)) * f.size
	return off
}
func (l *Layout) blockSize(bitmap uint64) uint32 {
	cs := [4]uint32{8, 4, 2, 1}
	off := l.dataStart
	for k := 0; k < 4; k++ {
		off += uint32(bits.OnesCount64(bitmap&l.classMasks[k])) * cs[k]
	}
	return alignUp(off, l.align)
}

func classIndex(size uint32) int {
	switch size {
	case 8:
		return 0
	case 4:
		return 1
	case 2:
		return 2
	default:
		return 3
	}
}

func computeLayout(fields []FieldDef, mode Mode) *Layout {
	if mode == Packed {
		return computePacked(fields)
	}
	return computeFixed(fields, mode == Dense)
}
// mapEntryLayout is the layout of one map<K,V> entry: a dense 2-field
// {key(0), value(1)} struct, so offsets/stride/align come from K and V alone.
func mapEntryLayout(key, val Type) *Layout {
	return computeFixed([]FieldDef{{ID: 0, Ty: key}, {ID: 1, Ty: val}}, true)
}

func computeFixed(fields []FieldDef, dense bool) *Layout {
	n := len(fields)
	bitmapBytes := uint32(0)
	if !dense {
		bitmapBytes = uint32((n + 7) / 8)
	}
	order := make([]int, n)
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool {
		_, aa := slotSizeAlign(fields[order[a]].Ty)
		_, ba := slotSizeAlign(fields[order[b]].Ty)
		if aa != ba {
			return aa > ba
		}
		return fields[order[a]].ID < fields[order[b]].ID
	})
	cursor := bitmapBytes
	maxAlign := uint32(1)
	slots := make([]uint32, n)
	for _, i := range order {
		sz, al := slotSizeAlign(fields[i].Ty)
		if al > maxAlign {
			maxAlign = al
		}
		cursor = alignUp(cursor, al)
		slots[i] = cursor
		cursor += sz
	}
	return &Layout{Packed: false, bitmapBytes: bitmapBytes, slots: slots,
		size: alignUp(cursor, maxAlign), align: maxAlign, dense: dense}
}
func computePacked(fields []FieldDef) *Layout {
	n := len(fields)
	bitmapBytes := uint32((n + 7) / 8)
	var classMasks [4]uint64
	type sa struct{ size, align uint32; cls int }
	saved := make([]sa, n)
	maxAlign := uint32(1)
	for p := 0; p < n; p++ {
		sz, al := slotSizeAlign(fields[p].Ty)
		if al > maxAlign {
			maxAlign = al
		}
		cls := classIndex(sz)
		classMasks[cls] |= uint64(1) << uint(p)
		saved[p] = sa{sz, al, cls}
	}
	align := maxAlign
	dataStart := alignUp(bitmapBytes, align)
	pf := make([]packedField, n)
	for p := 0; p < n; p++ {
		var low uint64
		if p > 0 {
			low = (uint64(1) << uint(p)) - 1
		}
		pf[p] = packedField{saved[p].size, saved[p].align, saved[p].cls, classMasks[saved[p].cls] & low}
	}
	return &Layout{Packed: true, bitmapBytes: bitmapBytes, dataStart: dataStart, align: align,
		pfields: pf, classMasks: classMasks}
}

// Schema is a validated type table with its canonical bytes, id, and layouts.
type Schema struct {
	Types     []TypeDef
	Root      uint16
	Canonical []byte
	ID        [16]byte
	layouts   []*Layout
}

func newSchema(types []TypeDef, root uint16) (*Schema, error) {
	if err := validate(types, root); err != nil {
		return nil, err
	}
	canon := encodeCanonical(types, root)
	sum := sha256.Sum256(canon)
	var id [16]byte
	copy(id[:], sum[:16])
	layouts := make([]*Layout, len(types))
	for i, t := range types {
		if t.IsStruct {
			layouts[i] = computeLayout(t.Struct.Fields, t.Struct.ModeV)
		}
	}
	return &Schema{Types: types, Root: root, Canonical: canon, ID: id, layouts: layouts}, nil
}

func (s *Schema) structDef(i uint16) StructDef { return s.Types[i].Struct }
func (s *Schema) enumDef(i uint16) EnumDef     { return s.Types[i].Enum }
func (s *Schema) layout(i uint16) *Layout      { return s.layouts[i] }

// IDHex renders the 128-bit id as 32 lowercase hex digits.
func (s *Schema) IDHex() string { return hexOf(s.ID[:]) }

func hexOf(b []byte) string {
	const d = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, x := range b {
		out[2*i] = d[x>>4]
		out[2*i+1] = d[x&0xf]
	}
	return string(out)
}

// IDFromHex parses 32 hex digits into a 16-byte id.
func IDFromHex(h string) ([16]byte, error) {
	var id [16]byte
	if len(h) != 32 {
		return id, verr("bad id hex")
	}
	for i := 0; i < 16; i++ {
		v, err := strconv.ParseUint(h[2*i:2*i+2], 16, 8)
		if err != nil {
			return id, verr("bad hex")
		}
		id[i] = byte(v)
	}
	return id, nil
}

// --- canonical encoding ---

func pushU(b *[]byte, v uint64, n int) {
	for i := 0; i < n; i++ {
		*b = append(*b, byte(v>>(8*i)))
	}
}
func encName(b *[]byte, s string) {
	pushU(b, uint64(len(s)), 2)
	*b = append(*b, s...)
}
func encType(b *[]byte, t Type) {
	switch {
	case t.Kind <= kBytes:
		*b = append(*b, scalarCode[t.Kind])
	case t.Kind == kStruct:
		*b = append(*b, 0x20)
		pushU(b, uint64(t.Index), 2)
	case t.Kind == kEnum:
		*b = append(*b, 0x21)
		pushU(b, uint64(t.Index), 2)
	case t.Kind == kList:
		*b = append(*b, 0x22)
		encType(b, *t.Elem)
	case t.Kind == kMap:
		*b = append(*b, 0x23)
		encType(b, *t.Elem)
		encType(b, *t.Val)
	default:
		*b = append(*b, 0x24)
		pushU(b, uint64(len(t.Variants)), 2)
		for _, vt := range t.Variants {
			encType(b, vt)
		}
	}
}
func kindByte(m Mode) byte {
	switch m {
	case Dense:
		return 2
	case Packed:
		return 3
	default:
		return 0
	}
}
func encodeCanonical(types []TypeDef, root uint16) []byte {
	b := []byte(SchemaMagic)
	pushU(&b, uint64(len(types)), 2)
	for _, t := range types {
		if t.IsStruct {
			b = append(b, kindByte(t.Struct.ModeV))
			encName(&b, t.Struct.Name)
			pushU(&b, uint64(len(t.Struct.Fields)), 2)
			for _, f := range t.Struct.Fields {
				pushU(&b, uint64(f.ID), 2)
				encName(&b, f.Name)
				encType(&b, f.Ty)
			}
		} else {
			b = append(b, 1)
			encName(&b, t.Enum.Name)
			pushU(&b, uint64(len(t.Enum.Variants)), 2)
			for _, v := range t.Enum.Variants {
				pushU(&b, uint64(v.Value), 4)
				encName(&b, v.Name)
			}
		}
	}
	pushU(&b, uint64(root), 2)
	// Defaults section — appended only if some field has a default, so a schema
	// without defaults is byte-identical to the pre-defaults format.
	type dflt struct {
		ti, fid uint16
		ty      Type
		val     any
	}
	var defaults []dflt
	for ti, t := range types {
		if t.IsStruct {
			for _, f := range t.Struct.Fields {
				if f.Default != nil {
					defaults = append(defaults, dflt{uint16(ti), f.ID, f.Ty, f.Default})
				}
			}
		}
	}
	if len(defaults) > 0 {
		pushU(&b, uint64(len(defaults)), 2)
		for _, d := range defaults {
			pushU(&b, uint64(d.ti), 2)
			pushU(&b, uint64(d.fid), 2)
			pushDefault(&b, d.ty, d.val)
		}
	}
	return b
}

type cur struct {
	b []byte
	p int
}

func (c *cur) take(n int) ([]byte, error) {
	if c.p+n > len(c.b) {
		return nil, verr("schema truncated")
	}
	s := c.b[c.p : c.p+n]
	c.p += n
	return s, nil
}
func (c *cur) u8() (byte, error)  { s, e := c.take(1); if e != nil { return 0, e }; return s[0], nil }
func (c *cur) u16() (uint16, error) {
	s, e := c.take(2)
	if e != nil {
		return 0, e
	}
	return uint16(s[0]) | uint16(s[1])<<8, nil
}
func (c *cur) u32() (uint32, error) {
	s, e := c.take(4)
	if e != nil {
		return 0, e
	}
	return uint32(s[0]) | uint32(s[1])<<8 | uint32(s[2])<<16 | uint32(s[3])<<24, nil
}
func (c *cur) name() (string, error) {
	n, e := c.u16()
	if e != nil {
		return "", e
	}
	s, e := c.take(int(n))
	if e != nil {
		return "", e
	}
	return string(s), nil
}
func (c *cur) typeExpr(typeCount uint16, depth int) (Type, error) {
	if depth > maxTypeDepth {
		return Type{}, verr("type nesting exceeds limit")
	}
	code, e := c.u8()
	if e != nil {
		return Type{}, e
	}
	if k, ok := codeScalar[code]; ok {
		return scalar(k), nil
	}
	switch code {
	case 0x20:
		i, e := c.u16()
		if e != nil {
			return Type{}, e
		}
		if i >= typeCount {
			return Type{}, verr("struct index out of range")
		}
		return structT(i), nil
	case 0x21:
		i, e := c.u16()
		if e != nil {
			return Type{}, e
		}
		if i >= typeCount {
			return Type{}, verr("enum index out of range")
		}
		return enumT(i), nil
	case 0x22:
		el, e := c.typeExpr(typeCount, depth+1)
		if e != nil {
			return Type{}, e
		}
		return listT(el), nil
	case 0x23:
		key, e := c.typeExpr(typeCount, depth+1)
		if e != nil {
			return Type{}, e
		}
		val, e := c.typeExpr(typeCount, depth+1)
		if e != nil {
			return Type{}, e
		}
		return mapT(key, val), nil
	case 0x24:
		n, e := c.u16()
		if e != nil {
			return Type{}, e
		}
		if n == 0 {
			return Type{}, verr("union has no variants")
		}
		variants := make([]Type, 0, n)
		for i := uint16(0); i < n; i++ {
			vt, e := c.typeExpr(typeCount, depth+1)
			if e != nil {
				return Type{}, e
			}
			variants = append(variants, vt)
		}
		return unionT(variants), nil
	}
	return Type{}, verr("unknown type code %d", code)
}

// SchemaFromCanonical decodes a schema from its canonical bytes.
func SchemaFromCanonical(data []byte) (*Schema, error) {
	c := &cur{b: data}
	magic, e := c.take(4)
	if e != nil || string(magic) != SchemaMagic {
		return nil, verr("bad VSC1 magic")
	}
	typeCount, e := c.u16()
	if e != nil {
		return nil, e
	}
	types := make([]TypeDef, 0, typeCount)
	for t := uint16(0); t < typeCount; t++ {
		kind, e := c.u8()
		if e != nil {
			return nil, e
		}
		name, e := c.name()
		if e != nil {
			return nil, e
		}
		switch kind {
		case 0, 2, 3:
			fc, e := c.u16()
			if e != nil {
				return nil, e
			}
			fields := make([]FieldDef, 0, fc)
			for i := uint16(0); i < fc; i++ {
				id, e := c.u16()
				if e != nil {
					return nil, e
				}
				fname, e := c.name()
				if e != nil {
					return nil, e
				}
				ty, e := c.typeExpr(typeCount, 0)
				if e != nil {
					return nil, e
				}
				fields = append(fields, FieldDef{ID: id, Name: fname, Ty: ty})
			}
			mode := Sparse
			if kind == 2 {
				mode = Dense
			} else if kind == 3 {
				mode = Packed
			}
			types = append(types, TypeDef{IsStruct: true, Struct: StructDef{name, fields, mode}})
		case 1:
			vc, e := c.u16()
			if e != nil {
				return nil, e
			}
			variants := make([]Variant, 0, vc)
			for i := uint16(0); i < vc; i++ {
				v, e := c.u32()
				if e != nil {
					return nil, e
				}
				vn, e := c.name()
				if e != nil {
					return nil, e
				}
				variants = append(variants, Variant{v, vn})
			}
			types = append(types, TypeDef{IsStruct: false, Enum: EnumDef{name, variants}})
		default:
			return nil, verr("unknown type kind %d", kind)
		}
	}
	root, e := c.u16()
	if e != nil {
		return nil, e
	}
	// Optional defaults section.
	if c.p < len(data) {
		count, e := c.u16()
		if e != nil {
			return nil, e
		}
		// The encoder omits the section when there are no defaults, so a
		// present-but-empty section (count 0) is a non-canonical encoding.
		if count == 0 {
			return nil, verr("empty defaults section must be omitted, not encoded as count 0")
		}
		for i := uint16(0); i < count; i++ {
			ti, e := c.u16()
			if e != nil {
				return nil, e
			}
			fid, e := c.u16()
			if e != nil {
				return nil, e
			}
			if int(ti) >= len(types) || !types[ti].IsStruct {
				return nil, verr("default references unknown type")
			}
			var fld *FieldDef
			for j := range types[ti].Struct.Fields {
				if types[ti].Struct.Fields[j].ID == fid {
					fld = &types[ti].Struct.Fields[j]
					break
				}
			}
			if fld == nil {
				return nil, verr("default references unknown field")
			}
			val, e := readDefault(c, fld.Ty)
			if e != nil {
				return nil, e
			}
			fld.Default = val
		}
	}
	if c.p != len(data) {
		return nil, verr("trailing bytes after schema")
	}
	schema, err := newSchema(types, root)
	if err != nil {
		return nil, err
	}
	// Strict canonicity: the decoded schema must re-encode to exactly its input
	// bytes. The structural checks above miss some non-canonical forms (e.g. a
	// bool default byte other than 0/1, or defaults-section entries out of order
	// or duplicated); the byte comparison closes the whole class, keeping one
	// schema id <-> one byte string (matches the Rust engine).
	if !bytes.Equal(schema.Canonical, data) {
		return nil, verr("schema is not in canonical form (re-encoding differs)")
	}
	return schema, nil
}

func validate(types []TypeDef, root uint16) error {
	if len(types) == 0 {
		return verr("schema has no types")
	}
	for i := 1; i < len(types); i++ {
		if types[i-1].name() >= types[i].name() {
			return verr("types not in canonical order")
		}
	}
	var checkRef func(t Type, depth int) error
	checkRef = func(t Type, depth int) error {
		if depth > maxTypeDepth {
			return verr("type nesting exceeds limit")
		}
		switch t.Kind {
		case kStruct:
			if int(t.Index) >= len(types) || !types[t.Index].IsStruct {
				return verr("ref not a struct")
			}
		case kEnum:
			if int(t.Index) >= len(types) || types[t.Index].IsStruct {
				return verr("ref not an enum")
			}
		case kList:
			return checkRef(*t.Elem, depth+1)
		case kMap:
			if !t.Elem.isValidMapKey() {
				return verr("map key type is not a valid key")
			}
			if e := checkRef(*t.Elem, depth+1); e != nil {
				return e
			}
			return checkRef(*t.Val, depth+1)
		case kUnion:
			if len(t.Variants) == 0 {
				return verr("union has no variants")
			}
			for _, vt := range t.Variants {
				if e := checkRef(vt, depth+1); e != nil {
					return e
				}
			}
		}
		return nil
	}
	for _, t := range types {
		if t.IsStruct {
			s := t.Struct
			if s.Name == "" {
				return verr("empty type name")
			}
			if s.ModeV == Packed && len(s.Fields) > 64 {
				return verr("packed limited to 64 fields")
			}
			for i := 1; i < len(s.Fields); i++ {
				if s.Fields[i-1].ID >= s.Fields[i].ID {
					return verr("fields not ascending")
				}
			}
			for _, f := range s.Fields {
				if f.Name == "" {
					return verr("empty field name")
				}
				if err := checkRef(f.Ty, 0); err != nil {
					return err
				}
				if f.Default != nil {
					if _, ok := defaultSize(f.Ty); !ok {
						return verr("a default is only allowed on a scalar field")
					}
				}
			}
		} else {
			for i := 1; i < len(t.Enum.Variants); i++ {
				if t.Enum.Variants[i-1].Value >= t.Enum.Variants[i].Value {
					return verr("variants not ascending")
				}
			}
		}
	}
	if int(root) >= len(types) || !types[root].IsStruct {
		return verr("root must be a struct")
	}
	return nil
}

// ---------------------------------------------------------------------------
// Builder
// ---------------------------------------------------------------------------

// Dt is a draft field type: a scalar name string, Named(...), List(...), or
// Map(...).
type Dt struct {
	scalar   string
	named    string
	elem     *Dt
	val      *Dt  // Map value; elem holds the Map key
	isMap    bool
	variants []Dt // Union
	isUnion  bool
}

func Sc(name string) Dt    { return Dt{scalar: name} }
func Named(name string) Dt { return Dt{named: name} }
func List(e Dt) Dt         { return Dt{elem: &e} }
func Map(k, v Dt) Dt       { return Dt{elem: &k, val: &v, isMap: true} }
func Union(vs []Dt) Dt     { return Dt{variants: vs, isUnion: true} }

// MapEntry is one (key, value) of a map value passed to Encode. Keys and values
// use the same Go types as the equivalent scalar/struct/list values.
type MapEntry struct{ K, V any }

// UnionV is a union value passed to Encode: a variant Tag and its value V.
type UnionV struct {
	Tag uint32
	V   any
}

// DraftField is (id, name, type) for the builder.
type DraftField struct {
	ID   uint16
	Name string
	Ty   Dt
}

func F(id uint16, name string, ty Dt) DraftField { return DraftField{id, name, ty} }

type draft struct {
	name     string
	isStruct bool
	mode     Mode
	fields   []DraftField
	variants []Variant
}

type structDefault struct {
	name string
	fid  uint16
	val  any
}

// Builder accumulates type declarations; order does not affect the schema id.
type Builder struct {
	drafts   []draft
	defaults []structDefault
}

func NewBuilder() *Builder { return &Builder{} }

// SetDefault gives a scalar field a custom default (surfaced by
// StructReader.GetOrDefault when the field is absent).
func (b *Builder) SetDefault(structName string, fieldID uint16, val any) *Builder {
	b.defaults = append(b.defaults, structDefault{structName, fieldID, val})
	return b
}
func (b *Builder) AddStruct(name string, fs []DraftField) *Builder {
	b.drafts = append(b.drafts, draft{name, true, Sparse, fs, nil})
	return b
}
func (b *Builder) AddDenseStruct(name string, fs []DraftField) *Builder {
	b.drafts = append(b.drafts, draft{name, true, Dense, fs, nil})
	return b
}
func (b *Builder) AddPackedStruct(name string, fs []DraftField) *Builder {
	b.drafts = append(b.drafts, draft{name, true, Packed, fs, nil})
	return b
}
func (b *Builder) AddEnum(name string, vs []Variant) *Builder {
	b.drafts = append(b.drafts, draft{name, false, Sparse, nil, vs})
	return b
}

func (b *Builder) Build(root string) (*Schema, error) {
	ds := append([]draft(nil), b.drafts...)
	sort.SliceStable(ds, func(i, j int) bool { return ds[i].name < ds[j].name })
	for i := 1; i < len(ds); i++ {
		if ds[i-1].name == ds[i].name {
			return nil, verr("duplicate type name %s", ds[i].name)
		}
	}
	indexOf := func(n string) (uint16, error) {
		for i := range ds {
			if ds[i].name == n {
				return uint16(i), nil
			}
		}
		return 0, verr("unknown type %s", n)
	}
	var resolve func(dt Dt) (Type, error)
	resolve = func(dt Dt) (Type, error) {
		if dt.isUnion {
			vs := make([]Type, 0, len(dt.variants))
			for _, v := range dt.variants {
				t, e := resolve(v)
				if e != nil {
					return Type{}, e
				}
				vs = append(vs, t)
			}
			return unionT(vs), nil
		}
		if dt.isMap {
			k, e := resolve(*dt.elem)
			if e != nil {
				return Type{}, e
			}
			v, e := resolve(*dt.val)
			if e != nil {
				return Type{}, e
			}
			return mapT(k, v), nil
		}
		if dt.elem != nil {
			el, e := resolve(*dt.elem)
			if e != nil {
				return Type{}, e
			}
			return listT(el), nil
		}
		if dt.named != "" {
			i, e := indexOf(dt.named)
			if e != nil {
				return Type{}, e
			}
			if ds[i].isStruct {
				return structT(i), nil
			}
			return enumT(i), nil
		}
		s := dt.scalar
		if s == "str" {
			s = "string"
		}
		for k, name := range map[int]string{kBool: "bool", kU8: "u8", kU16: "u16", kU32: "u32",
			kU64: "u64", kI8: "i8", kI16: "i16", kI32: "i32", kI64: "i64", kF32: "f32", kF64: "f64",
			kString: "string", kBytes: "bytes"} {
			if name == s {
				return scalar(k), nil
			}
		}
		return Type{}, verr("unknown scalar %s", s)
	}
	types := make([]TypeDef, 0, len(ds))
	for _, d := range ds {
		if d.isStruct {
			fields := make([]FieldDef, 0, len(d.fields))
			for _, f := range d.fields {
				ty, e := resolve(f.Ty)
				if e != nil {
					return nil, e
				}
				fields = append(fields, FieldDef{ID: f.ID, Name: f.Name, Ty: ty})
			}
			sort.SliceStable(fields, func(i, j int) bool { return fields[i].ID < fields[j].ID })
			for i := 1; i < len(fields); i++ {
				if fields[i-1].ID == fields[i].ID {
					return nil, verr("duplicate field id")
				}
			}
			types = append(types, TypeDef{IsStruct: true, Struct: StructDef{d.name, fields, d.mode}})
		} else {
			vs := append([]Variant(nil), d.variants...)
			sort.SliceStable(vs, func(i, j int) bool { return vs[i].Value < vs[j].Value })
			for i := 1; i < len(vs); i++ {
				if vs[i-1].Value == vs[i].Value {
					return nil, verr("duplicate variant")
				}
			}
			types = append(types, TypeDef{IsStruct: false, Enum: EnumDef{d.name, vs}})
		}
	}
	// Apply custom defaults to their fields.
	for _, d := range b.defaults {
		ti, e := indexOf(d.name)
		if e != nil {
			return nil, e
		}
		if !types[ti].IsStruct {
			return nil, verr("cannot set a default on enum type %s", d.name)
		}
		set := false
		for j := range types[ti].Struct.Fields {
			f := &types[ti].Struct.Fields[j]
			if f.ID == d.fid {
				if _, ok := defaultSize(f.Ty); !ok {
					return nil, verr("a default is only allowed on a scalar field")
				}
				f.Default = normalizeDefault(f.Ty, d.val)
				set = true
				break
			}
		}
		if !set {
			return nil, verr("default references unknown field %d in %s", d.fid, d.name)
		}
	}
	ri, e := indexOf(root)
	if e != nil {
		return nil, e
	}
	return newSchema(types, ri)
}

// ---------------------------------------------------------------------------
// Value (write path)
// ---------------------------------------------------------------------------

// KV is one (field id, value) entry of a struct value.
type KV struct {
	ID uint16
	V  any
}

// Struct is an ordered struct value; iteration order determines heap layout.
type Struct []KV

// St builds a struct value.
func St(kvs ...KV) Struct { return Struct(kvs) }

func asUint(v any) uint64 {
	switch x := v.(type) {
	case uint64:
		return x
	case uint32:
		return uint64(x)
	case uint16:
		return uint64(x)
	case uint8:
		return uint64(x)
	case uint:
		return uint64(x)
	case int:
		return uint64(int64(x))
	case int64:
		return uint64(x)
	case int32:
		return uint64(int64(x))
	case bool:
		if x {
			return 1
		}
		return 0
	default:
		panic(verr("not an integer value"))
	}
}
func asInt(v any) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case int:
		return int64(x)
	case int32:
		return int64(x)
	case uint64:
		return int64(x)
	default:
		return int64(asUint(v))
	}
}
func asFloat(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case float32:
		return float64(x)
	case int:
		return float64(x)
	case int64:
		return float64(x)
	default:
		panic(verr("not a float value"))
	}
}

// ---------------------------------------------------------------------------
// Encoder
// ---------------------------------------------------------------------------

type encoder struct {
	schema *Schema
	buf    []byte
}

func (e *encoder) padTo(a uint32) uint32 {
	t := alignUp(uint32(len(e.buf)), a)
	for uint32(len(e.buf)) < t {
		e.buf = append(e.buf, 0)
	}
	return t
}
func (e *encoder) patchU32(at, v uint32) {
	for i := 0; i < 4; i++ {
		e.buf[at+uint32(i)] = byte(v >> (8 * i))
	}
}

func (e *encoder) writeStruct(ti uint16, value Struct) uint32 {
	sd := e.schema.structDef(ti)
	if sd.ModeV == Packed {
		return e.writePacked(ti, value)
	}
	lay := e.schema.layout(ti)
	base := e.padTo(lay.align)
	e.buf = append(e.buf, make([]byte, lay.size)...)
	e.fillFixed(base, ti, value)
	return base
}
func (e *encoder) fillFixed(base uint32, ti uint16, value Struct) {
	sd := e.schema.structDef(ti)
	lay := e.schema.layout(ti)
	posOf := map[uint16]int{}
	for i, f := range sd.Fields {
		posOf[f.ID] = i
	}
	seen := map[uint16]bool{}
	type job struct {
		slot uint32
		v    any
		ty   Type
	}
	var heap []job
	for _, kv := range value {
		pos, ok := posOf[kv.ID]
		if !ok {
			panic(verr("unknown field id %d", kv.ID))
		}
		if seen[kv.ID] {
			panic(verr("duplicate field id %d", kv.ID))
		}
		seen[kv.ID] = true
		if sd.ModeV != Dense {
			e.buf[base+uint32(pos)/8] |= 1 << (uint(pos) % 8)
		}
		slot := base + lay.slots[pos]
		ty := sd.Fields[pos].Ty
		if ty.isHeap() {
			heap = append(heap, job{slot, kv.V, ty})
		} else {
			e.storeScalar(slot, kv.V, ty)
		}
	}
	if sd.ModeV == Dense && len(seen) != len(sd.Fields) {
		panic(verr("dense struct missing field"))
	}
	for _, j := range heap {
		e.patchU32(j.slot, e.writeHeap(j.v, j.ty))
	}
}
func (e *encoder) writePacked(ti uint16, value Struct) uint32 {
	sd := e.schema.structDef(ti)
	lay := e.schema.layout(ti)
	posOf := map[uint16]int{}
	for i, f := range sd.Fields {
		posOf[f.ID] = i
	}
	var bitmap uint64
	type pr struct {
		pos int
		v   any
		ty  Type
	}
	var present []pr
	for _, kv := range value {
		pos, ok := posOf[kv.ID]
		if !ok {
			panic(verr("unknown field id %d", kv.ID))
		}
		bit := uint64(1) << uint(pos)
		if bitmap&bit != 0 {
			panic(verr("duplicate field id %d", kv.ID))
		}
		bitmap |= bit
		present = append(present, pr{pos, kv.V, sd.Fields[pos].Ty})
	}
	size := lay.blockSize(bitmap)
	base := e.padTo(lay.align)
	e.buf = append(e.buf, make([]byte, size)...)
	for i := uint32(0); i < lay.bitmapBytes; i++ {
		e.buf[base+i] = byte(bitmap >> (8 * i))
	}
	type job struct {
		slot uint32
		v    any
		ty   Type
	}
	var heap []job
	for _, p := range present {
		slot := base + lay.fieldOffset(bitmap, p.pos)
		if p.ty.isHeap() {
			heap = append(heap, job{slot, p.v, p.ty})
		} else {
			e.storeScalar(slot, p.v, p.ty)
		}
	}
	for _, j := range heap {
		e.patchU32(j.slot, e.writeHeap(j.v, j.ty))
	}
	return base
}

func (e *encoder) storeScalar(at uint32, v any, ty Type) {
	put := func(v uint64, n int) {
		for i := 0; i < n; i++ {
			e.buf[at+uint32(i)] = byte(v >> (8 * i))
		}
	}
	switch ty.Kind {
	case kBool:
		if v.(bool) {
			put(1, 1)
		} else {
			put(0, 1)
		}
	case kU8:
		put(asUint(v), 1)
	case kU16:
		put(asUint(v), 2)
	case kU32:
		put(asUint(v), 4)
	case kU64:
		put(asUint(v), 8)
	case kI8:
		put(uint64(asInt(v)), 1)
	case kI16:
		put(uint64(asInt(v)), 2)
	case kI32:
		put(uint64(asInt(v)), 4)
	case kI64:
		put(uint64(asInt(v)), 8)
	case kF32:
		put(uint64(math.Float32bits(float32(asFloat(v)))), 4)
	case kF64:
		put(math.Float64bits(asFloat(v)), 8)
	case kEnum:
		put(asUint(v), 4)
	default:
		panic(verr("not a scalar"))
	}
}
func (e *encoder) pushScalar(v any, ty Type) {
	sz, _ := slotSizeAlign(ty)
	start := uint32(len(e.buf))
	e.buf = append(e.buf, make([]byte, sz)...)
	e.storeScalar(start, v, ty)
}

func (e *encoder) writeHeap(v any, ty Type) uint32 {
	switch ty.Kind {
	case kString:
		return e.writeBlob([]byte(v.(string)))
	case kBytes:
		return e.writeBlob(v.([]byte))
	case kStruct:
		return e.writeStruct(ty.Index, v.(Struct))
	case kList:
		return e.writeList(*ty.Elem, v.([]any))
	case kMap:
		return e.writeMap(*ty.Elem, *ty.Val, v.([]MapEntry))
	case kUnion:
		return e.writeUnion(ty.Variants, v.(UnionV))
	}
	panic(verr("not a heap type"))
}
func (e *encoder) writeBlob(data []byte) uint32 {
	off := e.padTo(4)
	pushU(&e.buf, uint64(len(data)), 4)
	e.buf = append(e.buf, data...)
	return off
}
func (e *encoder) elemInfo(elem Type) (uint32, uint32, int) {
	if elem.Kind == kStruct {
		lay := e.schema.layout(elem.Index)
		if lay.Packed {
			return 4, 4, 1
		}
		return lay.size, lay.align, 2
	}
	if elem.Kind == kList || elem.Kind == kMap || elem.Kind == kUnion || elem.Kind == kString || elem.Kind == kBytes {
		return 4, 4, 1
	}
	sz, al := slotSizeAlign(elem)
	return sz, al, 0
}
func (e *encoder) writeList(elem Type, items []any) uint32 {
	stride, elemAlign, kind := e.elemInfo(elem)
	off := e.padTo(4)
	pushU(&e.buf, uint64(len(items)), 4)
	e.padTo(elemAlign)
	switch kind {
	case 0:
		for _, it := range items {
			e.pushScalar(it, elem)
		}
	case 1:
		slotsBase := uint32(len(e.buf))
		e.buf = append(e.buf, make([]byte, len(items)*4)...)
		for i, it := range items {
			e.patchU32(slotsBase+uint32(i)*4, e.writeHeap(it, elem))
		}
	default:
		base := uint32(len(e.buf))
		e.buf = append(e.buf, make([]byte, stride*uint32(len(items)))...)
		for i, it := range items {
			e.fillFixed(base+uint32(i)*stride, elem.Index, it.(Struct))
		}
	}
	return off
}

// mapKeyLess is the canonical key order: strings by byte value (Go string
// compare == UTF-8 byte order), signed ints by value, everything else
// (bool/unsigned/enum) by unsigned value.
func mapKeyLess(a, b any, keyTy Type) bool {
	switch keyTy.Kind {
	case kString:
		return a.(string) < b.(string)
	case kI8, kI16, kI32, kI64:
		return asInt(a) < asInt(b)
	default:
		return asUint(a) < asUint(b)
	}
}

func (e *encoder) writeMap(keyTy, valTy Type, entries []MapEntry) uint32 {
	lay := mapEntryLayout(keyTy, valTy)
	sorted := append([]MapEntry(nil), entries...)
	sort.SliceStable(sorted, func(i, j int) bool { return mapKeyLess(sorted[i].K, sorted[j].K, keyTy) })
	for i := 1; i < len(sorted); i++ {
		if !mapKeyLess(sorted[i-1].K, sorted[i].K, keyTy) {
			panic(verr("duplicate map key"))
		}
	}
	off := e.padTo(4)
	pushU(&e.buf, uint64(len(sorted)), 4)
	base := e.padTo(lay.align)
	e.buf = append(e.buf, make([]byte, lay.size*uint32(len(sorted)))...)
	type job struct {
		slot uint32
		v    any
		ty   Type
	}
	var heap []job
	for r, ent := range sorted {
		entryBase := base + uint32(r)*lay.size
		pairs := []struct {
			off uint32
			ty  Type
			v   any
		}{
			{lay.slots[0], keyTy, ent.K},
			{lay.slots[1], valTy, ent.V},
		}
		for _, p := range pairs {
			slot := entryBase + p.off
			if p.ty.isHeap() {
				heap = append(heap, job{slot, p.v, p.ty})
			} else {
				e.storeScalar(slot, p.v, p.ty)
			}
		}
	}
	for _, j := range heap {
		e.patchU32(j.slot, e.writeHeap(j.v, j.ty))
	}
	return off
}

func (e *encoder) writeUnion(variants []Type, uv UnionV) uint32 {
	if int(uv.Tag) >= len(variants) {
		panic(verr("union tag %d out of range", uv.Tag))
	}
	vty := variants[uv.Tag]
	pslot, palign := slotSizeAlign(vty)
	payloadOff := alignUp(4, palign)
	blockAlign := palign
	if blockAlign < 4 {
		blockAlign = 4
	}
	blockSize := alignUp(payloadOff+pslot, blockAlign)
	base := e.padTo(blockAlign)
	e.buf = append(e.buf, make([]byte, blockSize)...)
	e.patchU32(base, uv.Tag)
	slot := base + payloadOff
	if vty.isHeap() {
		e.patchU32(slot, e.writeHeap(uv.V, vty))
	} else {
		e.storeScalar(slot, uv.V, vty)
	}
	return base
}

// Encode serializes a struct value against a schema.
func Encode(schema *Schema, root Struct, mode SchemaMode) (out []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			if ve, ok := r.(*Error); ok {
				err = ve
			} else {
				panic(r)
			}
		}
	}()
	e := &encoder{schema: schema}
	inline := mode == Inline
	e.buf = append(e.buf, MessageMagic...)
	flags := uint64(0)
	if inline {
		flags = FlagInline
	}
	pushU(&e.buf, flags, 2)
	pushU(&e.buf, 0, 2) // reserved
	for i := 0; i < 16; i++ {
		e.buf = append(e.buf, schema.ID[15-i]) // u128 little-endian
	}
	pushU(&e.buf, 0, 4) // root offset placeholder
	canon := []byte(nil)
	if inline {
		canon = schema.Canonical
	}
	pushU(&e.buf, uint64(len(canon)), 4)
	e.buf = append(e.buf, canon...)
	e.padTo(8)
	rootOff := e.writeStruct(schema.Root, root)
	e.patchU32(24, rootOff)
	return e.buf, nil
}

// ---------------------------------------------------------------------------
// Resolver
// ---------------------------------------------------------------------------

type load struct {
	kind      int // 0 bool,1 num,2 enum,3 str,4 bytes,5 struct,6 list,7 map,8 union
	from, to  int
	planIndex int
	elem      *elemPlan
	mp        *mapPlan
	un        *unionPlan
}
type unionPlan struct {
	variants []variantPlan
}
type variantPlan struct {
	load      load
	payloadOff uint32
}
type elemPlan struct {
	load       load
	stride, al uint32
	inline     bool
}
type mapPlan struct {
	key, val       load
	stride, al     uint32
	keyOff, valOff uint32
}

func typeEq(a, b Type) bool {
	if a.Kind != b.Kind {
		return false
	}
	switch a.Kind {
	case kStruct, kEnum:
		return a.Index == b.Index
	case kList:
		return typeEq(*a.Elem, *b.Elem)
	case kMap:
		return typeEq(*a.Elem, *b.Elem) && typeEq(*a.Val, *b.Val)
	case kUnion:
		if len(a.Variants) != len(b.Variants) {
			return false
		}
		for i := range a.Variants {
			if !typeEq(a.Variants[i], b.Variants[i]) {
				return false
			}
		}
		return true
	default:
		return true
	}
}
type fieldSource struct {
	kind          int // 0 absent, 1 slot, 2 packed
	offset, pbyte uint32
	pmask         byte
	wpos          uint32
	ld            load
}
type structPlan struct {
	readerType, writerType uint16
	writerPacked           bool
	fields                 []struct {
		id  uint16
		src fieldSource
	}
}

var widen = map[[2]int]bool{
	{kU8, kU16}: true, {kU8, kU32}: true, {kU8, kU64}: true, {kU16, kU32}: true, {kU16, kU64}: true,
	{kU32, kU64}: true, {kI8, kI16}: true, {kI8, kI32}: true, {kI8, kI64}: true, {kI16, kI32}: true,
	{kI16, kI64}: true, {kI32, kI64}: true, {kF32, kF64}: true,
}

// Resolver holds the per-(writer,reader) access plans.
type Resolver struct {
	writer, reader *Schema
	plans          []structPlan
	rootPlan       int
	memo           map[[2]uint16]int
}

// NewResolver resolves a writer schema against a reader schema.
func NewResolver(writer, reader *Schema) (r *Resolver, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			if ve, ok := rec.(*Error); ok {
				err = ve
			} else {
				panic(rec)
			}
		}
	}()
	r = &Resolver{writer: writer, reader: reader, memo: map[[2]uint16]int{}}
	r.rootPlan = r.pair(writer.Root, reader.Root, 0)
	return r, nil
}

// Identity resolves a schema against itself.
func Identity(s *Schema) *Resolver { r, _ := NewResolver(s, s); return r }

func (r *Resolver) pair(wi, ri uint16, depth uint32) int {
	if depth > maxResolveDepth {
		panic(verr("schema resolution exceeds depth limit"))
	}
	if idx, ok := r.memo[[2]uint16{wi, ri}]; ok {
		return idx
	}
	idx := len(r.plans)
	wsd := r.writer.structDef(wi)
	r.plans = append(r.plans, structPlan{readerType: ri, writerType: wi, writerPacked: wsd.ModeV == Packed})
	r.memo[[2]uint16{wi, ri}] = idx
	rsd := r.reader.structDef(ri)
	wlay := r.writer.layout(wi)
	var fields []struct {
		id  uint16
		src fieldSource
	}
	for _, rf := range rsd.Fields {
		wpos := -1
		for i, wf := range wsd.Fields {
			if wf.ID == rf.ID {
				wpos = i
				break
			}
		}
		var src fieldSource
		if wpos < 0 {
			src = fieldSource{kind: 0}
		} else {
			ld := r.compat(wsd.Fields[wpos].Ty, rf.Ty, rf, depth+1)
			if wsd.ModeV == Packed {
				src = fieldSource{kind: 2, wpos: uint32(wpos), ld: ld}
			} else {
				pb, pm := uint32(0), byte(0)
				if wsd.ModeV != Dense {
					pb, pm = uint32(wpos)/8, 1<<(uint(wpos)%8)
				}
				src = fieldSource{kind: 1, offset: wlay.slots[wpos], pbyte: pb, pmask: pm, ld: ld}
			}
		}
		fields = append(fields, struct {
			id  uint16
			src fieldSource
		}{rf.ID, src})
	}
	r.plans[idx].fields = fields
	return idx
}
func (r *Resolver) compat(w, rt Type, rf FieldDef, depth uint32) load {
	if depth > maxResolveDepth {
		panic(verr("schema resolution exceeds depth limit"))
	}
	if w.isNum() && rt.isNum() {
		if w.Kind == rt.Kind || widen[[2]int{w.Kind, rt.Kind}] {
			return load{kind: 1, from: w.Kind, to: rt.Kind}
		}
		panic(verr("field %s: cannot widen", rf.Name))
	}
	switch {
	case w.Kind == kBool && rt.Kind == kBool:
		return load{kind: 0}
	case w.Kind == kString && rt.Kind == kString:
		return load{kind: 3}
	case w.Kind == kBytes && rt.Kind == kBytes:
		return load{kind: 4}
	case w.Kind == kEnum && rt.Kind == kEnum:
		return load{kind: 2}
	case w.Kind == kStruct && rt.Kind == kStruct:
		return load{kind: 5, planIndex: r.pair(w.Index, rt.Index, depth+1)}
	case w.Kind == kList && rt.Kind == kList:
		inner := r.compat(*w.Elem, *rt.Elem, rf, depth+1)
		stride, al, inl := writerElem(r.writer, *w.Elem)
		return load{kind: 6, elem: &elemPlan{load: inner, stride: stride, al: al, inline: inl}}
	case w.Kind == kMap && rt.Kind == kMap:
		if !typeEq(*w.Elem, *rt.Elem) {
			panic(verr("field %s: map key type changed", rf.Name))
		}
		keyLoad := r.compat(*w.Elem, *rt.Elem, rf, depth+1)
		valLoad := r.compat(*w.Val, *rt.Val, rf, depth+1)
		lay := mapEntryLayout(*w.Elem, *w.Val)
		return load{kind: 7, mp: &mapPlan{key: keyLoad, val: valLoad,
			stride: lay.size, al: lay.align, keyOff: lay.slots[0], valOff: lay.slots[1]}}
	case w.Kind == kUnion && rt.Kind == kUnion:
		if len(w.Variants) != len(rt.Variants) {
			panic(verr("field %s: union variant count changed", rf.Name))
		}
		vps := make([]variantPlan, len(w.Variants))
		for i := range w.Variants {
			vps[i] = variantPlan{load: r.compat(w.Variants[i], rt.Variants[i], rf, depth+1),
				payloadOff: unionPayloadOffset(w.Variants[i])}
		}
		return load{kind: 8, un: &unionPlan{variants: vps}}
	}
	panic(verr("field %s: incompatible types", rf.Name))
}
func writerElem(writer *Schema, elem Type) (uint32, uint32, bool) {
	if elem.Kind == kStruct {
		lay := writer.layout(elem.Index)
		if lay.Packed {
			return 4, 4, false
		}
		return lay.size, lay.align, true
	}
	if elem.Kind == kList || elem.Kind == kString || elem.Kind == kBytes {
		return 4, 4, false
	}
	sz, al := slotSizeAlign(elem)
	return sz, al, false
}

// ---------------------------------------------------------------------------
// Reader (bytes zero-copy)
// ---------------------------------------------------------------------------

func reqBounds(bufLen, off, n int) {
	if off < 0 || off+n > bufLen {
		panic(verr("out of bounds read"))
	}
}

// Budget is a per-read traversal budget (the wire spec §5.2): an opt-in guard
// against amplification-DoS on untrusted messages. Offsets are absolute and
// may alias, so a small hostile message can point many fields at one large
// sub-object; a bounded read charges every byte it touches against the budget
// (aliased re-reads recharge), capping total work. Exhaustion surfaces as a
// typed *Error. Use with Message.RootBounded / Message.Verify; a nil *Budget
// means unbounded (the trusted, zero-cost path).
type Budget struct{ remaining uint64 }

// NewBudget returns a budget allowing `limit` total bytes of buffer access.
func NewBudget(limit uint64) *Budget { return &Budget{remaining: limit} }

// Remaining reports the bytes still allowed.
func (b *Budget) Remaining() uint64 { return b.remaining }

// charge is a no-op on a nil receiver (unbounded read).
func (b *Budget) charge(n uint64) {
	if b == nil {
		return
	}
	if n > b.remaining {
		panic(verr("traversal budget exceeded"))
	}
	b.remaining -= n
}
func rdU32(b []byte, off int) uint32 {
	reqBounds(len(b), off, 4)
	return uint32(b[off]) | uint32(b[off+1])<<8 | uint32(b[off+2])<<16 | uint32(b[off+3])<<24
}
func rdUintN(b []byte, off, n int) uint64 {
	reqBounds(len(b), off, n)
	var v uint64
	for i := 0; i < n; i++ {
		v |= uint64(b[off+i]) << (8 * i)
	}
	return v
}

// StructReader reads a struct block lazily from the message buffer.
type StructReader struct {
	buf      []byte
	base     uint32
	plan     *structPlan
	resolver *Resolver
	budget   *Budget // nil = unbounded; else every touched byte is charged
}

// StructDef returns the reader-schema definition (field names, types).
func (s *StructReader) StructDef() StructDef {
	return s.resolver.reader.structDef(s.plan.readerType)
}

// Get returns (value, present). Absent fields return (nil, false).
func (s *StructReader) Get(id uint16) (any, bool) {
	var src *fieldSource
	for i := range s.plan.fields {
		if s.plan.fields[i].id == id {
			src = &s.plan.fields[i].src
			break
		}
	}
	if src == nil {
		panic(verr("unknown field id %d", id))
	}
	switch src.kind {
	case 0:
		return nil, false
	case 1:
		if src.pmask != 0 {
			s.budget.charge(1)
			reqBounds(len(s.buf), int(s.base+src.pbyte), 1)
			if s.buf[s.base+src.pbyte]&src.pmask == 0 {
				return nil, false
			}
		}
		return loadAt(s.buf, s.resolver, src.ld, int(s.base+src.offset), s.budget), true
	default:
		lay := s.resolver.writer.layout(s.plan.writerType)
		s.budget.charge(uint64(lay.bitmapBytes))
		bmp := rdUintN(s.buf, int(s.base), int(lay.bitmapBytes))
		if bmp&(uint64(1)<<src.wpos) == 0 {
			return nil, false
		}
		return loadAt(s.buf, s.resolver, src.ld, int(s.base)+int(lay.fieldOffset(bmp, int(src.wpos))), s.budget), true
	}
}

// GetOrDefault is like Get, but returns the reader schema's custom default when
// the field is absent. Presence (Get) is unchanged.
func (s *StructReader) GetOrDefault(id uint16) (any, bool) {
	if v, ok := s.Get(id); ok {
		return v, true
	}
	for _, f := range s.StructDef().Fields {
		if f.ID == id && f.Default != nil {
			return f.Default, true
		}
	}
	return nil, false
}

// ToValue materializes all present fields (id order) into a Struct value.
func (s *StructReader) ToValue() Struct {
	var out Struct
	for _, f := range s.StructDef().Fields {
		if v, ok := s.Get(f.ID); ok {
			out = append(out, KV{f.ID, materialize(v)})
		}
	}
	return out
}

// ListReader reads a list lazily.
type ListReader struct {
	buf       []byte
	resolver  *Resolver
	elem      *elemPlan
	elemsBase int
	count     uint32
	budget    *Budget // nil = unbounded
}

// Len is the element count.
func (l *ListReader) Len() int { return int(l.count) }

// Get returns element i.
func (l *ListReader) Get(i int) any {
	if i < 0 || uint32(i) >= l.count {
		panic(verr("list index out of bounds"))
	}
	at := l.elemsBase + i*int(l.elem.stride)
	if l.elem.load.kind == 5 && l.elem.inline {
		return &StructReader{buf: l.buf, base: uint32(at), plan: &l.resolver.plans[l.elem.load.planIndex], resolver: l.resolver, budget: l.budget}
	}
	return loadAt(l.buf, l.resolver, l.elem.load, at, l.budget)
}

// MapReader reads a map lazily; entries are stored sorted by key (canonical
// order), so Get yields them in that order as (key, value).
type MapReader struct {
	buf         []byte
	resolver    *Resolver
	plan        *mapPlan
	entriesBase int
	count       uint32
	budget      *Budget
}

// Len is the entry count.
func (m *MapReader) Len() int { return int(m.count) }

// Get returns the key and value of entry i.
func (m *MapReader) Get(i int) (any, any) {
	if i < 0 || uint32(i) >= m.count {
		panic(verr("map index out of bounds"))
	}
	entry := m.entriesBase + i*int(m.plan.stride)
	key := loadAt(m.buf, m.resolver, m.plan.key, entry+int(m.plan.keyOff), m.budget)
	val := loadAt(m.buf, m.resolver, m.plan.val, entry+int(m.plan.valOff), m.budget)
	return key, val
}

// UnionReader reads a union lazily: a variant Tag and the selected value.
type UnionReader struct {
	buf      []byte
	resolver *Resolver
	plan     *unionPlan
	base     int
	tag      uint32
	budget   *Budget
}

// Tag is the variant index.
func (u *UnionReader) Tag() uint32 { return u.tag }

// Value returns the selected variant's value.
func (u *UnionReader) Value() any {
	if int(u.tag) >= len(u.plan.variants) {
		panic(verr("union tag %d out of range", u.tag))
	}
	vp := u.plan.variants[u.tag]
	return loadAt(u.buf, u.resolver, vp.load, u.base+int(vp.payloadOff), u.budget)
}

// loadAt materializes a value. On a bounded read (budget non-nil) every byte
// touched is charged before/at the read, so aliased offsets recharge on each
// visit and total work is capped (the wire spec §5.2).
func loadAt(buf []byte, r *Resolver, ld load, at int, budget *Budget) any {
	switch ld.kind {
	case 0:
		budget.charge(1)
		reqBounds(len(buf), at, 1)
		return buf[at] != 0
	case 1:
		sz, _ := slotSizeAlign(scalar(ld.from))
		budget.charge(uint64(sz))
		if ld.from == kF32 {
			return math.Float32frombits(uint32(rdUintN(buf, at, 4)))
		}
		if ld.from == kF64 {
			return math.Float64frombits(rdUintN(buf, at, 8))
		}
		raw := rdUintN(buf, at, int(sz))
		if ld.from >= kI8 && ld.from <= kI64 {
			b := uint(sz) * 8
			return int64(raw<<(64-b)) >> (64 - b)
		}
		return raw // uint64
	case 2:
		budget.charge(4)
		return rdU32(buf, at)
	case 3:
		budget.charge(8)
		off := int(rdU32(buf, at))
		n := int(rdU32(buf, off))
		budget.charge(uint64(n))
		reqBounds(len(buf), off+4, n)
		s := buf[off+4 : off+4+n]
		// A string field with invalid UTF-8 is untrusted-input corruption, not
		// a decoder crash — surface it as a typed error (the wire spec §5).
		if !utf8.Valid(s) {
			panic(verr("string field is not valid UTF-8"))
		}
		return string(s)
	case 4:
		budget.charge(8)
		off := int(rdU32(buf, at))
		n := int(rdU32(buf, off))
		budget.charge(uint64(n))
		reqBounds(len(buf), off+4, n)
		return buf[off+4 : off+4+n]
	case 5:
		budget.charge(4)
		off := int(rdU32(buf, at))
		return &StructReader{buf: buf, base: uint32(off), plan: &r.plans[ld.planIndex], resolver: r, budget: budget}
	case 6:
		budget.charge(8)
		off := int(rdU32(buf, at))
		count := rdU32(buf, off)
		elemsBase := int(alignUp(uint32(off+4), ld.elem.al))
		return &ListReader{buf: buf, resolver: r, elem: ld.elem, elemsBase: elemsBase, count: count, budget: budget}
	case 7: // map
		budget.charge(8)
		off := int(rdU32(buf, at))
		count := rdU32(buf, off)
		entriesBase := int(alignUp(uint32(off+4), ld.mp.al))
		return &MapReader{buf: buf, resolver: r, plan: ld.mp, entriesBase: entriesBase, count: count, budget: budget}
	default: // union
		budget.charge(8)
		off := int(rdU32(buf, at))
		tag := rdU32(buf, off)
		return &UnionReader{buf: buf, resolver: r, plan: ld.un, base: off, tag: tag, budget: budget}
	}
}

func materialize(v any) any {
	switch x := v.(type) {
	case *StructReader:
		return x.ToValue()
	case *ListReader:
		out := make([]any, x.Len())
		for i := 0; i < x.Len(); i++ {
			out[i] = materialize(x.Get(i))
		}
		return out
	case *MapReader:
		out := make([]MapEntry, x.Len())
		for i := 0; i < x.Len(); i++ {
			k, v := x.Get(i)
			out[i] = MapEntry{materialize(k), materialize(v)}
		}
		return out
	case *UnionReader:
		return UnionV{Tag: x.Tag(), V: materialize(x.Value())}
	default:
		return v
	}
}

// ---------------------------------------------------------------------------
// Message
// ---------------------------------------------------------------------------

// Message is a parsed envelope over a buffer.
type Message struct {
	Buf         []byte
	Flags       uint16
	SchemaID    [16]byte
	RootOffset  uint32
	schemaRange [2]int
	hasInline   bool
}

// Parse reads the 32-byte envelope.
func Parse(buf []byte) (*Message, error) {
	if len(buf) < HeaderLen {
		return nil, verr("truncated")
	}
	// Magic is "VRT" + version digit (the wire spec §1): a wrong version digit is a
	// distinct, explicit error so a vN message is never misread as vM.
	if string(buf[0:4]) != MessageMagic {
		if string(buf[0:3]) == MessageMagic[0:3] {
			return nil, verr("unsupported wire version: message is v%c, this build is v%c", buf[3], MessageMagic[3])
		}
		return nil, verr("bad magic")
	}
	m := &Message{Buf: buf}
	m.Flags = uint16(buf[4]) | uint16(buf[5])<<8
	// Reject undefined flag bits and a nonzero reserved field (the wire spec §1.3).
	if m.Flags&^FlagInline != 0 {
		return nil, verr("malformed header: unknown flag bit set")
	}
	if uint16(buf[6])|uint16(buf[7])<<8 != 0 {
		return nil, verr("malformed header: reserved field is not zero")
	}
	for i := 0; i < 16; i++ {
		m.SchemaID[i] = buf[8+15-i] // little-endian -> big-endian
	}
	m.RootOffset = rdU32(buf, 24)
	slen := int(rdU32(buf, 28))
	if m.Flags&FlagInline != 0 {
		end := HeaderLen + slen
		if end > len(buf) {
			return nil, verr("truncated inline schema")
		}
		m.schemaRange = [2]int{HeaderLen, end}
		m.hasInline = true
	}
	return m, nil
}

// HasInlineSchema reports whether the message carries its schema.
func (m *Message) HasInlineSchema() bool { return m.hasInline }

// WriterSchema decodes the inline schema and verifies its id.
func (m *Message) WriterSchema() (*Schema, error) {
	if !m.hasInline {
		return nil, nil
	}
	s, err := SchemaFromCanonical(m.Buf[m.schemaRange[0]:m.schemaRange[1]])
	if err != nil {
		return nil, err
	}
	if s.ID != m.SchemaID {
		return nil, verr("inline schema id mismatch")
	}
	return s, nil
}

// Root opens the root struct through a resolver.
func (m *Message) Root(r *Resolver) (*StructReader, error) {
	return m.RootBounded(r, nil)
}

// RootBounded opens the root with a traversal Budget that caps total read
// work — the amplification-DoS guard for untrusted input (the wire spec §5.2).
// A nil budget means unbounded (memory-safe, zero-cost; for trusted data).
func (m *Message) RootBounded(r *Resolver, b *Budget) (*StructReader, error) {
	if r.writer.ID != m.SchemaID {
		return nil, verr("schema id mismatch")
	}
	return &StructReader{buf: m.Buf, base: m.RootOffset, plan: &r.plans[r.rootPlan], resolver: r, budget: b}, nil
}

// SuggestedBudget is a sensible traversal limit for this message:
// max(64 KiB, 64 × message length).
func (m *Message) SuggestedBudget() uint64 {
	n := uint64(len(m.Buf)) * 64
	if n < 64*1024 {
		n = 64 * 1024
	}
	return n
}

const maxVerifyDepth = 128

// Verify walks every reachable field/element once under the budget (and a
// depth limit). If it returns nil, a subsequent single full read of the same
// bytes cannot exceed the budget — check untrusted bytes once, read normally.
func (m *Message) Verify(r *Resolver, b *Budget) (err error) {
	defer func() {
		if rec := recover(); rec != nil {
			if ve, ok := rec.(*Error); ok {
				err = ve
			} else {
				panic(rec)
			}
		}
	}()
	root, err := m.RootBounded(r, b)
	if err != nil {
		return err
	}
	verifyStruct(root, 0)
	return nil
}

func verifyStruct(s *StructReader, depth int) {
	if depth > maxVerifyDepth {
		panic(verr("depth limit exceeded"))
	}
	for _, f := range s.StructDef().Fields {
		if v, ok := s.Get(f.ID); ok {
			verifyRef(v, depth)
		}
	}
}

func verifyRef(v any, depth int) {
	switch x := v.(type) {
	case *StructReader:
		verifyStruct(x, depth+1)
	case *ListReader:
		for i := 0; i < x.Len(); i++ {
			verifyRef(x.Get(i), depth+1)
		}
	case *MapReader:
		for i := 0; i < x.Len(); i++ {
			k, v := x.Get(i)
			verifyRef(k, depth+1)
			verifyRef(v, depth+1)
		}
	case *UnionReader:
		verifyRef(x.Value(), depth+1)
	}
}

// ---------------------------------------------------------------------------
// dump_json
// ---------------------------------------------------------------------------

// DumpJSON renders an inline-schema message as JSON using only its bytes.
func DumpJSON(buf []byte) (out string, err error) {
	defer func() {
		if r := recover(); r != nil {
			if ve, ok := r.(*Error); ok {
				err = ve
			} else {
				panic(r)
			}
		}
	}()
	msg, err := Parse(buf)
	if err != nil {
		return "", err
	}
	schema, err := msg.WriterSchema()
	if err != nil {
		return "", err
	}
	if schema == nil {
		return "", verr("message carries no inline schema")
	}
	// Build the resolver with error propagation: a hostile inline schema (e.g. a
	// deep struct-reference chain) is rejected here as a typed error rather than
	// leaving a partial resolver behind (Identity discards the error).
	res, err := NewResolver(schema, schema)
	if err != nil {
		return "", err
	}
	// The dump walks the entire message, so it is budgeted by default: a
	// crafted offset-aliasing message trips the traversal budget instead of
	// doing work super-linear in the buffer (the wire spec §5.2).
	root, err := msg.RootBounded(res, NewBudget(msg.SuggestedBudget()))
	if err != nil {
		return "", err
	}
	var sb []byte
	dumpStruct(&sb, schema, root, 0)
	return string(sb), nil
}
func jsonStr(out *[]byte, s string) {
	*out = append(*out, '"')
	for _, c := range s {
		switch {
		case c == '"':
			*out = append(*out, '\\', '"')
		case c == '\\':
			*out = append(*out, '\\', '\\')
		case c == '\n':
			*out = append(*out, '\\', 'n')
		case c == '\r':
			*out = append(*out, '\\', 'r')
		case c == '\t':
			*out = append(*out, '\\', 't')
		case c < 0x20:
			*out = append(*out, []byte(fmt.Sprintf("\\u%04x", c))...)
		default:
			*out = append(*out, []byte(string(c))...)
		}
	}
	*out = append(*out, '"')
}
func dumpStruct(out *[]byte, schema *Schema, sr *StructReader, depth int) {
	if depth > maxDumpDepth {
		panic(verr("depth limit exceeded"))
	}
	*out = append(*out, '{')
	first := true
	for _, f := range sr.StructDef().Fields {
		v, ok := sr.GetOrDefault(f.ID)
		if !ok {
			continue
		}
		if !first {
			*out = append(*out, ',')
		}
		first = false
		jsonStr(out, f.Name)
		*out = append(*out, ':')
		dumpValue(out, schema, f.Ty, v, depth)
	}
	*out = append(*out, '}')
}
// mapKeyString renders a map key as a JSON string (JSON object keys are strings).
func mapKeyString(k any) string {
	switch x := k.(type) {
	case string:
		return x
	case bool:
		if x {
			return "true"
		}
		return "false"
	case uint64:
		return strconv.FormatUint(x, 10)
	case int64:
		return strconv.FormatInt(x, 10)
	case uint32: // enum
		return strconv.FormatUint(uint64(x), 10)
	default:
		return fmt.Sprintf("%v", x)
	}
}

func dumpValue(out *[]byte, schema *Schema, ty Type, v any, depth int) {
	if depth > maxDumpDepth {
		panic(verr("depth limit exceeded"))
	}
	switch x := v.(type) {
	case *StructReader:
		dumpStruct(out, schema, x, depth+1)
	case *ListReader:
		*out = append(*out, '[')
		for i := 0; i < x.Len(); i++ {
			if i > 0 {
				*out = append(*out, ',')
			}
			dumpValue(out, schema, *ty.Elem, x.Get(i), depth+1)
		}
		*out = append(*out, ']')
	case *MapReader:
		*out = append(*out, '{')
		for i := 0; i < x.Len(); i++ {
			if i > 0 {
				*out = append(*out, ',')
			}
			k, val := x.Get(i)
			jsonStr(out, mapKeyString(k))
			*out = append(*out, ':')
			dumpValue(out, schema, *ty.Val, val, depth+1)
		}
		*out = append(*out, '}')
	case *UnionReader:
		*out = append(*out, '{')
		jsonStr(out, strconv.FormatUint(uint64(x.Tag()), 10))
		*out = append(*out, ':')
		dumpValue(out, schema, ty.Variants[x.Tag()], x.Value(), depth+1)
		*out = append(*out, '}')
	case bool:
		if x {
			*out = append(*out, "true"...)
		} else {
			*out = append(*out, "false"...)
		}
	case uint64:
		*out = append(*out, strconv.FormatUint(x, 10)...)
	case int64:
		*out = append(*out, strconv.FormatInt(x, 10)...)
	case uint32: // enum value
		if ty.Kind == kEnum {
			name := ""
			for _, vv := range schema.enumDef(ty.Index).Variants {
				if vv.Value == x {
					name = vv.Name
					break
				}
			}
			if name != "" {
				jsonStr(out, name)
			} else {
				*out = append(*out, strconv.FormatUint(uint64(x), 10)...)
			}
		} else {
			*out = append(*out, strconv.FormatUint(uint64(x), 10)...)
		}
	case float32:
		*out = append(*out, strconv.FormatFloat(float64(x), 'g', -1, 64)...)
	case float64:
		*out = append(*out, fmtFloat(x)...)
	case string:
		jsonStr(out, x)
	case []byte:
		*out = append(*out, '"')
		*out = append(*out, []byte(hexOf(x))...)
		*out = append(*out, '"')
	default:
		panic(verr("bad dump value"))
	}
}
func fmtFloat(x float64) string {
	if math.IsNaN(x) || math.IsInf(x, 0) {
		return "null"
	}
	return strconv.FormatFloat(x, 'g', -1, 64)
}
