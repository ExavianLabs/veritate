package veritate

// The `.verit` file (VRTF) — see the File Format Specification.
//
// One self-contained, appendable file holding many messages plus the schemas to
// read them. Three properties fall out of the layout:
//
//   - Self-contained: the schema section carries a schema for every id in the
//     index, so a file plus nothing else is readable.
//   - Crash-safe without a journal: a footer is authoritative only once fully
//     written and CRC-valid, so a crash mid-append leaves the previous footer
//     intact and the file reads exactly as it did before.
//   - Stable identity: every record carries a monotonic uint64 id that survives
//     removal and compaction. A position is not an identity.
//
// Reads are zero-copy: Get returns a sub-slice of the image.

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"os"
	"sort"
)

const (
	FileMagic     = "VRTF"
	FileVersion   = 1
	FileHeaderLen = 32
	// FooterLen is one cache line, with eight reserved bytes so the next footer
	// field does not require a version bump.
	FooterLen = 64
	// IndexEntryLen is id(8) + offset(8) + length(8) + schemaID(16).
	IndexEntryLen = 40
	// FirstRecordID is 1, so 0 is available as "no record".
	FirstRecordID = 1

	BundleMagic     = "VRSB"
	BundleVersion   = 1
	bundleHeaderLen = 12

	fileAlign = 8
)

// crc32file is CRC-32 (IEEE, reflected, poly 0xEDB88320) — the footer's commit
// check. hash/crc32's IEEE table is the same polynomial and convention.
func crc32file(b []byte) uint32 { return crc32.ChecksumIEEE(b) }

func fileAlignUp(x uint64) uint64 { return (x + fileAlign - 1) &^ (fileAlign - 1) }

// Record is one index entry: a record's identity, extent, and schema.
type Record struct {
	// ID is the record's identity. Monotonic, never reused, and preserved
	// across removal and compaction — unlike its position.
	ID       uint64
	Offset   uint64
	Length   uint64
	SchemaID [16]byte
}

// Footer is the authoritative statement of a file's committed state (spec §7).
type Footer struct {
	Generation   uint64
	IndexOffset  uint64
	SchemaOffset uint64
	SchemaLen    uint32
	RecordCount  uint32
	FileLen      uint64
	// NextRecordID is persisted rather than derived: deriving it as max+1 would
	// reissue an id after the highest-id record is removed.
	NextRecordID uint64
}

func encodeFooter(f Footer) []byte {
	b := make([]byte, FooterLen)
	binary.LittleEndian.PutUint64(b[0:], f.Generation)
	binary.LittleEndian.PutUint64(b[8:], f.IndexOffset)
	binary.LittleEndian.PutUint64(b[16:], f.SchemaOffset)
	binary.LittleEndian.PutUint32(b[24:], f.SchemaLen)
	binary.LittleEndian.PutUint32(b[28:], f.RecordCount)
	binary.LittleEndian.PutUint64(b[32:], f.FileLen)
	binary.LittleEndian.PutUint64(b[40:], f.NextRecordID)
	// b[48:56] reserved, stays zero.
	binary.LittleEndian.PutUint32(b[56:], crc32file(b[0:56]))
	copy(b[60:], FileMagic)
	return b
}

// decodeFooterAt accepts a footer candidate at absolute offset `at` only if the
// trailing magic, the CRC, the zero reserved field, and the self-referential
// FileLen == at+FooterLen all agree. That last check pins a footer to its own
// position, so VRTF bytes inside record data cannot be mistaken for one.
func decodeFooterAt(buf []byte, at uint64) (Footer, bool) {
	if at+FooterLen > uint64(len(buf)) {
		return Footer{}, false
	}
	f := buf[at : at+FooterLen]
	if string(f[60:64]) != FileMagic {
		return Footer{}, false
	}
	if binary.LittleEndian.Uint32(f[56:60]) != crc32file(f[0:56]) {
		return Footer{}, false
	}
	if binary.LittleEndian.Uint64(f[48:56]) != 0 {
		return Footer{}, false
	}
	fileLen := binary.LittleEndian.Uint64(f[32:40])
	if fileLen != at+FooterLen {
		return Footer{}, false
	}
	return Footer{
		Generation:   binary.LittleEndian.Uint64(f[0:8]),
		IndexOffset:  binary.LittleEndian.Uint64(f[8:16]),
		SchemaOffset: binary.LittleEndian.Uint64(f[16:24]),
		SchemaLen:    binary.LittleEndian.Uint32(f[24:28]),
		RecordCount:  binary.LittleEndian.Uint32(f[28:32]),
		FileLen:      fileLen,
		NextRecordID: binary.LittleEndian.Uint64(f[40:48]),
	}, true
}

func fileHeader() []byte {
	h := make([]byte, FileHeaderLen)
	copy(h, FileMagic)
	h[4] = FileVersion
	return h
}

// ParseBundle decodes a VRSB schema bundle into a map keyed by schema id. Every
// schema is decoded from its canonical bytes and its id recomputed, so a
// tampered bundle is rejected rather than trusted.
func ParseBundle(data []byte) (map[[16]byte]*Schema, error) {
	if len(data) < bundleHeaderLen {
		return nil, verr("schema bundle truncated")
	}
	if string(data[0:4]) != BundleMagic {
		return nil, verr("bad schema-bundle magic")
	}
	if data[4] != BundleVersion {
		return nil, verr("unsupported schema-bundle version")
	}
	count := int(binary.LittleEndian.Uint32(data[8:12]))
	out := make(map[[16]byte]*Schema, count)
	pos := bundleHeaderLen
	for i := 0; i < count; i++ {
		if pos+4 > len(data) {
			return nil, verr("schema bundle truncated")
		}
		n := int(binary.LittleEndian.Uint32(data[pos : pos+4]))
		pos += 4
		if n < 0 || pos+n > len(data) {
			return nil, verr("schema bundle entry out of bounds")
		}
		s, err := SchemaFromCanonical(data[pos : pos+n])
		if err != nil {
			return nil, err
		}
		out[s.ID] = s
		pos += n
	}
	if pos != len(data) {
		return nil, verr("trailing bytes after schema bundle")
	}
	return out, nil
}

// ToBundle serializes schemas into a VRSB bundle, ordered by id so the bytes
// are deterministic and independent of insertion order.
func ToBundle(schemas map[[16]byte]*Schema) []byte {
	ids := make([][16]byte, 0, len(schemas))
	for id := range schemas {
		ids = append(ids, id)
	}
	// Entries are ordered by id as a u128. Schema.ID is stored big-endian, so
	// that is a plain byte-wise comparison.
	sort.Slice(ids, func(i, j int) bool {
		return bytes.Compare(ids[i][:], ids[j][:]) < 0
	})
	out := make([]byte, 0, 64)
	out = append(out, BundleMagic...)
	out = append(out, BundleVersion, 0, 0, 0)
	var n [4]byte
	binary.LittleEndian.PutUint32(n[:], uint32(len(ids)))
	out = append(out, n[:]...)
	for _, id := range ids {
		c := schemas[id].Canonical
		binary.LittleEndian.PutUint32(n[:], uint32(len(c)))
		out = append(out, n[:]...)
		out = append(out, c...)
	}
	return out
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

// FileView is a read-only, zero-copy view over a .verit file image.
//
// OpenFile validates the header, footer, schema section, and every index entry
// up front, so each later Get is a bounds-free sub-slice.
type FileView struct {
	Buf     []byte
	Footer  Footer
	Schemas map[[16]byte]*Schema
}

// OpenFile validates an image and recovers the newest valid commit.
func OpenFile(buf []byte) (*FileView, error) {
	if err := checkFileHeader(buf); err != nil {
		return nil, err
	}
	if len(buf) < FileHeaderLen+FooterLen {
		return nil, verr("truncated")
	}
	f, err := findFooter(buf)
	if err != nil {
		return nil, err
	}

	// Geometry (spec §6, §7).
	if f.FileLen > uint64(len(buf)) {
		return nil, verr("bad .verit file: footer claims more bytes than the image has")
	}
	if f.SchemaOffset%fileAlign != 0 || f.IndexOffset%fileAlign != 0 {
		return nil, verr("bad .verit file: misaligned schema or index offset")
	}
	if f.SchemaOffset < FileHeaderLen {
		return nil, verr("bad .verit file: schema section overlaps the header")
	}
	schemaEnd := f.SchemaOffset + uint64(f.SchemaLen)
	if schemaEnd < f.SchemaOffset || schemaEnd > f.IndexOffset {
		return nil, verr("bad .verit file: schema section overlaps the index")
	}
	// RecordCount is attacker-controlled: proven by arithmetic before anything
	// is allocated or indexed (spec §10).
	indexBytes := uint64(f.RecordCount) * IndexEntryLen
	indexEnd := f.IndexOffset + indexBytes
	if indexEnd < f.IndexOffset || indexEnd != f.FileLen-FooterLen {
		return nil, verr("bad .verit file: index does not end at the footer")
	}

	schemas, err := ParseBundle(buf[f.SchemaOffset:schemaEnd])
	if err != nil {
		return nil, err
	}
	v := &FileView{Buf: buf, Footer: f, Schemas: schemas}

	// Every entry, once (spec §6).
	var prevID uint64
	for i := 0; i < v.Len(); i++ {
		r := v.Record(i)
		if r.ID == 0 {
			return nil, verr("bad .verit file: record id 0 is reserved")
		}
		if r.ID <= prevID {
			return nil, verr("bad .verit file: record ids are not strictly ascending")
		}
		prevID = r.ID
		if r.Offset%fileAlign != 0 {
			return nil, verr("bad .verit file: misaligned record")
		}
		if r.Offset < FileHeaderLen {
			return nil, verr("bad .verit file: record overlaps the header")
		}
		end := r.Offset + r.Length
		if end < r.Offset || end > f.SchemaOffset {
			return nil, verr("bad .verit file: record outside the record region")
		}
		if _, ok := schemas[r.SchemaID]; !ok {
			return nil, verr("bad .verit file: index references schema %s, which its schema section does not contain", hexOf(r.SchemaID[:]))
		}
	}
	if f.NextRecordID <= prevID {
		return nil, verr("bad .verit file: next_record_id does not exceed every record id")
	}
	return v, nil
}

// OpenFilePath reads and validates a .verit file from disk.
func OpenFilePath(path string) (*FileView, error) {
	buf, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return OpenFile(buf)
}

func checkFileHeader(buf []byte) error {
	if len(buf) < FileHeaderLen {
		return verr("truncated")
	}
	if string(buf[0:4]) != FileMagic {
		if string(buf[0:4]) == "VRTC" {
			return verr("bad .verit file: this is a deprecated .vertc container")
		}
		return verr("bad .verit file: bad magic (not a .verit file)")
	}
	if buf[4] != FileVersion {
		return verr("bad .verit file: unsupported .verit file version")
	}
	if buf[5] != 0 || binary.LittleEndian.Uint16(buf[6:8]) != 0 {
		return verr("bad .verit file: nonzero reserved header field")
	}
	if required := binary.LittleEndian.Uint32(buf[8:12]); required != 0 {
		return verr(".verit file requires feature bits 0x%08x this build does not implement", required)
	}
	// buf[12:16] is optional_features: unknown bits are ignored by design.
	if binary.LittleEndian.Uint64(buf[16:24]) != 0 || binary.LittleEndian.Uint64(buf[24:32]) != 0 {
		return verr("bad .verit file: nonzero reserved header field")
	}
	return nil
}

// findFooter scans back from the end over 8-aligned offsets for the newest
// valid footer. An intact file resolves on the first candidate; one torn
// mid-commit transparently opens at the previous generation (spec §7.2).
func findFooter(buf []byte) (Footer, error) {
	pos := (uint64(len(buf)) - FooterLen) &^ (fileAlign - 1)
	for {
		if f, ok := decodeFooterAt(buf, pos); ok {
			return f, nil
		}
		if pos < FileHeaderLen+fileAlign {
			return Footer{}, verr("no valid footer in .verit file")
		}
		pos -= fileAlign
	}
}

// Len is the live record count.
func (v *FileView) Len() int { return int(v.Footer.RecordCount) }

// Generation is the commit counter this view resolved to. Lower than expected
// after a crash means the torn commit was rolled back.
func (v *FileView) Generation() uint64 { return v.Footer.Generation }

// NextRecordID is the id the next appended record will take.
func (v *FileView) NextRecordID() uint64 { return v.Footer.NextRecordID }

// FileLen is the committed extent; bytes beyond it are uncommitted debris.
func (v *FileView) FileLen() uint64 { return v.Footer.FileLen }

// Record returns index entry i.
func (v *FileView) Record(i int) Record {
	base := v.Footer.IndexOffset + uint64(i)*IndexEntryLen
	var r Record
	r.ID = binary.LittleEndian.Uint64(v.Buf[base:])
	r.Offset = binary.LittleEndian.Uint64(v.Buf[base+8:])
	r.Length = binary.LittleEndian.Uint64(v.Buf[base+16:])
	// The index stores the schema id little-endian, like every other
	// multi-byte integer on the wire; Schema.ID is big-endian in this port,
	// exactly as Parse handles the message header.
	for i := 0; i < 16; i++ {
		r.SchemaID[i] = v.Buf[base+24+15-uint64(i)]
	}
	return r
}

// Records returns every index entry, in order.
func (v *FileView) Records() []Record {
	out := make([]Record, v.Len())
	for i := range out {
		out[i] = v.Record(i)
	}
	return out
}

// Get returns record i's raw message bytes, borrowing the image.
func (v *FileView) Get(i int) ([]byte, error) {
	if i < 0 || i >= v.Len() {
		return nil, verr("list index out of bounds")
	}
	r := v.Record(i)
	return v.Buf[r.Offset : r.Offset+r.Length], nil
}

// SchemaIDOf reads record i's schema id from the index — no record bytes are
// touched, so filtering a large mapped file by type stays in one region.
func (v *FileView) SchemaIDOf(i int) ([16]byte, error) {
	if i < 0 || i >= v.Len() {
		return [16]byte{}, verr("list index out of bounds")
	}
	return v.Record(i).SchemaID, nil
}

// SchemaOf returns record i's writer schema, from the file's own section.
func (v *FileView) SchemaOf(i int) (*Schema, error) {
	id, err := v.SchemaIDOf(i)
	if err != nil {
		return nil, err
	}
	s, ok := v.Schemas[id]
	if !ok {
		return nil, verr("schema %s missing from the file's schema section", hexOf(id[:]))
	}
	return s, nil
}

// MessageAt parses record i, zero-copy over the image.
func (v *FileView) MessageAt(i int) (*Message, error) {
	b, err := v.Get(i)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// FindByID returns the position of the record with this id, or -1.
//
// A binary search: ids ascend with the index (appends are monotonic and neither
// removal nor compaction reorders), and OpenFile proved it.
func (v *FileView) FindByID(id uint64) int {
	lo, hi := 0, v.Len()
	for lo < hi {
		mid := lo + (hi-lo)/2
		midID := v.Record(mid).ID
		switch {
		case midID == id:
			return mid
		case midID < id:
			lo = mid + 1
		default:
			hi = mid
		}
	}
	return -1
}

// RecordsAfter returns every record whose id exceeds id, in order — a tailing
// reader's "everything since my checkpoint". Pass 0 for the whole file.
func (v *FileView) RecordsAfter(id uint64) []Record {
	lo, hi := 0, v.Len()
	for lo < hi {
		mid := lo + (hi-lo)/2
		if v.Record(mid).ID <= id {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	out := make([]Record, 0, v.Len()-lo)
	for i := lo; i < v.Len(); i++ {
		out = append(out, v.Record(i))
	}
	return out
}

// ResolverFor builds a resolver for record i's writer schema into reader.
//
// Builds one on every call. Resolution is a per-schema-pair cost, so use
// Resolvers when looping over a large file.
func (v *FileView) ResolverFor(i int, reader *Schema) (*Resolver, error) {
	w, err := v.SchemaOf(i)
	if err != nil {
		return nil, err
	}
	return NewResolver(w, reader)
}

// Resolvers resolves every schema this file's records use into reader, once
// each. Schemas that do not resolve are simply absent, so a reader can walk a
// mixed-schema file and skip what is not for it.
func (v *FileView) Resolvers(reader *Schema) map[[16]byte]*Resolver {
	out := make(map[[16]byte]*Resolver)
	for _, r := range v.Records() {
		if _, seen := out[r.SchemaID]; seen {
			continue
		}
		if w, ok := v.Schemas[r.SchemaID]; ok {
			if res, err := NewResolver(w, reader); err == nil {
				out[r.SchemaID] = res
			}
		}
	}
	return out
}

// DumpJSONAt renders record i as JSON using only this file's bytes.
func (v *FileView) DumpJSONAt(i int) (out string, err error) {
	defer func() {
		if r := recover(); r != nil {
			if ve, ok := r.(*Error); ok {
				err = ve
			} else {
				panic(r)
			}
		}
	}()
	schema, err := v.SchemaOf(i)
	if err != nil {
		return "", err
	}
	msg, err := v.MessageAt(i)
	if err != nil {
		return "", err
	}
	if msg.SchemaID != schema.ID {
		return "", verr("schema id mismatch")
	}
	res, err := NewResolver(schema, schema)
	if err != nil {
		return "", err
	}
	root, err := msg.RootBounded(res, NewBudget(msg.SuggestedBudget()))
	if err != nil {
		return "", err
	}
	var sb []byte
	dumpStruct(&sb, schema, root, 0)
	return string(sb), nil
}

// ---------------------------------------------------------------------------
// Writing
// ---------------------------------------------------------------------------

// commitTail serializes the schema section, index, and footer for records
// already placed below tailStart. Shared by FileBuilder and FileWriter so the
// in-memory and on-disk writers cannot produce different bytes.
func commitTail(index []Record, schemas map[[16]byte]*Schema, tailStart, generation, nextRecordID uint64) (tail, footer []byte, fileLen uint64, err error) {
	live := make(map[[16]byte]*Schema, len(schemas))
	for _, r := range index {
		s, ok := schemas[r.SchemaID]
		if !ok {
			return nil, nil, 0, verr("schema %s missing for record %d", hexOf(r.SchemaID[:]), r.ID)
		}
		live[r.SchemaID] = s
	}
	section := ToBundle(live)

	schemaOffset := tailStart
	indexOffset := fileAlignUp(schemaOffset + uint64(len(section)))
	fileLen = indexOffset + uint64(len(index))*IndexEntryLen + FooterLen

	tail = make([]byte, 0, fileLen-tailStart)
	tail = append(tail, section...)
	tail = append(tail, make([]byte, indexOffset-schemaOffset-uint64(len(section)))...)
	var e [IndexEntryLen]byte
	for _, r := range index {
		binary.LittleEndian.PutUint64(e[0:], r.ID)
		binary.LittleEndian.PutUint64(e[8:], r.Offset)
		binary.LittleEndian.PutUint64(e[16:], r.Length)
		for i := 0; i < 16; i++ {
			e[24+i] = r.SchemaID[15-i] // big-endian id -> little-endian wire
		}
		tail = append(tail, e[:]...)
	}
	footer = encodeFooter(Footer{
		Generation:   generation,
		IndexOffset:  indexOffset,
		SchemaOffset: schemaOffset,
		SchemaLen:    uint32(len(section)),
		RecordCount:  uint32(len(index)),
		FileLen:      fileLen,
		NextRecordID: nextRecordID,
	})
	return tail, footer, fileLen, nil
}

// FileBuilder builds a complete generation-1 .verit file in memory.
//
// Deterministic: the same records added in the same order always produce the
// same bytes, which is what makes it checkable against the golden corpus
// (spec §11.5).
type FileBuilder struct {
	buf     []byte
	index   []Record
	schemas map[[16]byte]*Schema
	nextID  uint64
}

// NewFileBuilder starts an empty file.
func NewFileBuilder() *FileBuilder {
	return &FileBuilder{
		buf:     fileHeader(),
		schemas: make(map[[16]byte]*Schema),
		nextID:  FirstRecordID,
	}
}

// Append encodes value against schema and appends it, returning its record id.
// Written hash-only — the schema goes to the file's schema section once.
func (b *FileBuilder) Append(schema *Schema, value Struct) (uint64, error) {
	data, err := Encode(schema, value, HashOnly)
	if err != nil {
		return 0, err
	}
	return b.AppendMessage(schema, data)
}

// AppendMessage appends an already-encoded message with its writer schema.
func (b *FileBuilder) AppendMessage(schema *Schema, data []byte) (uint64, error) {
	return b.AppendMessageWithID(schema, data, b.nextID)
}

// AppendMessageWithID appends under an explicit id — the compaction path, where
// ids must be preserved rather than reassigned. Ids must ascend strictly.
func (b *FileBuilder) AppendMessageWithID(schema *Schema, data []byte, id uint64) (uint64, error) {
	if id < b.nextID {
		return 0, verr("record ids must be strictly ascending")
	}
	msg, err := Parse(data)
	if err != nil {
		return 0, err
	}
	if msg.SchemaID != schema.ID {
		return 0, verr("schema id mismatch")
	}
	b.schemas[schema.ID] = schema
	return b.push(data, schema.ID, id), nil
}

// AppendSelfDescribing appends an inline-schema message, lifting its schema out
// of the message itself.
func (b *FileBuilder) AppendSelfDescribing(data []byte) (uint64, error) {
	msg, err := Parse(data)
	if err != nil {
		return 0, err
	}
	schema, err := msg.WriterSchema()
	if err != nil {
		return 0, err
	}
	if schema == nil {
		return 0, verr("message carries no inline schema")
	}
	b.schemas[schema.ID] = schema
	return b.push(data, schema.ID, b.nextID), nil
}

func (b *FileBuilder) push(data []byte, schemaID [16]byte, id uint64) uint64 {
	offset := fileAlignUp(uint64(len(b.buf)))
	b.buf = append(b.buf, make([]byte, offset-uint64(len(b.buf)))...)
	b.buf = append(b.buf, data...)
	b.index = append(b.index, Record{ID: id, Offset: offset, Length: uint64(len(data)), SchemaID: schemaID})
	b.nextID = id + 1
	return id
}

// ReserveNextRecordID ensures the finished file's NextRecordID is at least n —
// how compaction carries the id counter across a rewrite, so a purged record's
// id is never reissued.
func (b *FileBuilder) ReserveNextRecordID(n uint64) *FileBuilder {
	if n > b.nextID {
		b.nextID = n
	}
	return b
}

// Len is the number of records added so far.
func (b *FileBuilder) Len() int { return len(b.index) }

// Finish appends the schema section, index, and generation-1 footer.
func (b *FileBuilder) Finish() ([]byte, error) {
	tailStart := fileAlignUp(uint64(len(b.buf)))
	b.buf = append(b.buf, make([]byte, tailStart-uint64(len(b.buf)))...)
	tail, footer, fileLen, err := commitTail(b.index, b.schemas, tailStart, 1, b.nextID)
	if err != nil {
		return nil, err
	}
	b.buf = append(b.buf, tail...)
	b.buf = append(b.buf, footer...)
	if uint64(len(b.buf)) != fileLen {
		return nil, verr("internal: file length mismatch")
	}
	return b.buf, nil
}

// slot is where a record's bytes are: committed at a known offset, or staged in
// memory awaiting the next commit.
type slot struct {
	id       uint64
	offset   uint64
	length   uint64
	schemaID [16]byte
	staged   int // -1 when committed
}

// FileWriter is a .verit file on disk, mutated by crash-safe append-only
// commits.
//
// Append and the removal methods stage changes; Commit makes them durable and
// atomic. A crash mid-commit rolls the file back to the previous generation, so
// a batch of appends and removals is a transaction.
//
// One writer at a time; concurrent readers need no coordination.
type FileWriter struct {
	Path         string
	generation   uint64
	committedLen uint64
	nextRecordID uint64
	slots        []slot
	staged       [][]byte
	schemas      map[[16]byte]*Schema
}

// CreateFile creates a new file, truncating any existing one, and commits an
// empty generation 1 so the path is immediately a valid .verit file.
func CreateFile(path string) (*FileWriter, error) {
	if err := os.WriteFile(path, fileHeader(), 0o644); err != nil {
		return nil, err
	}
	w := &FileWriter{
		Path:         path,
		committedLen: FileHeaderLen,
		nextRecordID: FirstRecordID,
		schemas:      make(map[[16]byte]*Schema),
	}
	if _, err := w.Commit(); err != nil {
		return nil, err
	}
	return w, nil
}

// OpenFileWriter opens an existing file, recovering the newest valid commit.
// Any uncommitted tail from a crash is left in place until the next commit
// truncates it, so opening never destroys evidence.
func OpenFileWriter(path string) (*FileWriter, error) {
	buf, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	v, err := OpenFile(buf)
	if err != nil {
		return nil, err
	}
	slots := make([]slot, v.Len())
	for i, r := range v.Records() {
		slots[i] = slot{id: r.ID, offset: r.Offset, length: r.Length, schemaID: r.SchemaID, staged: -1}
	}
	schemas := make(map[[16]byte]*Schema, len(v.Schemas))
	for k, s := range v.Schemas {
		schemas[k] = s
	}
	return &FileWriter{
		Path:         path,
		generation:   v.Generation(),
		committedLen: v.FileLen(),
		nextRecordID: v.NextRecordID(),
		slots:        slots,
		schemas:      schemas,
	}, nil
}

// OpenOrCreateFile opens the file if it exists, otherwise creates it.
func OpenOrCreateFile(path string) (*FileWriter, error) {
	if _, err := os.Stat(path); err == nil {
		return OpenFileWriter(path)
	}
	return CreateFile(path)
}

// Append stages a record, returning the id it was assigned. The id is stable
// from this moment — it is what a consumer should checkpoint against.
func (w *FileWriter) Append(schema *Schema, value Struct) (uint64, error) {
	data, err := Encode(schema, value, HashOnly)
	if err != nil {
		return 0, err
	}
	return w.AppendMessage(schema, data)
}

// AppendMessage stages an already-encoded message with its writer schema.
func (w *FileWriter) AppendMessage(schema *Schema, data []byte) (uint64, error) {
	msg, err := Parse(data)
	if err != nil {
		return 0, err
	}
	if msg.SchemaID != schema.ID {
		return 0, verr("schema id mismatch")
	}
	w.schemas[schema.ID] = schema
	return w.stage(data, schema.ID), nil
}

func (w *FileWriter) stage(data []byte, schemaID [16]byte) uint64 {
	id := w.nextRecordID
	w.nextRecordID++
	cp := make([]byte, len(data))
	copy(cp, data)
	w.staged = append(w.staged, cp)
	w.slots = append(w.slots, slot{id: id, schemaID: schemaID, staged: len(w.staged) - 1})
	return id
}

// RemoveID stages the removal of a record by id — the safe removal, since an id
// does not shift when its neighbours go away.
//
// Removal UNLINKS; it does not erase. The bytes stay in the file and remain
// recoverable until Compact rewrites it (spec §8.2).
func (w *FileWriter) RemoveID(id uint64) error {
	for i, s := range w.slots {
		if s.id == id {
			w.slots = append(w.slots[:i], w.slots[i+1:]...)
			return nil
		}
	}
	return verr("list index out of bounds")
}

// RemoveIDs stages removal of every listed id, returning how many were live.
// Unknown ids are ignored, so this is idempotent.
func (w *FileWriter) RemoveIDs(ids []uint64) int {
	doomed := make(map[uint64]bool, len(ids))
	for _, id := range ids {
		doomed[id] = true
	}
	before := len(w.slots)
	kept := w.slots[:0]
	for _, s := range w.slots {
		if !doomed[s.id] {
			kept = append(kept, s)
		}
	}
	w.slots = kept
	return before - len(w.slots)
}

// Retain keeps only records for which keep(id, schemaID) is true.
func (w *FileWriter) Retain(keep func(uint64, [16]byte) bool) int {
	before := len(w.slots)
	kept := w.slots[:0]
	for _, s := range w.slots {
		if keep(s.id, s.schemaID) {
			kept = append(kept, s)
		}
	}
	w.slots = kept
	return before - len(w.slots)
}

// PurgeIDs removes every listed id AND erases it — one commit, then one
// compaction. The call to reach for when the data has to actually go.
func (w *FileWriter) PurgeIDs(ids []uint64) (int, error) {
	removed := w.RemoveIDs(ids)
	if _, err := w.Commit(); err != nil {
		return 0, err
	}
	if err := w.Compact(); err != nil {
		return 0, err
	}
	return removed, nil
}

// Len is the live record count, including staged changes.
func (w *FileWriter) Len() int { return len(w.slots) }

// Generation is the last completed commit's counter.
func (w *FileWriter) Generation() uint64 { return w.generation }

// NextRecordID is the id the next appended record will take.
func (w *FileWriter) NextRecordID() uint64 { return w.nextRecordID }

// IDs lists every live record id, in order.
func (w *FileWriter) IDs() []uint64 {
	out := make([]uint64, len(w.slots))
	for i, s := range w.slots {
		out[i] = s.id
	}
	return out
}

// Commit makes every staged change durable and atomic (spec §7.1).
func (w *FileWriter) Commit() (uint64, error) {
	fh, err := os.OpenFile(w.Path, os.O_RDWR, 0o644)
	if err != nil {
		return 0, err
	}
	defer fh.Close()

	// 1. Discard any uncommitted tail from an earlier crash.
	if err := fh.Truncate(int64(w.committedLen)); err != nil {
		return 0, err
	}
	if _, err := fh.Seek(int64(w.committedLen), 0); err != nil {
		return 0, err
	}

	// 2. Place staged records, 8-aligned, after the last committed byte.
	cursor := w.committedLen
	body := make([]byte, 0, 256)
	index := make([]Record, 0, len(w.slots))
	for _, s := range w.slots {
		if s.staged < 0 {
			index = append(index, Record{ID: s.id, Offset: s.offset, Length: s.length, SchemaID: s.schemaID})
			continue
		}
		data := w.staged[s.staged]
		offset := fileAlignUp(cursor)
		body = append(body, make([]byte, offset-w.committedLen-uint64(len(body)))...)
		body = append(body, data...)
		cursor = offset + uint64(len(data))
		index = append(index, Record{ID: s.id, Offset: offset, Length: uint64(len(data)), SchemaID: s.schemaID})
	}

	// 3-4. Schema section and index, both rewritten in full.
	tailStart := fileAlignUp(cursor)
	body = append(body, make([]byte, tailStart-w.committedLen-uint64(len(body)))...)
	generation := w.generation + 1
	tail, footer, fileLen, err := commitTail(index, w.schemas, tailStart, generation, w.nextRecordID)
	if err != nil {
		return 0, err
	}
	body = append(body, tail...)

	if _, err := fh.Write(body); err != nil {
		return 0, err
	}
	// 5. Everything the footer will point at is durable BEFORE the footer
	//    exists. Skipping this is the one way this design corrupts a file.
	if err := fh.Sync(); err != nil {
		return 0, err
	}
	// 6-7. The footer is the commit point.
	if _, err := fh.Write(footer); err != nil {
		return 0, err
	}
	if err := fh.Sync(); err != nil {
		return 0, err
	}

	w.slots = w.slots[:0]
	for _, r := range index {
		w.slots = append(w.slots, slot{id: r.ID, offset: r.Offset, length: r.Length, schemaID: r.SchemaID, staged: -1})
	}
	w.staged = nil
	w.generation = generation
	w.committedLen = fileLen
	return generation, nil
}

// Compact rewrites the file with only its live records, at generation 1 — the
// only operation that reclaims space, and the only one that ERASES removed
// records (spec §8.3).
//
// Record ids and the id counter are preserved, so a consumer's checkpoint stays
// valid; positions are not. Performed out of place then renamed, so a crash
// during compaction leaves the original intact.
func (w *FileWriter) Compact() error {
	if len(w.staged) > 0 {
		if _, err := w.Commit(); err != nil {
			return err
		}
	}
	buf, err := os.ReadFile(w.Path)
	if err != nil {
		return err
	}
	v, err := OpenFile(buf)
	if err != nil {
		return err
	}

	b := NewFileBuilder()
	for i := 0; i < v.Len(); i++ {
		r := v.Record(i)
		data, err := v.Get(i)
		if err != nil {
			return err
		}
		if _, err := b.AppendMessageWithID(v.Schemas[r.SchemaID], data, r.ID); err != nil {
			return err
		}
	}
	b.ReserveNextRecordID(w.nextRecordID)
	out, err := b.Finish()
	if err != nil {
		return err
	}

	tmp := w.Path + ".compact"
	fh, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := fh.Write(out); err != nil {
		fh.Close()
		return err
	}
	if err := fh.Sync(); err != nil {
		fh.Close()
		return err
	}
	fh.Close()
	if err := os.Rename(tmp, w.Path); err != nil {
		return err
	}

	fresh, err := OpenFileWriter(w.Path)
	if err != nil {
		return err
	}
	*w = *fresh
	return nil
}
