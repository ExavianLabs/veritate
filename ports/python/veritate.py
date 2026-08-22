"""Veritate — pure-Python reference implementation.

A second, independent implementation of the Veritate wire format (see
the wire specification), written from the spec to validate that the format is
unambiguous. It interoperates byte-for-byte with the Rust implementation:
identical canonical schema encodings, identical 128-bit schema ids, and
identical message bytes for the same logical value in the same field order.

Standard library only (``hashlib``, ``struct``). Mirrors the Rust module
layout (schema / layout / encode / message / resolve / dump) in one file.

Values on the write path are plain Python objects, with width taken from the
schema (not the value): a struct is a dict ``{field_id: value}`` (iteration
order is preserved and determines heap-arena order, exactly like the Rust
encoder iterates its input), a list is a Python ``list``, an enum is an
``int``, and scalars/strings/bytes are native types.
"""

import hashlib
import os
import struct

# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class VeritateError(Exception):
    pass


class Budget:
    """Per-read traversal budget (the wire spec 5.2): an opt-in guard against
    amplification-DoS on untrusted messages. Offsets are absolute and may
    alias, so a small hostile message can point many fields at one large
    sub-object; a bounded read charges every byte it touches against this
    budget (aliased re-reads recharge), so total work is capped. Exhaustion
    raises a typed VeritateError, never a crash. Use with
    Message.root_bounded / Message.verify; Message.suggested_budget() is a
    good starting limit. Plain Message.root stays unbounded (memory-safe,
    zero-cost) for trusted data."""

    def __init__(self, limit):
        self.remaining = limit

    def charge(self, n):
        if n > self.remaining:
            raise VeritateError("traversal budget exceeded")
        self.remaining -= n


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

MESSAGE_MAGIC = b"VRT2"
SCHEMA_MAGIC = b"VSC1"
FLAG_INLINE_SCHEMA = 1
HEADER_LEN = 32
MAX_TYPE_DEPTH = 64
MAX_DUMP_DEPTH = 128
# Ceiling on resolver recursion. `_pair`/`_compat` descend once per nested type
# node and per struct-type reference; the memo stops cycles but not a long
# acyclic chain of distinct structs, which would otherwise raise a bare
# RecursionError (not a typed VeritateError) on a hostile schema. Mirrors the
# Rust MAX_RESOLVE_DEPTH.
MAX_RESOLVE_DEPTH = 128

# Struct storage modes (canonical kind bytes: sparse=0, dense=2, packed=3).
SPARSE, DENSE, PACKED = "sparse", "dense", "packed"

SCALARS = {
    "bool", "u8", "u16", "u32", "u64",
    "i8", "i16", "i32", "i64", "f32", "f64",
    "string", "bytes",
}

# Type -> (canonical code, size, align, struct.pack format or None)
_SCALAR_CODE = {
    "bool": 0x01, "u8": 0x02, "u16": 0x03, "u32": 0x04, "u64": 0x05,
    "i8": 0x06, "i16": 0x07, "i32": 0x08, "i64": 0x09, "f32": 0x0A, "f64": 0x0B,
    "string": 0x10, "bytes": 0x11,
}
_CODE_SCALAR = {v: k for k, v in _SCALAR_CODE.items()}

# (size, align) for a field slot; heap types occupy a u32 offset slot.
_SIZE_ALIGN = {
    "bool": (1, 1), "u8": (1, 1), "i8": (1, 1),
    "u16": (2, 2), "i16": (2, 2),
    "u32": (4, 4), "i32": (4, 4), "f32": (4, 4),
    "u64": (8, 8), "i64": (8, 8), "f64": (8, 8),
    "string": (4, 4), "bytes": (4, 4),
}
_PACK = {
    "u8": "<B", "u16": "<H", "u32": "<I", "u64": "<Q",
    "i8": "<b", "i16": "<h", "i32": "<i", "i64": "<q",
    "f32": "<f", "f64": "<d",
}


# ---------------------------------------------------------------------------
# Types.  A Type is either a scalar name (str), or a tuple:
#   ("struct", index), ("enum", index), ("list", elem_type)
# ---------------------------------------------------------------------------


def is_struct(t):
    return isinstance(t, tuple) and t[0] == "struct"


def is_enum(t):
    return isinstance(t, tuple) and t[0] == "enum"


def is_list(t):
    return isinstance(t, tuple) and t[0] == "list"


def is_map(t):
    return isinstance(t, tuple) and t[0] == "map"


def is_union(t):
    return isinstance(t, tuple) and t[0] == "union"


def union_payload_offset(variant):
    """Byte offset of a union's payload within its block: u32 tag at 0, then the
    payload at its natural alignment."""
    return align_up(4, _slot_size_align(variant)[1])


# Legal map key types: ones with a total canonical order.
_VALID_MAP_KEYS = {"bool", "u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64", "string"}


def is_valid_map_key(t):
    return (isinstance(t, str) and t in _VALID_MAP_KEYS) or is_enum(t)


def slot_size_align(t):
    if isinstance(t, str):
        return _SIZE_ALIGN[t]
    return (4, 4)  # struct / enum(?) / list all occupy a u32/enum slot


# Enums are a 4-byte class; handle in slot_size_align via tuple check:
def _slot_size_align(t):
    if isinstance(t, str):
        return _SIZE_ALIGN[t]
    if is_enum(t):
        return (4, 4)
    # struct ref, list -> u32 offset slot
    return (4, 4)


# ---------------------------------------------------------------------------
# Schema model
# ---------------------------------------------------------------------------


class FieldDef:
    __slots__ = ("id", "name", "ty", "default")

    def __init__(self, id, name, ty, default=None):
        self.id = id
        self.name = name
        self.ty = ty
        self.default = default  # scalar custom default, or None


# struct.pack format for a scalar default of type `ty`, or None if `ty` cannot
# carry a default.
def _default_fmt(ty):
    if ty == "bool":
        return "<B"
    if ty in _PACK:
        return _PACK[ty]
    if is_enum(ty):
        return "<I"
    return None


class StructDef:
    __slots__ = ("name", "fields", "mode")

    def __init__(self, name, fields, mode):
        self.name = name
        self.fields = fields  # sorted by id
        self.mode = mode

    def is_dense(self):
        return self.mode == DENSE

    def is_packed(self):
        return self.mode == PACKED


class EnumDef:
    __slots__ = ("name", "variants")

    def __init__(self, name, variants):
        self.name = name
        self.variants = variants  # list of (value, name), sorted by value

    def name_of(self, value):
        for v, n in self.variants:
            if v == value:
                return n
        return None


class Schema:
    def __init__(self, types, root):
        _validate(types, root)
        self.types = types
        self.root = root
        self.canonical = _encode_canonical(types, root)
        self.id = schema_id(self.canonical)
        self.layouts = [
            compute_layout(t.fields, t.mode) if isinstance(t, StructDef) else None
            for t in types
        ]

    def type_name(self, i):
        return self.types[i].name

    def struct_def(self, i):
        t = self.types[i]
        if not isinstance(t, StructDef):
            raise VeritateError("type %d is not a struct" % i)
        return t

    def enum_def(self, i):
        t = self.types[i]
        if not isinstance(t, EnumDef):
            raise VeritateError("type %d is not an enum" % i)
        return t

    def layout(self, i):
        return self.layouts[i]

    @staticmethod
    def from_canonical(data):
        return _decode_canonical(data)


def schema_id(canonical):
    """First 128 bits of SHA-256, big-endian — matches the Rust hash module."""
    digest = hashlib.sha256(canonical).digest()
    return int.from_bytes(digest[:16], "big")


# ---------------------------------------------------------------------------
# Canonical schema encoding ("VSC1")
# ---------------------------------------------------------------------------


def _enc_name(out, s):
    b = s.encode("utf-8")
    out += struct.pack("<H", len(b))
    out += b


def _enc_type(out, t):
    if isinstance(t, str):
        out.append(_SCALAR_CODE[t])
    elif is_struct(t):
        out.append(0x20)
        out += struct.pack("<H", t[1])
    elif is_enum(t):
        out.append(0x21)
        out += struct.pack("<H", t[1])
    elif is_list(t):
        out.append(0x22)
        _enc_type(out, t[1])
    elif is_map(t):
        out.append(0x23)
        _enc_type(out, t[1])
        _enc_type(out, t[2])
    elif is_union(t):
        out.append(0x24)
        out += struct.pack("<H", len(t[1]))
        for vt in t[1]:
            _enc_type(out, vt)
    else:
        raise VeritateError("bad type %r" % (t,))


def _kind_byte(mode):
    return {SPARSE: 0, DENSE: 2, PACKED: 3}[mode]


def _encode_canonical(types, root):
    out = bytearray()
    out += SCHEMA_MAGIC
    out += struct.pack("<H", len(types))
    for t in types:
        if isinstance(t, StructDef):
            out.append(_kind_byte(t.mode))
            _enc_name(out, t.name)
            out += struct.pack("<H", len(t.fields))
            for f in t.fields:
                out += struct.pack("<H", f.id)
                _enc_name(out, f.name)
                _enc_type(out, f.ty)
        else:  # EnumDef
            out.append(1)
            _enc_name(out, t.name)
            out += struct.pack("<H", len(t.variants))
            for v, n in t.variants:
                out += struct.pack("<I", v)
                _enc_name(out, n)
    out += struct.pack("<H", root)
    # Defaults section — appended only if some field has a default, so a schema
    # without defaults is byte-identical to the pre-defaults format.
    defaults = []
    for ti, t in enumerate(types):
        if isinstance(t, StructDef):
            for f in t.fields:
                if f.default is not None:
                    defaults.append((ti, f.id, f.ty, f.default))
    if defaults:
        out += struct.pack("<H", len(defaults))
        for ti, fid, ty, val in defaults:
            out += struct.pack("<H", ti)
            out += struct.pack("<H", fid)
            fmt = _default_fmt(ty)
            out += struct.pack(fmt, (1 if val else 0) if ty == "bool" else val)
    return bytes(out)


class _Cur:
    def __init__(self, data):
        self.b = data
        self.p = 0

    def take(self, n):
        if self.p + n > len(self.b):
            raise VeritateError("schema truncated")
        s = self.b[self.p:self.p + n]
        self.p += n
        return s

    def u8(self):
        return self.take(1)[0]

    def u16(self):
        return struct.unpack("<H", self.take(2))[0]

    def u32(self):
        return struct.unpack("<I", self.take(4))[0]

    def name(self):
        n = self.u16()
        return _utf8(self.take(n))

    def type_expr(self, type_count, depth=0):
        if depth > MAX_TYPE_DEPTH:
            raise VeritateError("type nesting exceeds limit")
        code = self.u8()
        if code in _CODE_SCALAR:
            return _CODE_SCALAR[code]
        if code == 0x20:
            i = self.u16()
            if i >= type_count:
                raise VeritateError("struct index out of range")
            return ("struct", i)
        if code == 0x21:
            i = self.u16()
            if i >= type_count:
                raise VeritateError("enum index out of range")
            return ("enum", i)
        if code == 0x22:
            return ("list", self.type_expr(type_count, depth + 1))
        if code == 0x23:
            key = self.type_expr(type_count, depth + 1)
            value = self.type_expr(type_count, depth + 1)
            return ("map", key, value)
        if code == 0x24:
            n = self.u16()
            if n == 0:
                raise VeritateError("union has no variants")
            variants = [self.type_expr(type_count, depth + 1) for _ in range(n)]
            return ("union", variants)
        raise VeritateError("unknown type code 0x%02x" % code)


def _decode_canonical(data):
    cur = _Cur(data)
    if cur.take(4) != SCHEMA_MAGIC:
        raise VeritateError("bad VSC1 magic")
    type_count = cur.u16()
    types = []
    for _ in range(type_count):
        kind = cur.u8()
        name = cur.name()
        if kind in (0, 2, 3):
            fc = cur.u16()
            fields = []
            for _ in range(fc):
                fid = cur.u16()
                fname = cur.name()
                ty = cur.type_expr(type_count)
                fields.append(FieldDef(fid, fname, ty))
            mode = {0: SPARSE, 2: DENSE, 3: PACKED}[kind]
            types.append(StructDef(name, fields, mode))
        elif kind == 1:
            vc = cur.u16()
            variants = []
            for _ in range(vc):
                v = cur.u32()
                vn = cur.name()
                variants.append((v, vn))
            types.append(EnumDef(name, variants))
        else:
            raise VeritateError("unknown type kind %d" % kind)
    root = cur.u16()
    # Optional defaults section.
    if cur.p < len(data):
        count = cur.u16()
        # The encoder omits the section when there are no defaults, so a present-
        # but-empty section (count 0) is a non-canonical encoding — reject it.
        if count == 0:
            raise VeritateError("empty defaults section must be omitted, not encoded as count 0")
        for _ in range(count):
            ti = cur.u16()
            fid = cur.u16()
            if ti >= len(types) or not isinstance(types[ti], StructDef):
                raise VeritateError("default references unknown type")
            fld = next((f for f in types[ti].fields if f.id == fid), None)
            if fld is None:
                raise VeritateError("default references unknown field")
            fmt = _default_fmt(fld.ty)
            if fmt is None:
                raise VeritateError("default on a non-scalar field")
            v = struct.unpack(fmt, cur.take(struct.calcsize(fmt)))[0]
            fld.default = bool(v) if fld.ty == "bool" else v
    if cur.p != len(data):
        raise VeritateError("trailing bytes after schema")
    schema = Schema(types, root)
    # Strict canonicity: the decoded schema must re-encode to exactly its input
    # bytes. The structural checks above miss some non-canonical forms (e.g. a
    # bool default byte other than 0/1, or defaults-section entries out of order
    # or duplicated); the byte comparison closes the whole class, keeping one
    # schema id <-> one byte string (matches the Rust engine).
    if schema.canonical != bytes(data):
        raise VeritateError("schema is not in canonical form (re-encoding differs)")
    return schema


def _validate(types, root):
    if not types:
        raise VeritateError("schema has no types")
    for a, b in zip(types, types[1:]):
        if a.name.encode("utf-8") >= b.name.encode("utf-8"):
            raise VeritateError("types not in canonical name order")

    def check_ref(t, depth=0):
        if depth > MAX_TYPE_DEPTH:
            raise VeritateError("type nesting exceeds limit")
        if is_struct(t):
            if not (t[1] < len(types) and isinstance(types[t[1]], StructDef)):
                raise VeritateError("type ref is not a struct")
        elif is_enum(t):
            if not (t[1] < len(types) and isinstance(types[t[1]], EnumDef)):
                raise VeritateError("type ref is not an enum")
        elif is_list(t):
            check_ref(t[1], depth + 1)
        elif is_map(t):
            if not is_valid_map_key(t[1]):
                raise VeritateError("map key type %r is not a valid key" % (t[1],))
            check_ref(t[1], depth + 1)
            check_ref(t[2], depth + 1)
        elif is_union(t):
            if not t[1]:
                raise VeritateError("union has no variants")
            for vt in t[1]:
                check_ref(vt, depth + 1)

    for t in types:
        if isinstance(t, StructDef):
            if not t.name:
                raise VeritateError("empty type name")
            if t.mode == PACKED and len(t.fields) > 64:
                raise VeritateError("packed struct limited to 64 fields")
            for a, b in zip(t.fields, t.fields[1:]):
                if a.id >= b.id:
                    raise VeritateError("fields not ascending by id")
            for f in t.fields:
                if not f.name:
                    raise VeritateError("empty field name")
                check_ref(f.ty)
        else:
            for a, b in zip(t.variants, t.variants[1:]):
                if a[0] >= b[0]:
                    raise VeritateError("variants not ascending by value")
    if not (root < len(types) and isinstance(types[root], StructDef)):
        raise VeritateError("root must be a struct")


# ---------------------------------------------------------------------------
# Builder.  Declaration order does not matter — types sort by name, fields by
# id, variants by value, so an equivalent schema yields an identical id.
# ---------------------------------------------------------------------------


def named(name):
    return ("named", name)


def list_of(elem):
    return ("list", elem)


def map_of(key, value):
    return ("map", key, value)


def union_of(variants):
    return ("union", list(variants))


class SchemaBuilder:
    def __init__(self):
        self._drafts = []  # (name, "struct"/"enum", payload, mode)
        self._defaults = []  # (struct_name, field_id, value)

    def set_default(self, struct_name, field_id, value):
        """Give a scalar field a custom default (surfaced by
        StructReader.get_or_default when the field is absent)."""
        self._defaults.append((struct_name, field_id, value))
        return self

    def add_struct(self, name, fields):
        self._drafts.append((name, "struct", fields, SPARSE))
        return self

    def add_dense_struct(self, name, fields):
        self._drafts.append((name, "struct", fields, DENSE))
        return self

    def add_packed_struct(self, name, fields):
        self._drafts.append((name, "struct", fields, PACKED))
        return self

    def add_enum(self, name, variants):
        self._drafts.append((name, "enum", variants, None))
        return self

    def build(self, root):
        drafts = sorted(self._drafts, key=lambda d: d[0].encode("utf-8"))
        for a, b in zip(drafts, drafts[1:]):
            if a[0] == b[0]:
                raise VeritateError("duplicate type name %r" % a[0])
        index = {d[0]: i for i, d in enumerate(drafts)}
        kinds = {d[0]: d[1] for d in drafts}

        def resolve(dt):
            if isinstance(dt, str):
                if dt == "str":
                    return "string"
                if dt in SCALARS:
                    return dt
                raise VeritateError("unknown scalar %r" % dt)
            if isinstance(dt, tuple) and dt[0] == "named":
                nm = dt[1]
                if nm not in index:
                    raise VeritateError("unknown type name %r" % nm)
                return ("struct" if kinds[nm] == "struct" else "enum", index[nm])
            if isinstance(dt, tuple) and dt[0] == "list":
                return ("list", resolve(dt[1]))
            if isinstance(dt, tuple) and dt[0] == "map":
                return ("map", resolve(dt[1]), resolve(dt[2]))
            if isinstance(dt, tuple) and dt[0] == "union":
                return ("union", [resolve(v) for v in dt[1]])
            raise VeritateError("bad draft type %r" % (dt,))

        types = []
        for name, kind, payload, mode in drafts:
            if kind == "struct":
                fields = [FieldDef(fid, fname, resolve(dt)) for (fid, fname, dt) in payload]
                fields.sort(key=lambda f: f.id)
                for a, b in zip(fields, fields[1:]):
                    if a.id == b.id:
                        raise VeritateError("duplicate field id %d in %s" % (a.id, name))
                types.append(StructDef(name, fields, mode))
            else:
                variants = sorted(payload, key=lambda v: v[0])
                for a, b in zip(variants, variants[1:]):
                    if a[0] == b[0]:
                        raise VeritateError("duplicate variant value")
                types.append(EnumDef(name, [(v, n) for (v, n) in variants]))
        # Apply custom defaults to their fields.
        for sname, fid, value in self._defaults:
            if sname not in index:
                raise VeritateError("default references unknown type %r" % sname)
            t = types[index[sname]]
            if not isinstance(t, StructDef):
                raise VeritateError("cannot set a default on enum type %r" % sname)
            fld = next((f for f in t.fields if f.id == fid), None)
            if fld is None:
                raise VeritateError("default references unknown field %d in %s" % (fid, sname))
            if _default_fmt(fld.ty) is None:
                raise VeritateError("a default is only allowed on a scalar field")
            fld.default = value
        if root not in index:
            raise VeritateError("unknown root type %r" % root)
        return Schema(types, index[root])


# ---------------------------------------------------------------------------
# Layout
# ---------------------------------------------------------------------------

_CLASS_SIZES = (8, 4, 2, 1)


def align_up(x, a):
    return (x + a - 1) & ~(a - 1)


class FixedLayout:
    __slots__ = ("bitmap_bytes", "slots", "size", "align", "dense")

    def __init__(self, bitmap_bytes, slots, size, align, dense):
        self.bitmap_bytes = bitmap_bytes
        self.slots = slots
        self.size = size
        self.align = align
        self.dense = dense

    packed = False


class PackedField:
    __slots__ = ("size", "align", "cls", "same_low_mask")

    def __init__(self, size, align, cls, same_low_mask):
        self.size = size
        self.align = align
        self.cls = cls
        self.same_low_mask = same_low_mask


class PackedLayout:
    __slots__ = ("bitmap_bytes", "data_start", "align", "fields", "class_masks")
    packed = True

    def __init__(self, bitmap_bytes, data_start, align, fields, class_masks):
        self.bitmap_bytes = bitmap_bytes
        self.data_start = data_start
        self.align = align
        self.fields = fields
        self.class_masks = class_masks

    def field_offset(self, bitmap, pos):
        f = self.fields[pos]
        off = self.data_start
        for k in range(f.cls):
            off += (bitmap & self.class_masks[k]).bit_count() * _CLASS_SIZES[k]
        off += (bitmap & f.same_low_mask).bit_count() * f.size
        return off

    def block_size(self, bitmap):
        off = self.data_start
        for k in range(4):
            off += (bitmap & self.class_masks[k]).bit_count() * _CLASS_SIZES[k]
        return align_up(off, self.align)


def _class_index(size):
    return {8: 0, 4: 1, 2: 2, 1: 3}[size]


def compute_layout(fields, mode):
    if mode == PACKED:
        return _compute_packed(fields)
    return _compute_fixed(fields, mode == DENSE)


def _compute_fixed(fields, dense):
    n = len(fields)
    bitmap_bytes = 0 if dense else (n + 7) // 8
    order = sorted(range(n), key=lambda i: (-_slot_size_align(fields[i].ty)[1], fields[i].id))
    cursor = bitmap_bytes
    slots = [0] * n
    max_align = 1
    for i in order:
        size, align = _slot_size_align(fields[i].ty)
        max_align = max(max_align, align)
        cursor = align_up(cursor, align)
        slots[i] = cursor
        cursor += size
    return FixedLayout(bitmap_bytes, slots, align_up(cursor, max_align), max_align, dense)


def map_entry_layout(key, value):
    """Layout of one map<K, V> entry: a dense 2-field {key(0), value(1)} struct,
    so key/value offsets, stride, and alignment come from K and V alone."""
    return _compute_fixed([FieldDef(0, "", key), FieldDef(1, "", value)], True)


def _compute_packed(fields):
    n = len(fields)
    bitmap_bytes = (n + 7) // 8
    class_masks = [0, 0, 0, 0]
    sizes_aligns = []
    max_align = 1
    for p, f in enumerate(fields):
        size, align = _slot_size_align(f.ty)
        max_align = max(max_align, align)
        cls = _class_index(size)
        class_masks[cls] |= 1 << p
        sizes_aligns.append((size, align, cls))
    align = max_align
    data_start = align_up(bitmap_bytes, align)
    pfields = []
    for p, (size, a, cls) in enumerate(sizes_aligns):
        low_bits = (1 << p) - 1 if p else 0
        pfields.append(PackedField(size, a, cls, class_masks[cls] & low_bits))
    return PackedLayout(bitmap_bytes, data_start, align, pfields, class_masks)


# ---------------------------------------------------------------------------
# Encoder
# ---------------------------------------------------------------------------

INLINE, HASH_ONLY = "inline", "hash_only"


def encode(schema, root_value, mode=HASH_ONLY):
    if not isinstance(root_value, dict):
        raise VeritateError("root value must be a struct dict")
    enc = _Encoder(schema)
    inline = mode == INLINE
    enc.buf += MESSAGE_MAGIC
    enc.buf += struct.pack("<H", FLAG_INLINE_SCHEMA if inline else 0)
    enc.buf += struct.pack("<H", 0)  # reserved
    enc.buf += schema.id.to_bytes(16, "little")
    enc.buf += struct.pack("<I", 0)  # root offset placeholder
    canonical = schema.canonical if inline else b""
    enc.buf += struct.pack("<I", len(canonical))
    enc.buf += canonical
    enc.pad_to(8)
    root_off = enc.write_struct(schema.root, root_value)
    enc.buf[24:28] = struct.pack("<I", root_off)
    return bytes(enc.buf)


class _Encoder:
    def __init__(self, schema):
        self.schema = schema
        self.buf = bytearray()

    def pad_to(self, a):
        target = align_up(len(self.buf), a)
        self.buf += b"\x00" * (target - len(self.buf))
        return target

    def patch_u32(self, at, v):
        self.buf[at:at + 4] = struct.pack("<I", v)

    def write_struct(self, ti, value):
        sd = self.schema.struct_def(ti)
        if sd.is_packed():
            return self._write_packed(ti, value)
        lay = self.schema.layout(ti)
        base = self.pad_to(lay.align)
        self.buf += b"\x00" * lay.size
        self._fill_fixed(base, ti, value)
        return base

    def _fill_fixed(self, base, ti, value):
        sd = self.schema.struct_def(ti)
        lay = self.schema.layout(ti)
        pos_of = {f.id: i for i, f in enumerate(sd.fields)}
        seen = set()
        heap_jobs = []
        for fid, val in value.items():
            if fid not in pos_of:
                raise VeritateError("unknown field id %d" % fid)
            if fid in seen:
                raise VeritateError("duplicate field id %d" % fid)
            seen.add(fid)
            pos = pos_of[fid]
            if not sd.is_dense():
                self.buf[base + pos // 8] |= 1 << (pos % 8)
            slot = base + lay.slots[pos]
            ty = sd.fields[pos].ty
            if isinstance(ty, str) and ty in ("string", "bytes") or is_struct(ty) or is_list(ty) or is_map(ty) or is_union(ty):
                heap_jobs.append((slot, val, ty))
            else:
                self._store_scalar(slot, val, ty)
        if sd.is_dense() and len(seen) != len(sd.fields):
            missing = next(f.id for f in sd.fields if f.id not in seen)
            raise VeritateError("dense struct missing field %d" % missing)
        for slot, val, ty in heap_jobs:
            self.patch_u32(slot, self._write_heap(val, ty))

    def _write_packed(self, ti, value):
        sd = self.schema.struct_def(ti)
        lay = self.schema.layout(ti)
        pos_of = {f.id: i for i, f in enumerate(sd.fields)}
        bitmap = 0
        present = []
        for fid, val in value.items():
            if fid not in pos_of:
                raise VeritateError("unknown field id %d" % fid)
            pos = pos_of[fid]
            bit = 1 << pos
            if bitmap & bit:
                raise VeritateError("duplicate field id %d" % fid)
            bitmap |= bit
            present.append((pos, val, sd.fields[pos].ty))
        size = lay.block_size(bitmap)
        base = self.pad_to(lay.align)
        self.buf += b"\x00" * size
        self.buf[base:base + lay.bitmap_bytes] = bitmap.to_bytes(8, "little")[:lay.bitmap_bytes]
        heap_jobs = []
        for pos, val, ty in present:
            slot = base + lay.field_offset(bitmap, pos)
            if isinstance(ty, str) and ty in ("string", "bytes") or is_struct(ty) or is_list(ty) or is_map(ty) or is_union(ty):
                heap_jobs.append((slot, val, ty))
            else:
                self._store_scalar(slot, val, ty)
        for slot, val, ty in heap_jobs:
            self.patch_u32(slot, self._write_heap(val, ty))
        return base

    def _store_scalar(self, at, val, ty):
        if ty == "bool":
            self.buf[at] = 1 if val else 0
        elif is_enum(ty):
            self.buf[at:at + 4] = struct.pack("<I", val)
        else:
            fmt = _PACK[ty]
            self.buf[at:at + struct.calcsize(fmt)] = struct.pack(fmt, val)

    def _push_scalar(self, val, ty):
        if ty == "bool":
            self.buf.append(1 if val else 0)
        elif is_enum(ty):
            self.buf += struct.pack("<I", val)
        else:
            self.buf += struct.pack(_PACK[ty], val)

    def _write_heap(self, val, ty):
        if ty == "string":
            return self._write_blob(val.encode("utf-8"))
        if ty == "bytes":
            return self._write_blob(bytes(val))
        if is_struct(ty):
            return self.write_struct(ty[1], val)
        if is_list(ty):
            return self._write_list(ty[1], val)
        if is_map(ty):
            return self._write_map(ty[1], ty[2], val)
        if is_union(ty):
            return self._write_union(ty[1], val)
        raise VeritateError("not a heap type: %r" % (ty,))

    def _write_blob(self, data):
        off = self.pad_to(4)
        self.buf += struct.pack("<I", len(data))
        self.buf += data
        return off

    def _elem_info(self, elem):
        if is_struct(elem):
            lay = self.schema.layout(elem[1])
            if lay.packed:
                return (4, 4, "ref")
            return (lay.size, lay.align, "inline")
        if elem == "string" or elem == "bytes" or is_list(elem) or is_map(elem) or is_union(elem):
            return (4, 4, "ref")
        size, align = _slot_size_align(elem)
        return (size, align, "scalar")

    def _write_list(self, elem, items):
        stride, elem_align, kind = self._elem_info(elem)
        off = self.pad_to(4)
        self.buf += struct.pack("<I", len(items))
        self.pad_to(elem_align)
        if kind == "scalar":
            for it in items:
                self._push_scalar(it, elem)
        elif kind == "ref":
            slots_base = len(self.buf)
            self.buf += b"\x00" * (len(items) * 4)
            for i, it in enumerate(items):
                child = self._write_heap(it, elem)
                self.patch_u32(slots_base + i * 4, child)
        else:  # inline struct
            base = len(self.buf)
            self.buf += b"\x00" * (stride * len(items))
            for i, it in enumerate(items):
                self._fill_fixed(base + i * stride, elem[1], it)
        return off

    def _write_map(self, key_ty, val_ty, value):
        # Accept a dict {key: value} or a list of (key, value) pairs.
        entries = list(value.items()) if isinstance(value, dict) else list(value)
        # Sort entries into canonical key order (strings by UTF-8 bytes, so the
        # order matches every other language), then reject duplicate keys.
        if key_ty == "string":
            entries.sort(key=lambda kv: kv[0].encode("utf-8"))
        else:
            entries.sort(key=lambda kv: kv[0])
        for a, b in zip(entries, entries[1:]):
            if a[0] == b[0]:
                raise VeritateError("duplicate map key")
        lay = map_entry_layout(key_ty, val_ty)
        key_off, val_off = lay.slots[0], lay.slots[1]
        off = self.pad_to(4)
        self.buf += struct.pack("<I", len(entries))
        base = self.pad_to(lay.align)
        self.buf += b"\x00" * (lay.size * len(entries))
        heap_jobs = []
        for rank, (k, v) in enumerate(entries):
            entry_base = base + rank * lay.size
            for slot_off, ty, val in ((key_off, key_ty, k), (val_off, val_ty, v)):
                slot = entry_base + slot_off
                if isinstance(ty, str) and ty in ("string", "bytes") or is_struct(ty) or is_list(ty) or is_map(ty) or is_union(ty):
                    heap_jobs.append((slot, val, ty))
                else:
                    self._store_scalar(slot, val, ty)
        for slot, val, ty in heap_jobs:
            self.patch_u32(slot, self._write_heap(val, ty))
        return off

    def _write_union(self, variants, value):
        # A union value is a (tag, inner) pair.
        tag, inner = value
        if tag < 0 or tag >= len(variants):
            raise VeritateError("union tag %d out of range" % tag)
        vty = variants[tag]
        pslot, palign = _slot_size_align(vty)
        payload_off = align_up(4, palign)
        block_align = max(4, palign)
        block_size = align_up(payload_off + pslot, block_align)
        base = self.pad_to(block_align)
        self.buf += b"\x00" * block_size
        self.patch_u32(base, tag)
        slot = base + payload_off
        if isinstance(vty, str) and vty in ("string", "bytes") or is_struct(vty) or is_list(vty) or is_map(vty) or is_union(vty):
            self.patch_u32(slot, self._write_heap(inner, vty))
        else:
            self._store_scalar(slot, inner, vty)
        return base


# ---------------------------------------------------------------------------
# Resolver (evolution) — the reader-facing API is identical across modes.
# ---------------------------------------------------------------------------

_NUM_KINDS = ("u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64", "f32", "f64")
_WIDEN = {
    ("u8", "u16"), ("u8", "u32"), ("u8", "u64"), ("u16", "u32"), ("u16", "u64"), ("u32", "u64"),
    ("i8", "i16"), ("i8", "i32"), ("i8", "i64"), ("i16", "i32"), ("i16", "i64"), ("i32", "i64"),
    ("f32", "f64"),
}


def _num_kind(t):
    return t if (isinstance(t, str) and t in _NUM_KINDS) else None


class _StructPlan:
    __slots__ = ("reader_type", "writer_type", "writer_packed", "fields")


class Resolver:
    def __init__(self, writer, reader):
        self.writer = writer
        self.reader = reader
        self.plans = []
        self._memo = {}
        self.root_plan = self._pair(writer.root, reader.root, 0)

    @staticmethod
    def identity(schema):
        return Resolver(schema, schema)

    @property
    def writer_id(self):
        return self.writer.id

    def _pair(self, wi, ri, depth):
        if depth > MAX_RESOLVE_DEPTH:
            raise VeritateError("schema resolution exceeds depth limit")
        key = (wi, ri)
        if key in self._memo:
            return self._memo[key]
        idx = len(self.plans)
        plan = _StructPlan()
        wsd = self.writer.struct_def(wi)
        plan.reader_type = ri
        plan.writer_type = wi
        plan.writer_packed = wsd.is_packed()
        plan.fields = []
        self.plans.append(plan)
        self._memo[key] = idx

        rsd = self.reader.struct_def(ri)
        wpos = {f.id: i for i, f in enumerate(wsd.fields)}
        wlay = self.writer.layout(wi)
        for rf in rsd.fields:
            if rf.id not in wpos:
                plan.fields.append((rf.id, ("absent",)))
                continue
            wi_pos = wpos[rf.id]
            wf = wsd.fields[wi_pos]
            load = self._compat(wf.ty, rf.ty, rf, depth + 1)
            if plan.writer_packed:
                src = ("packed", wi_pos, load)
            else:
                if wsd.is_dense():
                    pbyte, pmask = 0, 0
                else:
                    pbyte, pmask = wi_pos // 8, 1 << (wi_pos % 8)
                src = ("slot", wlay.slots[wi_pos], pbyte, pmask, load)
            plan.fields.append((rf.id, src))
        return idx

    def _compat(self, w, r, rf, depth):
        if depth > MAX_RESOLVE_DEPTH:
            raise VeritateError("schema resolution exceeds depth limit")
        wk, rk = _num_kind(w), _num_kind(r)
        if wk and rk:
            if wk == rk or (wk, rk) in _WIDEN:
                return ("num", wk, rk)
            raise VeritateError(
                "field %s (id %d): cannot read %s as %s" % (rf.name, rf.id, wk, rk))
        if w == "bool" and r == "bool":
            return ("bool",)
        if w == "string" and r == "string":
            return ("str",)
        if w == "bytes" and r == "bytes":
            return ("bytes",)
        if is_enum(w) and is_enum(r):
            return ("enum",)
        if is_struct(w) and is_struct(r):
            return ("struct", self._pair(w[1], r[1], depth + 1))
        if is_list(w) and is_list(r):
            load = self._compat(w[1], r[1], rf, depth + 1)
            stride, align, inline = _writer_elem(self.writer, w[1])
            return ("list", load, stride, align, inline)
        if is_map(w) and is_map(r):
            # Keys must be identical (widening a key could reorder/collapse
            # entries); values evolve like any field.
            if w[1] != r[1]:
                raise VeritateError(
                    "field %s (id %d): map key type changed" % (rf.name, rf.id))
            key_load = self._compat(w[1], r[1], rf, depth + 1)
            val_load = self._compat(w[2], r[2], rf, depth + 1)
            lay = map_entry_layout(w[1], w[2])
            return ("map", key_load, val_load, lay.size, lay.align, lay.slots[0], lay.slots[1])
        if is_union(w) and is_union(r):
            if len(w[1]) != len(r[1]):
                raise VeritateError(
                    "field %s (id %d): union variant count changed" % (rf.name, rf.id))
            variants = [(self._compat(wv, rv, rf, depth + 1), union_payload_offset(wv))
                        for wv, rv in zip(w[1], r[1])]
            return ("union", variants)
        raise VeritateError("field %s (id %d): incompatible types" % (rf.name, rf.id))


def _writer_elem(writer, elem):
    if is_struct(elem):
        lay = writer.layout(elem[1])
        if lay.packed:
            return (4, 4, False)
        return (lay.size, lay.align, True)
    if elem == "string" or elem == "bytes" or is_list(elem):
        return (4, 4, False)
    size, align = _slot_size_align(elem)
    return (size, align, False)


# ---------------------------------------------------------------------------
# Message reader (lazy, bounds-checked)
# ---------------------------------------------------------------------------


def _slice(buf, off, n, budget=None):
    # Every reader byte-access funnels through here: on a bounded read the
    # bytes are charged (before the slice), so aliased offsets can't amplify
    # total work past the budget (the wire spec 5.2).
    if budget is not None:
        budget.charge(n)
    if off < 0 or off + n > len(buf):
        raise VeritateError("out of bounds read")
    return buf[off:off + n]


def _utf8(b):
    """Decode UTF-8 or raise a typed error — a string field with invalid UTF-8
    is untrusted-input corruption, not a decoder crash (the wire spec 5)."""
    try:
        return bytes(b).decode("utf-8")
    except UnicodeDecodeError:
        raise VeritateError("string field is not valid UTF-8")


def _u8(buf, off, budget=None):
    return _slice(buf, off, 1, budget)[0]


def _u32(buf, off, budget=None):
    return struct.unpack("<I", _slice(buf, off, 4, budget))[0]


class Message:
    def __init__(self, buf):
        if len(buf) < HEADER_LEN:
            raise VeritateError("truncated")
        # Magic is "VRT" + version digit (the wire spec 1): a wrong version digit is
        # a distinct, explicit error so a vN message is never misread as vM.
        if buf[0:4] != MESSAGE_MAGIC:
            if buf[0:3] == MESSAGE_MAGIC[0:3]:
                raise VeritateError(
                    "unsupported wire version: message is v%s, this build is v%s"
                    % (chr(buf[3]), chr(MESSAGE_MAGIC[3])))
            raise VeritateError("bad magic")
        self.buf = buf
        self.flags = struct.unpack("<H", buf[4:6])[0]
        # Reject undefined flag bits and a nonzero reserved field (the wire spec 1.3).
        if self.flags & ~FLAG_INLINE_SCHEMA:
            raise VeritateError("malformed header: unknown flag bit set")
        if struct.unpack("<H", buf[6:8])[0] != 0:
            raise VeritateError("malformed header: reserved field is not zero")
        self.schema_id = int.from_bytes(buf[8:24], "little")
        self.root_offset = struct.unpack("<I", buf[24:28])[0]
        slen = struct.unpack("<I", buf[28:32])[0]
        if self.flags & FLAG_INLINE_SCHEMA:
            end = HEADER_LEN + slen
            if end > len(buf):
                raise VeritateError("truncated inline schema")
            self._schema_range = (HEADER_LEN, end)
        else:
            self._schema_range = None

    @staticmethod
    def parse(buf):
        return Message(buf)

    def has_inline_schema(self):
        return self._schema_range is not None

    def writer_schema(self):
        if self._schema_range is None:
            return None
        s, e = self._schema_range
        schema = Schema.from_canonical(self.buf[s:e])
        if schema.id != self.schema_id:
            raise VeritateError("inline schema id mismatch")
        return schema

    def root(self, resolver):
        """Open the root struct. Unbounded: memory-safe on any input, but no
        cap on total traversal work — for trusted data, or untrusted data
        behind root_bounded / an upstream size cap."""
        return self._open_root(resolver, None)

    def root_bounded(self, resolver, budget):
        """Open the root with a Budget that caps total traversal work — the
        amplification-DoS guard for untrusted input (the wire spec 5.2)."""
        return self._open_root(resolver, budget)

    def _open_root(self, resolver, budget):
        if resolver.writer_id != self.schema_id:
            raise VeritateError("schema id mismatch")
        return StructReader(self.buf, self.root_offset, resolver.plans[resolver.root_plan], resolver, budget)

    def suggested_budget(self):
        """Default traversal limit: max(64 KiB, 64x message length) — scales
        with legitimate size, caps amplification at ~64x the wire bytes."""
        return max(64 * 1024, 64 * len(self.buf))

    def verify(self, resolver, budget):
        """Walk every reachable field/element once under `budget` (and a depth
        limit). If this returns cleanly, one subsequent full read of the same
        bytes cannot exceed the budget — check untrusted bytes once, then read
        normally."""
        _verify_struct(self.root_bounded(resolver, budget), 0)


class StructReader:
    def __init__(self, buf, base, plan, resolver, budget=None):
        self.buf = buf
        self.base = base
        self.plan = plan
        self.resolver = resolver
        self.budget = budget

    def struct_def(self):
        return self.resolver.reader.struct_def(self.plan.reader_type)

    def get(self, fid):
        src = None
        for pid, s in self.plan.fields:
            if pid == fid:
                src = s
                break
        if src is None:
            raise VeritateError("unknown field id %d" % fid)
        tag = src[0]
        if tag == "absent":
            return None
        if tag == "slot":
            _, offset, pbyte, pmask, load = src
            if pmask != 0:
                if _u8(self.buf, self.base + pbyte, self.budget) & pmask == 0:
                    return None
            return _load(self.buf, self.resolver, load, self.base + offset, self.budget)
        if tag == "packed":
            _, wpos, load = src
            lay = self.resolver.writer.layout(self.plan.writer_type)
            bmp = int.from_bytes(_slice(self.buf, self.base, lay.bitmap_bytes, self.budget), "little")
            if bmp & (1 << wpos) == 0:
                return None
            return _load(self.buf, self.resolver, load, self.base + lay.field_offset(bmp, wpos), self.budget)
        raise VeritateError("bad field source")

    def get_or_default(self, fid):
        """Like get(), but if the field is absent and the reader schema gives it
        a custom default, return that default. Presence (get) is unchanged."""
        v = self.get(fid)
        if v is not None:
            return v
        for f in self.struct_def().fields:
            if f.id == fid:
                return f.default
        return None

    def to_value(self):
        """Read every present field into a dict {id: value} (id order), with
        nested structs/lists recursively materialized — used for transcoding."""
        out = {}
        for f in self.struct_def().fields:
            v = self.get(f.id)
            if v is None:
                continue
            out[f.id] = _materialize(v)
        return out


class ListReader:
    def __init__(self, buf, resolver, elem_plan, elems_base, count, budget=None):
        self.buf = buf
        self.resolver = resolver
        self.elem = elem_plan  # (load, stride, align, inline)
        self.elems_base = elems_base
        self.count = count
        self.budget = budget

    def __len__(self):
        return self.count

    def get(self, i):
        if i < 0 or i >= self.count:
            raise VeritateError("list index out of bounds")
        load, stride, align, inline = self.elem
        at = self.elems_base + i * stride
        if load[0] == "struct" and inline:
            return StructReader(self.buf, at, self.resolver.plans[load[1]], self.resolver, self.budget)
        return _load(self.buf, self.resolver, load, at, self.budget)

    def __iter__(self):
        for i in range(self.count):
            yield self.get(i)


class MapReader:
    """A map<K, V> read lazily; entries are stored sorted by key (canonical
    order), so iteration yields them in that order as (key, value) pairs."""

    def __init__(self, buf, resolver, load, entries_base, count, budget=None):
        self.buf = buf
        self.resolver = resolver
        # load = ("map", key_load, val_load, stride, align, key_off, val_off)
        self._load = load
        self.entries_base = entries_base
        self.count = count
        self.budget = budget

    def __len__(self):
        return self.count

    def get(self, i):
        if i < 0 or i >= self.count:
            raise VeritateError("map index out of bounds")
        _, key_load, val_load, stride, align, key_off, val_off = self._load
        entry = self.entries_base + i * stride
        key = _load(self.buf, self.resolver, key_load, entry + key_off, self.budget)
        value = _load(self.buf, self.resolver, val_load, entry + val_off, self.budget)
        return (key, value)

    def __iter__(self):
        for i in range(self.count):
            yield self.get(i)


class UnionReader:
    """A union value read lazily: a variant tag and the selected variant's
    value."""

    def __init__(self, buf, resolver, variants, base, tag, budget=None):
        self.buf = buf
        self.resolver = resolver
        self._variants = variants  # list of (load, payload_off)
        self.base = base
        self.tag = tag
        self.budget = budget

    def value(self):
        if self.tag < 0 or self.tag >= len(self._variants):
            raise VeritateError("union tag %d out of range" % self.tag)
        load, payload_off = self._variants[self.tag]
        return _load(self.buf, self.resolver, load, self.base + payload_off, self.budget)


_MAX_VERIFY_DEPTH = 128


def _verify_struct(reader, depth):
    if depth > _MAX_VERIFY_DEPTH:
        raise VeritateError("depth limit exceeded")
    for f in reader.struct_def().fields:
        _verify_ref(reader.get(f.id), depth)


def _verify_ref(v, depth):
    if isinstance(v, StructReader):
        _verify_struct(v, depth + 1)
    elif isinstance(v, ListReader):
        for e in v:
            _verify_ref(e, depth + 1)
    elif isinstance(v, MapReader):
        for k, val in v:
            _verify_ref(k, depth + 1)
            _verify_ref(val, depth + 1)
    elif isinstance(v, UnionReader):
        _verify_ref(v.value(), depth + 1)


def _load(buf, resolver, load, at, budget=None):
    tag = load[0]
    if tag == "bool":
        return _u8(buf, at, budget) != 0
    if tag == "num":
        _, wk, rk = load
        if wk == "bool":
            return _u8(buf, at, budget) != 0
        fmt = _PACK[wk]
        return struct.unpack(fmt, _slice(buf, at, struct.calcsize(fmt), budget))[0]
    if tag == "enum":
        return _u32(buf, at, budget)
    if tag == "str":
        off = _u32(buf, at, budget)
        n = _u32(buf, off, budget)
        return _utf8(_slice(buf, off + 4, n, budget))
    if tag == "bytes":
        off = _u32(buf, at, budget)
        n = _u32(buf, off, budget)
        return bytes(_slice(buf, off + 4, n, budget))
    if tag == "struct":
        off = _u32(buf, at, budget)
        return StructReader(buf, off, resolver.plans[load[1]], resolver, budget)
    if tag == "list":
        _, elem_load, stride, align, inline = load
        off = _u32(buf, at, budget)
        count = _u32(buf, off, budget)
        elems_base = align_up(off + 4, align)
        return ListReader(buf, resolver, (elem_load, stride, align, inline), elems_base, count, budget)
    if tag == "map":
        _, key_load, val_load, stride, align, key_off, val_off = load
        off = _u32(buf, at, budget)
        count = _u32(buf, off, budget)
        entries_base = align_up(off + 4, align)
        return MapReader(buf, resolver, load, entries_base, count, budget)
    if tag == "union":
        off = _u32(buf, at, budget)
        utag = _u32(buf, off, budget)
        return UnionReader(buf, resolver, load[1], off, utag, budget)
    raise VeritateError("bad load")


def _materialize(v):
    if isinstance(v, StructReader):
        return v.to_value()
    if isinstance(v, ListReader):
        return [_materialize(e) for e in v]
    if isinstance(v, MapReader):
        return {_materialize(k): _materialize(val) for k, val in v}
    if isinstance(v, UnionReader):
        return (v.tag, _materialize(v.value()))
    return v


# ---------------------------------------------------------------------------
# Self-description dump
# ---------------------------------------------------------------------------


def dump_json(buf):
    msg = Message.parse(buf)
    schema = msg.writer_schema()
    if schema is None:
        raise VeritateError("message carries no inline schema")
    resolver = Resolver.identity(schema)
    # dump walks the entire message, so it is budgeted by default: a crafted
    # offset-aliasing message trips the traversal budget instead of doing
    # work super-linear in the buffer (the wire spec 5.2).
    root = msg.root_bounded(resolver, Budget(msg.suggested_budget()))
    out = []
    _dump_struct(out, schema, root, 0)
    return "".join(out)


def _json_str(out, s):
    out.append('"')
    for c in s:
        o = ord(c)
        if c == '"':
            out.append('\\"')
        elif c == "\\":
            out.append("\\\\")
        elif c == "\n":
            out.append("\\n")
        elif c == "\r":
            out.append("\\r")
        elif c == "\t":
            out.append("\\t")
        elif o < 0x20:
            out.append("\\u%04x" % o)
        else:
            out.append(c)
    out.append('"')


def _dump_struct(out, schema, sr, depth):
    if depth > MAX_DUMP_DEPTH:
        raise VeritateError("depth limit exceeded")
    out.append("{")
    first = True
    for f in sr.struct_def().fields:
        v = sr.get_or_default(f.id)
        if v is None:
            continue
        if not first:
            out.append(",")
        first = False
        _json_str(out, f.name)
        out.append(":")
        _dump_value(out, schema, f.ty, v, depth)
    out.append("}")


def _dump_value(out, schema, ty, v, depth):
    if depth > MAX_DUMP_DEPTH:
        raise VeritateError("depth limit exceeded")
    if ty == "bool":
        out.append("true" if v else "false")
    elif ty in ("u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64"):
        out.append(str(v))
    elif ty in ("f32", "f64"):
        out.append(_fmt_float(v))
    elif ty == "string":
        _json_str(out, v)
    elif ty == "bytes":
        out.append('"' + v.hex() + '"')
    elif is_enum(ty):
        name = schema.enum_def(ty[1]).name_of(v)
        if name is not None:
            _json_str(out, name)
        else:
            out.append(str(v))
    elif is_struct(ty):
        _dump_struct(out, schema, v, depth + 1)
    elif is_list(ty):
        out.append("[")
        for i, e in enumerate(v):
            if i:
                out.append(",")
            _dump_value(out, schema, ty[1], e, depth + 1)
        out.append("]")
    elif is_map(ty):
        # A map renders as a JSON object; keys are stringified (JSON object keys
        # must be strings) and, being canonical-sorted, come out ordered.
        out.append("{")
        first = True
        for k, val in v:
            if not first:
                out.append(",")
            first = False
            _json_str(out, k if isinstance(k, str) else ("true" if k is True else "false" if k is False else str(k)))
            out.append(":")
            _dump_value(out, schema, ty[2], val, depth + 1)
        out.append("}")
    elif is_union(ty):
        # A union renders as a single-entry object: variant tag -> value.
        out.append("{")
        _json_str(out, str(v.tag))
        out.append(":")
        _dump_value(out, schema, ty[1][v.tag], v.value(), depth + 1)
        out.append("}")
    else:
        raise VeritateError("bad dump type")


def _fmt_float(x):
    # JSON has no NaN/Infinity.
    if x != x or x in (float("inf"), float("-inf")):
        return "null"
    if x == int(x):
        return str(int(x))  # match Rust's integer-valued float formatting (1.0 -> "1")
    return repr(x)


# ---------------------------------------------------------------------------
# @verit — annotate a dataclass, get a native Veritate type
# ---------------------------------------------------------------------------
#
# The "just add the dep and use your own type" path (the single-language
# convenience; for a cross-language contract, prefer a shared .verit schema
# compiled with `verit build`). Field ids are explicit — they are the wire
# contract. Enums are out of scope here (use the IDL); scalars, string, bytes,
# nested @verit structs, and lists thereof are supported.
#
#   @verit
#   @dataclass
#   class Point:
#       x: float = verit_field(1, "f64")
#       y: float = verit_field(2, "f64")
#
#   @verit                        # or @verit(mode="dense" | "packed")
#   @dataclass
#   class Order:
#       id:     int   = verit_field(1, "u64")
#       item:   str   = verit_field(2, "string")
#       origin: Point = verit_field(3, Point)             # nested struct
#       tags:   list  = verit_field(4, verit_list("string"))
#       path:   list  = verit_field(5, verit_list(Point))
#
#   buf   = Order(...).to_verit()          # INLINE by default; pass HASH_ONLY
#   order = Order.from_verit(buf)          # native dataclass back

import dataclasses as _dc


def verit_field(field_id, ty):
    """A dataclass field carrying its Veritate field id and type. `ty` is a
    scalar name ("u64", "string", "bytes", "bool", "f64", ...), a nested @verit
    class, or `verit_list(elem)`."""
    return _dc.field(default=None, metadata={"vid": field_id, "vty": ty})


def verit_list(elem):
    """A list-of-`elem` field type for `verit_field` (elem may be a scalar name,
    a @verit class, or another `verit_list`)."""
    return ("list", elem)


def _vty_to_schema(ty):
    if isinstance(ty, str):
        return ty
    if isinstance(ty, tuple) and ty and ty[0] == "list":
        return list_of(_vty_to_schema(ty[1]))
    if hasattr(ty, "_verit_name"):
        return named(ty._verit_name)
    raise VeritateError("unsupported @verit field type: %r" % (ty,))


def _vty_desc(ty):
    if isinstance(ty, tuple) and ty and ty[0] == "list":
        return ("list", _vty_desc(ty[1]))
    if hasattr(ty, "_verit_name"):
        return ("struct", ty)
    return ("leaf", None)


def _vty_classes(ty):
    if hasattr(ty, "_verit_name"):
        return [ty]
    if isinstance(ty, tuple) and ty and ty[0] == "list":
        return _vty_classes(ty[1])
    return []


def _verit_collect(cls, seen):
    if cls._verit_name in seen:
        return
    seen[cls._verit_name] = cls
    for (_attr, _id, ty) in cls._verit_fields:
        for c in _vty_classes(ty):
            _verit_collect(c, seen)


def _verit_pack(obj):
    out = {}
    for (attr, fid, desc) in obj._VERIT:
        v = getattr(obj, attr)
        if v is not None:
            out[fid] = _verit_pack_val(v, desc)
    return out


def _verit_pack_val(v, desc):
    kind, extra = desc
    if kind == "struct":
        return _verit_pack(v)
    if kind == "list":
        return [_verit_pack_val(x, extra) for x in v]
    return v


def _verit_unpack(cls, reader):
    kwargs = {}
    for (attr, fid, desc) in cls._VERIT:
        val = reader.get(fid)
        kwargs[attr] = None if val is None else _verit_unpack_val(val, desc)
    return cls(**kwargs)


def _verit_unpack_val(val, desc):
    kind, extra = desc
    if kind == "struct":
        return _verit_unpack(extra, val)
    if kind == "list":
        return [_verit_unpack_val(val.get(i), extra) for i in range(len(val))]
    return val


def _apply_verit(cls, mode):
    fields = []
    for f in _dc.fields(cls):
        if "vid" in f.metadata:
            fields.append((f.name, f.metadata["vid"], f.metadata["vty"]))
    cls._verit_name = cls.__name__
    cls._verit_fields = fields
    cls._verit_mode = mode

    seen = {}
    _verit_collect(cls, seen)
    b = SchemaBuilder()
    for name, c in seen.items():
        sf = [(fid, attr, _vty_to_schema(ty)) for (attr, fid, ty) in c._verit_fields]
        if c._verit_mode == "dense":
            b = b.add_dense_struct(name, sf)
        elif c._verit_mode == "packed":
            b = b.add_packed_struct(name, sf)
        else:
            b = b.add_struct(name, sf)
    schema = b.build(cls._verit_name)

    cls._SCHEMA = schema
    cls._SCHEMA_ID = "%032x" % schema.id
    cls._RESOLVER = Resolver.identity(schema)
    cls._VERIT = [(attr, fid, _vty_desc(ty)) for (attr, fid, ty) in fields]

    def to_verit(self, mode=INLINE):
        return encode(self._SCHEMA, _verit_pack(self), mode)

    def from_verit(inner_cls, buf):
        msg = Message.parse(buf)
        return _verit_unpack(inner_cls, msg.root(inner_cls._RESOLVER))

    cls.to_verit = to_verit
    cls.from_verit = classmethod(from_verit)
    return cls


def verit(cls=None, *, mode="sparse"):
    """Class decorator: turn a `@dataclass` whose fields use `verit_field` into a
    Veritate type with `to_verit` / `from_verit`, `_SCHEMA`, and `_SCHEMA_ID`.
    Use as `@verit` or `@verit(mode="dense" | "packed")`."""
    if cls is None:
        return lambda c: _apply_verit(c, mode)
    return _apply_verit(cls, mode)


# ---------------------------------------------------------------------------
# The `.verit` file (VRTF) — see the File Format Specification
# ---------------------------------------------------------------------------

FILE_MAGIC = b"VRTF"
FILE_VERSION = 1
FILE_HEADER_LEN = 32
FOOTER_LEN = 64
INDEX_ENTRY_LEN = 40
FIRST_RECORD_ID = 1
BUNDLE_MAGIC = b"VRSB"
BUNDLE_VERSION = 1
BUNDLE_HEADER_LEN = 12
_FILE_ALIGN = 8


def _crc32(data):
    """CRC-32 (IEEE, reflected, poly 0xEDB88320) — the footer's commit check.

    ``zlib.crc32`` is the same polynomial and convention as the Rust
    ``hash::crc32``; verified against the standard check values."""
    import zlib

    return zlib.crc32(data) & 0xFFFFFFFF


def parse_bundle(data):
    """Decode a ``VRSB`` schema bundle into ``{schema_id: Schema}``.

    Every schema is decoded from its canonical bytes and its id recomputed, so
    a tampered bundle is rejected rather than trusted."""
    if len(data) < BUNDLE_HEADER_LEN:
        raise VeritateError("schema bundle truncated")
    if data[0:4] != BUNDLE_MAGIC:
        raise VeritateError("bad schema-bundle magic")
    if data[4] != BUNDLE_VERSION:
        raise VeritateError("unsupported schema-bundle version")
    count = struct.unpack("<I", data[8:12])[0]
    out = {}
    pos = BUNDLE_HEADER_LEN
    for _ in range(count):
        if pos + 4 > len(data):
            raise VeritateError("schema bundle truncated")
        n = struct.unpack("<I", data[pos:pos + 4])[0]
        pos += 4
        if pos + n > len(data):
            raise VeritateError("schema bundle entry out of bounds")
        schema = Schema.from_canonical(data[pos:pos + n])
        out[schema.id] = schema
        pos += n
    if pos != len(data):
        raise VeritateError("trailing bytes after schema bundle")
    return out


class Record:
    """One index entry: a record's identity, extent, and schema."""

    __slots__ = ("id", "offset", "length", "schema_id")

    def __init__(self, id, offset, length, schema_id):
        self.id = id
        self.offset = offset
        self.length = length
        self.schema_id = schema_id

    def __repr__(self):
        return "Record(id=%d, offset=%d, length=%d, schema_id=%032x)" % (
            self.id, self.offset, self.length, self.schema_id)


class Footer:
    """The authoritative statement of a file's committed state (spec 7)."""

    __slots__ = ("generation", "index_offset", "schema_offset", "schema_len",
                 "record_count", "file_len", "next_record_id")

    def __init__(self, generation, index_offset, schema_offset, schema_len,
                 record_count, file_len, next_record_id):
        self.generation = generation
        self.index_offset = index_offset
        self.schema_offset = schema_offset
        self.schema_len = schema_len
        self.record_count = record_count
        self.file_len = file_len
        self.next_record_id = next_record_id


def _decode_footer_at(buf, at):
    """A footer candidate at absolute offset ``at``, or None.

    Accepted only if the trailing magic, the CRC, the zero reserved field, and
    the self-referential ``file_len == at + FOOTER_LEN`` all agree. That last
    check pins a footer to its own position, so ``VRTF`` bytes occurring inside
    record data cannot be mistaken for one (spec 7.2)."""
    f = buf[at:at + FOOTER_LEN]
    if len(f) != FOOTER_LEN:
        return None
    if f[60:64] != FILE_MAGIC:
        return None
    if struct.unpack("<I", f[56:60])[0] != _crc32(f[0:56]):
        return None
    if struct.unpack("<Q", f[48:56])[0] != 0:
        return None
    file_len = struct.unpack("<Q", f[32:40])[0]
    if file_len != at + FOOTER_LEN:
        return None
    generation, index_offset, schema_offset = struct.unpack("<QQQ", f[0:24])
    schema_len, record_count = struct.unpack("<II", f[24:32])
    next_record_id = struct.unpack("<Q", f[40:48])[0]
    return Footer(generation, index_offset, schema_offset, schema_len,
                  record_count, file_len, next_record_id)


class FileView:
    """A read-only, zero-copy view over a ``.verit`` file image.

    ``open`` validates the header, footer, schema section, and **every** index
    entry up front, so each later ``get`` is a bounds-free slice. Records are
    returned as ``memoryview`` slices of the image — no copy.

    A ``.verit`` file is self-contained: it carries the schemas for its own
    records, so nothing outside the bytes is needed to read one."""

    def __init__(self, buf):
        buf = memoryview(buf) if not isinstance(buf, memoryview) else buf
        self.buf = buf
        self._check_header()
        if len(buf) < FILE_HEADER_LEN + FOOTER_LEN:
            raise VeritateError("truncated")

        self.footer = self._find_footer()
        f = self.footer

        # --- geometry (spec 6, 7) ---
        if f.file_len > len(buf):
            raise VeritateError("bad .verit file: footer claims more bytes than the image has")
        if f.schema_offset % _FILE_ALIGN or f.index_offset % _FILE_ALIGN:
            raise VeritateError("bad .verit file: misaligned schema or index offset")
        if f.schema_offset < FILE_HEADER_LEN:
            raise VeritateError("bad .verit file: schema section overlaps the header")
        schema_end = f.schema_offset + f.schema_len
        if schema_end > f.index_offset:
            raise VeritateError("bad .verit file: schema section overlaps the index")
        # `record_count` is attacker-controlled: proven by arithmetic before
        # anything is allocated or indexed (spec 10).
        index_end = f.index_offset + f.record_count * INDEX_ENTRY_LEN
        if index_end != f.file_len - FOOTER_LEN:
            raise VeritateError("bad .verit file: index does not end at the footer")

        self.schemas = parse_bundle(bytes(buf[f.schema_offset:schema_end]))

        # --- every entry, once (spec 6) ---
        prev_id = 0
        for i in range(f.record_count):
            r = self.record(i)
            if r.id == 0:
                raise VeritateError("bad .verit file: record id 0 is reserved")
            if r.id <= prev_id:
                raise VeritateError("bad .verit file: record ids are not strictly ascending")
            prev_id = r.id
            if r.offset % _FILE_ALIGN:
                raise VeritateError("bad .verit file: misaligned record")
            if r.offset < FILE_HEADER_LEN:
                raise VeritateError("bad .verit file: record overlaps the header")
            if r.offset + r.length > f.schema_offset:
                raise VeritateError("bad .verit file: record outside the record region")
            if r.schema_id not in self.schemas:
                raise VeritateError(
                    "bad .verit file: index references schema %032x, which its schema "
                    "section does not contain" % r.schema_id)
        if f.next_record_id <= prev_id:
            raise VeritateError(
                "bad .verit file: next_record_id does not exceed every record id")

    # -- construction ------------------------------------------------------

    @staticmethod
    def open(buf):
        return FileView(buf)

    @staticmethod
    def open_path(path):
        with open(path, "rb") as fh:
            return FileView(fh.read())

    def _check_header(self):
        buf = self.buf
        if len(buf) < FILE_HEADER_LEN:
            raise VeritateError("truncated")
        if buf[0:4] != FILE_MAGIC:
            if buf[0:4] == b"VRTC":
                raise VeritateError(
                    "bad .verit file: this is a deprecated .vertc container")
            raise VeritateError("bad .verit file: bad magic (not a .verit file)")
        if buf[4] != FILE_VERSION:
            raise VeritateError("bad .verit file: unsupported .verit file version")
        if buf[5] != 0 or struct.unpack("<H", buf[6:8])[0] != 0:
            raise VeritateError("bad .verit file: nonzero reserved header field")
        required = struct.unpack("<I", buf[8:12])[0]
        if required:
            raise VeritateError(
                ".verit file requires feature bits 0x%08x this build does not implement"
                % required)
        # buf[12:16] is optional_features: unknown bits are ignored by design.
        if struct.unpack("<Q", buf[16:24])[0] or struct.unpack("<Q", buf[24:32])[0]:
            raise VeritateError("bad .verit file: nonzero reserved header field")

    def _find_footer(self):
        """Scan back from the end over 8-aligned offsets for the newest valid
        footer. An intact file resolves on the first candidate; one torn
        mid-commit transparently opens at the previous generation (spec 7.2)."""
        pos = (len(self.buf) - FOOTER_LEN) & ~(_FILE_ALIGN - 1)
        while True:
            f = _decode_footer_at(self.buf, pos)
            if f is not None:
                return f
            if pos < FILE_HEADER_LEN + _FILE_ALIGN:
                raise VeritateError("no valid footer in .verit file")
            pos -= _FILE_ALIGN

    # -- file-level facts --------------------------------------------------

    def __len__(self):
        return self.footer.record_count

    def is_empty(self):
        return self.footer.record_count == 0

    @property
    def generation(self):
        return self.footer.generation

    @property
    def next_record_id(self):
        return self.footer.next_record_id

    @property
    def file_len(self):
        return self.footer.file_len

    # -- records -----------------------------------------------------------

    def record(self, i):
        if i < 0 or i >= self.footer.record_count:
            raise VeritateError("list index out of bounds")
        base = self.footer.index_offset + i * INDEX_ENTRY_LEN
        rid, offset, length = struct.unpack("<QQQ", self.buf[base:base + 24])
        lo, hi = struct.unpack("<QQ", self.buf[base + 24:base + 40])
        return Record(rid, offset, length, lo | (hi << 64))

    def records(self):
        return [self.record(i) for i in range(len(self))]

    def get(self, i):
        """The raw message bytes of record ``i``, borrowing the image."""
        r = self.record(i)
        return self.buf[r.offset:r.offset + r.length]

    def schema_id(self, i):
        """Read from the index — no record bytes are touched, so filtering a
        large file by type stays in one contiguous region."""
        return self.record(i).schema_id

    def schema(self, i):
        return self.schemas[self.schema_id(i)]

    def message(self, i):
        return Message.parse(bytes(self.get(i)))

    def find_by_id(self, record_id):
        """The position of the record with this id, or None.

        A binary search: ids ascend with the index (appends are monotonic, and
        neither removal nor compaction reorders), and ``open`` proved it."""
        lo, hi = 0, len(self)
        while lo < hi:
            mid = (lo + hi) // 2
            mid_id = self.record(mid).id
            if mid_id == record_id:
                return mid
            if mid_id < record_id:
                lo = mid + 1
            else:
                hi = mid
        return None

    def get_by_id(self, record_id):
        i = self.find_by_id(record_id)
        if i is None:
            raise VeritateError("list index out of bounds")
        return self.get(i)

    def records_after(self, record_id):
        """Every record whose id is greater than ``record_id``, in order — a
        tailing reader's "everything since my checkpoint". Pass 0 for all."""
        lo, hi = 0, len(self)
        while lo < hi:
            mid = (lo + hi) // 2
            if self.record(mid).id <= record_id:
                lo = mid + 1
            else:
                hi = mid
        return [self.record(i) for i in range(lo, len(self))]

    # -- reading through a schema -----------------------------------------

    def resolver_for(self, i, reader_schema):
        """Builds a resolver on every call. Resolution is a per-schema-pair
        cost, so use ``resolvers()`` when looping over a large file."""
        writer = self.schema(i)
        return Resolver(writer, reader_schema)

    def resolvers(self, reader_schema):
        """Resolve every schema this file's records use into ``reader_schema``,
        once each: ``{schema_id: Resolver}``.

        Schemas that do not resolve are simply absent, so a reader can walk a
        mixed-schema file and skip what is not for it."""
        out = {}
        for r in self.records():
            if r.schema_id in out:
                continue
            try:
                out[r.schema_id] = Resolver(self.schemas[r.schema_id], reader_schema)
            except VeritateError:
                pass
        return out

    def dump_json(self, i):
        """Render record ``i`` as JSON using only this file's bytes."""
        schema = self.schema(i)
        msg = self.message(i)
        if msg.schema_id != schema.id:
            raise VeritateError("schema id mismatch")
        resolver = Resolver.identity(schema)
        root = msg.root_bounded(resolver, Budget(msg.suggested_budget()))
        out = []
        _dump_struct(out, schema, root, 0)
        return "".join(out)


def to_bundle(schemas):
    """Serialize ``{schema_id: Schema}`` (or an iterable of Schema) into a
    ``VRSB`` bundle. Entries are ordered by id, so the bytes are deterministic
    and independent of insertion order."""
    if isinstance(schemas, dict):
        items = schemas.values()
    else:
        items = schemas
    by_id = {s.id: s for s in items}
    out = bytearray()
    out += BUNDLE_MAGIC
    out.append(BUNDLE_VERSION)
    out += b"\x00\x00\x00"
    out += struct.pack("<I", len(by_id))
    for sid in sorted(by_id):
        canonical = by_id[sid].canonical
        out += struct.pack("<I", len(canonical))
        out += canonical
    return bytes(out)


def _align_up(x):
    return (x + _FILE_ALIGN - 1) & ~(_FILE_ALIGN - 1)


def _encode_footer(generation, index_offset, schema_offset, schema_len,
                   record_count, file_len, next_record_id):
    f = bytearray(FOOTER_LEN)
    struct.pack_into("<QQQ", f, 0, generation, index_offset, schema_offset)
    struct.pack_into("<II", f, 24, schema_len, record_count)
    struct.pack_into("<Q", f, 32, file_len)
    struct.pack_into("<Q", f, 40, next_record_id)
    # f[48:56] reserved, stays zero.
    struct.pack_into("<I", f, 56, _crc32(bytes(f[0:56])))
    f[60:64] = FILE_MAGIC
    return bytes(f)


def _file_header():
    h = bytearray(FILE_HEADER_LEN)
    h[0:4] = FILE_MAGIC
    h[4] = FILE_VERSION
    return bytes(h)


def _commit_tail(index, schemas, tail_start, generation, next_record_id):
    """Schema section, index, and footer for a set of records already placed
    below ``tail_start``. Shared by FileBuilder and FileWriter so the in-memory
    and on-disk writers cannot produce different bytes."""
    live = {}
    for r in index:
        if r.schema_id not in schemas:
            raise VeritateError("schema %032x missing for record %d" % (r.schema_id, r.id))
        live[r.schema_id] = schemas[r.schema_id]
    section = to_bundle(live)

    schema_offset = tail_start
    index_offset = _align_up(schema_offset + len(section))
    file_len = index_offset + len(index) * INDEX_ENTRY_LEN + FOOTER_LEN

    tail = bytearray(section)
    tail += b"\x00" * (index_offset - schema_offset - len(section))
    for r in index:
        tail += struct.pack("<QQQ", r.id, r.offset, r.length)
        tail += struct.pack("<QQ", r.schema_id & 0xFFFFFFFFFFFFFFFF, r.schema_id >> 64)
    footer = _encode_footer(generation, index_offset, schema_offset, len(section),
                            len(index), file_len, next_record_id)
    return bytes(tail), footer, file_len


class FileBuilder:
    """Build a complete generation-1 ``.verit`` file in memory.

    Deterministic: the same records added in the same order always produce the
    same bytes, which is what makes it the reference writer the golden corpus is
    checked against (spec 11.5)."""

    def __init__(self):
        self.buf = bytearray(_file_header())
        self.index = []
        self.schemas = {}
        self.next_id = FIRST_RECORD_ID

    def append(self, schema, value):
        """Encode ``value`` against ``schema`` and append it, returning its
        record id. Written hash-only — the schema goes to the file's schema
        section once, however many records use it."""
        return self.append_message(schema, encode(schema, value, HASH_ONLY))

    def append_message(self, schema, data):
        return self.append_message_with_id(schema, data, self.next_id)

    def append_message_with_id(self, schema, data, record_id):
        """Append under an explicit id — the compaction path, where ids are
        preserved rather than reassigned. Ids must ascend strictly."""
        if record_id < self.next_id:
            raise VeritateError("record ids must be strictly ascending")
        msg = Message.parse(bytes(data))
        if msg.schema_id != schema.id:
            raise VeritateError("schema id mismatch")
        self.schemas[schema.id] = schema
        return self._push(data, schema.id, record_id)

    def append_self_describing(self, data):
        """Append an inline-schema message, lifting its schema out of it."""
        msg = Message.parse(bytes(data))
        schema = msg.writer_schema()
        if schema is None:
            raise VeritateError("message carries no inline schema")
        self.schemas[schema.id] = schema
        return self._push(data, schema.id, self.next_id)

    def _push(self, data, schema_id, record_id):
        offset = _align_up(len(self.buf))
        self.buf += b"\x00" * (offset - len(self.buf))
        self.buf += bytes(data)
        self.index.append(Record(record_id, offset, len(data), schema_id))
        self.next_id = record_id + 1
        return record_id

    def reserve_next_record_id(self, n):
        """Ensure the finished file's ``next_record_id`` is at least ``n`` —
        how compaction carries the id counter across a rewrite so a purged
        record's id is never reissued."""
        self.next_id = max(self.next_id, n)
        return self

    def __len__(self):
        return len(self.index)

    def finish(self):
        tail_start = _align_up(len(self.buf))
        self.buf += b"\x00" * (tail_start - len(self.buf))
        tail, footer, file_len = _commit_tail(
            self.index, self.schemas, tail_start, 1, self.next_id)
        self.buf += tail
        self.buf += footer
        assert len(self.buf) == file_len
        return bytes(self.buf)


class FileWriter:
    """A ``.verit`` file on disk, mutated by crash-safe append-only commits.

    ``append`` and the removal methods stage changes; ``commit`` makes them
    durable and atomic. A crash mid-commit rolls the file back to the previous
    generation, so a batch of appends and removals is a transaction.

    One writer at a time; concurrent readers need no coordination."""

    def __init__(self, path, generation, committed_len, next_record_id, slots,
                 staged, schemas):
        self.path = path
        self.generation = generation
        self.committed_len = committed_len
        self.next_record_id = next_record_id
        self._slots = slots      # list of [id, offset|None, length|None, schema_id, staged_ix]
        self._staged = staged
        self.schemas = schemas

    # -- construction ------------------------------------------------------

    @staticmethod
    def create(path):
        with open(path, "wb") as fh:
            fh.write(_file_header())
        w = FileWriter(path, 0, FILE_HEADER_LEN, FIRST_RECORD_ID, [], [], {})
        w.commit()
        return w

    @staticmethod
    def open(path):
        """Open an existing file, recovering the newest valid commit. Any
        uncommitted tail from a crash is left in place until the next commit
        truncates it, so opening never destroys evidence."""
        with open(path, "rb") as fh:
            image = fh.read()
        view = FileView.open(image)
        slots = [[r.id, r.offset, r.length, r.schema_id, None] for r in view.records()]
        return FileWriter(path, view.generation, view.file_len, view.next_record_id,
                          slots, [], dict(view.schemas))

    @staticmethod
    def open_or_create(path):
        return FileWriter.open(path) if os.path.exists(path) else FileWriter.create(path)

    # -- staging -----------------------------------------------------------

    def append(self, schema, value):
        """Stage a record, returning the id it was assigned. The id is stable
        from this moment — it is what a consumer should checkpoint against."""
        return self.append_message(schema, encode(schema, value, HASH_ONLY))

    def append_message(self, schema, data):
        msg = Message.parse(bytes(data))
        if msg.schema_id != schema.id:
            raise VeritateError("schema id mismatch")
        self.schemas[schema.id] = schema
        return self._stage(bytes(data), schema.id)

    def append_self_describing(self, data):
        msg = Message.parse(bytes(data))
        schema = msg.writer_schema()
        if schema is None:
            raise VeritateError("message carries no inline schema")
        self.schemas[schema.id] = schema
        return self._stage(bytes(data), schema.id)

    def _stage(self, data, schema_id):
        rid = self.next_record_id
        self.next_record_id += 1
        self._staged.append(data)
        self._slots.append([rid, None, None, schema_id, len(self._staged) - 1])
        return rid

    def remove_id(self, record_id):
        """Stage the removal of a record by id — the safe removal, since an id
        does not shift when its neighbours go away.

        Removal UNLINKS; it does not erase. The bytes stay in the file and
        remain recoverable until ``compact`` rewrites it (spec 8.2)."""
        for i, s in enumerate(self._slots):
            if s[0] == record_id:
                del self._slots[i]
                return self
        raise VeritateError("list index out of bounds")

    def remove_ids(self, ids):
        """Stage removal of every listed id, returning how many were live.
        Unknown ids are ignored, so this is idempotent."""
        doomed = set(ids)
        before = len(self._slots)
        self._slots = [s for s in self._slots if s[0] not in doomed]
        return before - len(self._slots)

    def retain(self, keep):
        """Keep only records for which ``keep(id, schema_id)`` is true."""
        before = len(self._slots)
        self._slots = [s for s in self._slots if keep(s[0], s[3])]
        return before - len(self._slots)

    def purge_ids(self, ids):
        """Remove every listed id AND erase it — one commit, then one
        compaction. The call to reach for when the data has to actually go."""
        removed = self.remove_ids(ids)
        self.commit()
        self.compact()
        return removed

    def __len__(self):
        return len(self._slots)

    def ids(self):
        return [s[0] for s in self._slots]

    def pending(self):
        return len(self._staged)

    # -- committing --------------------------------------------------------

    def commit(self):
        """Make every staged change durable and atomic (spec 7.1)."""
        with open(self.path, "r+b") as fh:
            # 1. Discard any uncommitted tail from an earlier crash.
            fh.truncate(self.committed_len)
            fh.seek(self.committed_len)

            # 2. Place staged records, 8-aligned, after the last committed byte.
            cursor = self.committed_len
            body = bytearray()
            index = []
            for s in self._slots:
                rid, offset, length, schema_id, staged_ix = s
                if staged_ix is None:
                    index.append(Record(rid, offset, length, schema_id))
                    continue
                data = self._staged[staged_ix]
                offset = _align_up(cursor)
                body += b"\x00" * (offset - self.committed_len - len(body))
                body += data
                cursor = offset + len(data)
                index.append(Record(rid, offset, len(data), schema_id))

            # 3-4. Schema section and index, both rewritten in full.
            tail_start = _align_up(cursor)
            body += b"\x00" * (tail_start - self.committed_len - len(body))
            generation = self.generation + 1
            tail, footer, file_len = _commit_tail(
                index, self.schemas, tail_start, generation, self.next_record_id)
            body += tail

            fh.write(body)
            # 5. Everything the footer will point at is durable BEFORE the
            #    footer exists. Skipping this is the one way this design
            #    corrupts a file.
            fh.flush()
            os.fsync(fh.fileno())

            # 6-7. The footer is the commit point.
            fh.write(footer)
            fh.flush()
            os.fsync(fh.fileno())

        self._slots = [[r.id, r.offset, r.length, r.schema_id, None] for r in index]
        self._staged = []
        self.generation = generation
        self.committed_len = file_len
        return generation

    def compact(self):
        """Rewrite with only live records, at generation 1 — the only operation
        that reclaims space, and the only one that ERASES removed records.

        Record ids and the id counter are preserved, so a consumer's checkpoint
        stays valid; positions are not. Performed out of place, then renamed, so
        a crash during compaction leaves the original intact."""
        if self._staged:
            self.commit()
        with open(self.path, "rb") as fh:
            image = fh.read()
        view = FileView.open(image)

        b = FileBuilder()
        for i in range(len(view)):
            r = view.record(i)
            b.append_message_with_id(view.schemas[r.schema_id], bytes(view.get(i)), r.id)
        b.reserve_next_record_id(self.next_record_id)
        out = b.finish()

        tmp = self.path + ".compact"
        with open(tmp, "wb") as fh:
            fh.write(out)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)

        fresh = FileWriter.open(self.path)
        self.generation = fresh.generation
        self.committed_len = fresh.committed_len
        self.next_record_id = fresh.next_record_id
        self._slots = fresh._slots
        self._staged = []
        self.schemas = fresh.schemas
