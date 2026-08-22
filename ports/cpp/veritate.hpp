// Veritate — C++17 header-only reference implementation.
//
// A third independent implementation of the Veritate wire format (see
// the wire specification), interoperating byte-for-byte with the Rust and Python ports:
// identical canonical schema bytes, identical 128-bit SHA-256 schema ids, and
// identical message bytes for the same value in the same field order.
//
// Standard library only. Reads are zero-copy for data: strings come back as
// std::string_view and bytes as a (ptr,len) view into the message buffer; no
// copy or allocation for scalar/string/bytes reads. (Nested struct/list reads
// allocate only a small handle.)
//
//   #include "veritate.hpp"   // one header, no build step beyond your own

#pragma once

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace veritate {

struct Error : std::runtime_error {
    explicit Error(const std::string& m) : std::runtime_error(m) {}
};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

static constexpr const char* MESSAGE_MAGIC = "VRT2";
static constexpr const char* SCHEMA_MAGIC = "VSC1";
static constexpr uint16_t FLAG_INLINE_SCHEMA = 1;
static constexpr size_t HEADER_LEN = 32;
static constexpr uint32_t MAX_TYPE_DEPTH = 64;
static constexpr uint32_t MAX_DUMP_DEPTH = 128;
// Bounds pair/compat recursion so a hostile schema with a long acyclic chain of
// distinct structs throws a typed Error instead of overflowing the stack.
// Mirrors the Rust MAX_RESOLVE_DEPTH.
static constexpr uint32_t MAX_RESOLVE_DEPTH = 128;

enum class Mode { Sparse, Dense, Packed };
enum class SchemaMode { Inline, HashOnly };

// Validate a UTF-8 byte sequence (RFC 3629). A string field or schema name with
// invalid UTF-8 is untrusted-input corruption and must surface as a typed Error,
// never a silently-accepted bad string (the wire spec 5).
inline bool valid_utf8(const uint8_t* s, size_t n) {
    size_t i = 0;
    while (i < n) {
        uint8_t c = s[i];
        size_t extra;
        uint32_t cp, lo, hi;
        if (c < 0x80) { i++; continue; }
        else if ((c & 0xE0) == 0xC0) { extra = 1; cp = c & 0x1F; lo = 0x80; hi = 0x7FF; }
        else if ((c & 0xF0) == 0xE0) { extra = 2; cp = c & 0x0F; lo = 0x800; hi = 0xFFFF; }
        else if ((c & 0xF8) == 0xF0) { extra = 3; cp = c & 0x07; lo = 0x10000; hi = 0x10FFFF; }
        else return false;
        if (i + 1 + extra > n) return false; // need `extra` continuation bytes
        for (size_t k = 1; k <= extra; k++) {
            uint8_t cc = s[i + k];
            if ((cc & 0xC0) != 0x80) return false;
            cp = (cp << 6) | (cc & 0x3F);
        }
        if (cp < lo || cp > hi) return false;              // overlong / out of range
        if (cp >= 0xD800 && cp <= 0xDFFF) return false;     // UTF-16 surrogate half
        i += 1 + extra;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Little-endian byte helpers (endianness-safe: explicit shifts)
// ---------------------------------------------------------------------------

inline void push_uint(std::vector<uint8_t>& b, uint64_t v, int n) {
    for (int i = 0; i < n; i++) b.push_back(uint8_t(v >> (8 * i)));
}
inline void put_uint(std::vector<uint8_t>& b, size_t at, uint64_t v, int n) {
    for (int i = 0; i < n; i++) b[at + i] = uint8_t(v >> (8 * i));
}
inline uint64_t get_uint(const uint8_t* b, size_t off, int n) {
    uint64_t v = 0;
    for (int i = 0; i < n; i++) v |= uint64_t(b[off + i]) << (8 * i);
    return v;
}
inline uint32_t f32_bits(float f) {
    uint32_t u;
    std::memcpy(&u, &f, 4);
    return u;
}
inline float bits_f32(uint32_t u) {
    float f;
    std::memcpy(&f, &u, 4);
    return f;
}
inline uint64_t f64_bits(double d) {
    uint64_t u;
    std::memcpy(&u, &d, 8);
    return u;
}
inline double bits_f64(uint64_t u) {
    double d;
    std::memcpy(&d, &u, 8);
    return d;
}
inline int popcount64(uint64_t x) { return __builtin_popcountll(x); }

// ---------------------------------------------------------------------------
// SHA-256 (FIPS 180-4), zero-dependency. schema id = first 128 bits.
// ---------------------------------------------------------------------------

inline std::array<uint8_t, 32> sha256(const uint8_t* input, size_t len) {
    static const uint32_t K[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2};
    uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                     0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

    std::vector<uint8_t> msg(input, input + len);
    uint64_t bitlen = uint64_t(len) * 8;
    msg.push_back(0x80);
    while (msg.size() % 64 != 56) msg.push_back(0);
    for (int i = 7; i >= 0; i--) msg.push_back(uint8_t(bitlen >> (8 * i)));

    auto rotr = [](uint32_t x, int n) { return (x >> n) | (x << (32 - n)); };
    uint32_t w[64];
    for (size_t off = 0; off < msg.size(); off += 64) {
        for (int i = 0; i < 16; i++)
            w[i] = (uint32_t(msg[off + i * 4]) << 24) | (uint32_t(msg[off + i * 4 + 1]) << 16) |
                   (uint32_t(msg[off + i * 4 + 2]) << 8) | uint32_t(msg[off + i * 4 + 3]);
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; i++) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ (~e & g);
            uint32_t t1 = hh + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    std::array<uint8_t, 32> out{};
    for (int i = 0; i < 8; i++)
        for (int j = 0; j < 4; j++) out[i * 4 + j] = uint8_t(h[i] >> (24 - 8 * j));
    return out;
}

// The 128-bit id, stored big-endian (== the u128 value; hex reads left-to-right).
using Id = std::array<uint8_t, 16>;

inline Id schema_id(const std::vector<uint8_t>& canonical) {
    auto digest = sha256(canonical.data(), canonical.size());
    Id id{};
    std::memcpy(id.data(), digest.data(), 16);
    return id;
}
inline std::string id_hex(const Id& id) {
    static const char* hexd = "0123456789abcdef";
    std::string s;
    s.reserve(32);
    for (uint8_t byte : id) {
        s.push_back(hexd[byte >> 4]);
        s.push_back(hexd[byte & 0xf]);
    }
    return s;
}
inline Id id_from_hex(const std::string& h) {
    if (h.size() != 32) throw Error("bad id hex");
    Id id{};
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        throw Error("bad hex digit");
    };
    for (int i = 0; i < 16; i++) id[i] = uint8_t((nib(h[2 * i]) << 4) | nib(h[2 * i + 1]));
    return id;
}

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

struct Type {
    enum Kind {
        Bool, U8, U16, U32, U64, I8, I16, I32, I64, F32, F64, String, Bytes, Struct, Enum, List, Map, Union
    } kind;
    uint16_t index = 0;             // Struct / Enum
    std::shared_ptr<Type> elem;     // List element, or Map key
    std::shared_ptr<Type> val;      // Map value
    std::vector<Type> variants;     // Union

    static Type scalar(Kind k) { return Type{k, 0, nullptr, nullptr, {}}; }
    static Type make_struct(uint16_t i) { return Type{Struct, i, nullptr, nullptr, {}}; }
    static Type make_enum(uint16_t i) { return Type{Enum, i, nullptr, nullptr, {}}; }
    static Type list(Type e) { return Type{List, 0, std::make_shared<Type>(std::move(e)), nullptr, {}}; }
    static Type make_map(Type k, Type v) {
        return Type{Map, 0, std::make_shared<Type>(std::move(k)), std::make_shared<Type>(std::move(v)), {}};
    }
    static Type make_union(std::vector<Type> vs) {
        Type t{Union, 0, nullptr, nullptr, {}};
        t.variants = std::move(vs);
        return t;
    }

    bool is_num() const { return kind >= U8 && kind <= F64; }
    // Legal map key types: ones with a total canonical order.
    bool is_valid_map_key() const {
        return kind == Bool || (kind >= U8 && kind <= I64) || kind == String || kind == Enum;
    }
};

inline std::pair<uint32_t, uint32_t> slot_size_align(const Type& t) {
    switch (t.kind) {
        case Type::Bool: case Type::U8: case Type::I8: return {1, 1};
        case Type::U16: case Type::I16: return {2, 2};
        case Type::U32: case Type::I32: case Type::F32: case Type::Enum: return {4, 4};
        case Type::U64: case Type::I64: case Type::F64: return {8, 8};
        default: return {4, 4};  // string / bytes / list / struct -> u32 offset slot
    }
}

// ---------------------------------------------------------------------------
// Schema model
// ---------------------------------------------------------------------------

struct FieldDef {
    uint16_t id;
    std::string name;
    Type ty;
    bool has_default = false;
    uint64_t default_bits = 0;  // scalar default value's low bytes (see default_size)
};

// Byte width of a scalar default for `ty`, or 0 if `ty` cannot carry one.
inline size_t default_size(const Type& ty) {
    switch (ty.kind) {
        case Type::Bool: case Type::U8: case Type::I8: return 1;
        case Type::U16: case Type::I16: return 2;
        case Type::U32: case Type::I32: case Type::F32: case Type::Enum: return 4;
        case Type::U64: case Type::I64: case Type::F64: return 8;
        default: return 0;
    }
}
struct StructDef {
    std::string name;
    std::vector<FieldDef> fields;  // sorted by id
    Mode mode;
    bool is_dense() const { return mode == Mode::Dense; }
    bool is_packed() const { return mode == Mode::Packed; }
};
struct EnumDef {
    std::string name;
    std::vector<std::pair<uint32_t, std::string>> variants;  // sorted by value
    const std::string* name_of(uint32_t v) const {
        for (auto& kv : variants)
            if (kv.first == v) return &kv.second;
        return nullptr;
    }
};
struct TypeDef {
    bool is_struct;
    StructDef st;
    EnumDef en;
    const std::string& name() const { return is_struct ? st.name : en.name; }
};

// Layouts
struct FixedLayout {
    uint32_t bitmap_bytes;
    std::vector<uint32_t> slots;
    uint32_t size, align;
    bool dense;
};
struct PackedField {
    uint32_t size, align;
    int cls;
    uint64_t same_low_mask;
};
struct PackedLayout {
    uint32_t bitmap_bytes, data_start, align;
    std::vector<PackedField> fields;
    std::array<uint64_t, 4> class_masks;

    uint32_t field_offset(uint64_t bitmap, size_t pos) const {
        static const uint32_t CS[4] = {8, 4, 2, 1};
        const PackedField& f = fields[pos];
        uint32_t off = data_start;
        for (int k = 0; k < f.cls; k++)
            off += uint32_t(popcount64(bitmap & class_masks[k])) * CS[k];
        off += uint32_t(popcount64(bitmap & f.same_low_mask)) * f.size;
        return off;
    }
    uint32_t block_size(uint64_t bitmap) const {
        static const uint32_t CS[4] = {8, 4, 2, 1};
        uint32_t off = data_start;
        for (int k = 0; k < 4; k++)
            off += uint32_t(popcount64(bitmap & class_masks[k])) * CS[k];
        return (off + align - 1) & ~(align - 1);
    }
};
struct Layout {
    bool packed;
    FixedLayout fixed;
    PackedLayout pk;
};

inline uint32_t align_up(uint32_t x, uint32_t a) { return (x + a - 1) & ~(a - 1); }

inline int class_index(uint32_t size) {
    switch (size) {
        case 8: return 0;
        case 4: return 1;
        case 2: return 2;
        default: return 3;
    }
}

inline FixedLayout compute_fixed(const std::vector<FieldDef>& fields, bool dense) {
    size_t n = fields.size();
    uint32_t bitmap_bytes = dense ? 0 : uint32_t((n + 7) / 8);
    std::vector<size_t> order(n);
    for (size_t i = 0; i < n; i++) order[i] = i;
    std::sort(order.begin(), order.end(), [&](size_t a, size_t b) {
        auto aa = slot_size_align(fields[a].ty).second;
        auto ba = slot_size_align(fields[b].ty).second;
        if (aa != ba) return aa > ba;
        return fields[a].id < fields[b].id;
    });
    uint32_t cursor = bitmap_bytes, max_align = 1;
    std::vector<uint32_t> slots(n, 0);
    for (size_t i : order) {
        auto sa = slot_size_align(fields[i].ty);
        max_align = std::max(max_align, sa.second);
        cursor = align_up(cursor, sa.second);
        slots[i] = cursor;
        cursor += sa.first;
    }
    return FixedLayout{bitmap_bytes, slots, align_up(cursor, max_align), max_align, dense};
}

inline PackedLayout compute_packed(const std::vector<FieldDef>& fields) {
    size_t n = fields.size();
    uint32_t bitmap_bytes = uint32_t((n + 7) / 8);
    std::array<uint64_t, 4> class_masks{0, 0, 0, 0};
    std::vector<std::array<uint32_t, 3>> sa(n);  // size, align, cls
    uint32_t max_align = 1;
    for (size_t p = 0; p < n; p++) {
        auto s = slot_size_align(fields[p].ty);
        max_align = std::max(max_align, s.second);
        int cls = class_index(s.first);
        class_masks[cls] |= uint64_t(1) << p;
        sa[p] = {s.first, s.second, uint32_t(cls)};
    }
    uint32_t align = max_align;
    uint32_t data_start = align_up(bitmap_bytes, align);
    std::vector<PackedField> pf(n);
    for (size_t p = 0; p < n; p++) {
        uint64_t low = p ? ((uint64_t(1) << p) - 1) : 0;
        pf[p] = PackedField{sa[p][0], sa[p][1], int(sa[p][2]), class_masks[sa[p][2]] & low};
    }
    return PackedLayout{bitmap_bytes, data_start, align, pf, class_masks};
}

// Layout of one map<K, V> entry: a dense 2-field {key(0), value(1)} struct, so
// key/value offsets, stride, and alignment come from K and V alone.
inline FixedLayout map_entry_layout(const Type& key, const Type& value) {
    return compute_fixed({FieldDef{0, "", key}, FieldDef{1, "", value}}, true);
}

// Byte offset of a union's payload within its block: u32 tag at 0, then the
// payload at its natural alignment.
inline uint32_t union_payload_offset(const Type& variant) {
    return align_up(4, slot_size_align(variant).second);
}

class Schema;
Schema decode_canonical(const std::vector<uint8_t>& data);

class Schema {
public:
    std::vector<TypeDef> types;
    uint16_t root;
    std::vector<uint8_t> canonical;
    Id id;
    std::vector<std::shared_ptr<Layout>> layouts;

    Schema() : root(0) {}
    Schema(std::vector<TypeDef> t, uint16_t r);

    const StructDef& struct_def(uint16_t i) const {
        if (!types[i].is_struct) throw Error("type is not a struct");
        return types[i].st;
    }
    const EnumDef& enum_def(uint16_t i) const {
        if (types[i].is_struct) throw Error("type is not an enum");
        return types[i].en;
    }
    const Layout& layout(uint16_t i) const { return *layouts[i]; }

    static Schema from_canonical(const std::vector<uint8_t>& data) { return decode_canonical(data); }
};

// --- canonical encoding ---

inline void enc_name(std::vector<uint8_t>& out, const std::string& s) {
    push_uint(out, s.size(), 2);
    out.insert(out.end(), s.begin(), s.end());
}
inline void enc_type(std::vector<uint8_t>& out, const Type& t) {
    static const uint8_t codes[] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                    0x08, 0x09, 0x0A, 0x0B, 0x10, 0x11};
    if (t.kind <= Type::Bytes) {
        out.push_back(codes[t.kind]);
    } else if (t.kind == Type::Struct) {
        out.push_back(0x20);
        push_uint(out, t.index, 2);
    } else if (t.kind == Type::Enum) {
        out.push_back(0x21);
        push_uint(out, t.index, 2);
    } else if (t.kind == Type::List) {
        out.push_back(0x22);
        enc_type(out, *t.elem);
    } else if (t.kind == Type::Map) {
        out.push_back(0x23);
        enc_type(out, *t.elem);
        enc_type(out, *t.val);
    } else {  // Union
        out.push_back(0x24);
        push_uint(out, t.variants.size(), 2);
        for (auto& vt : t.variants) enc_type(out, vt);
    }
}
inline uint8_t kind_byte(Mode m) {
    return m == Mode::Sparse ? 0 : (m == Mode::Dense ? 2 : 3);
}
inline std::vector<uint8_t> encode_canonical(const std::vector<TypeDef>& types, uint16_t root) {
    std::vector<uint8_t> out(SCHEMA_MAGIC, SCHEMA_MAGIC + 4);
    push_uint(out, types.size(), 2);
    for (auto& t : types) {
        if (t.is_struct) {
            out.push_back(kind_byte(t.st.mode));
            enc_name(out, t.st.name);
            push_uint(out, t.st.fields.size(), 2);
            for (auto& f : t.st.fields) {
                push_uint(out, f.id, 2);
                enc_name(out, f.name);
                enc_type(out, f.ty);
            }
        } else {
            out.push_back(1);
            enc_name(out, t.en.name);
            push_uint(out, t.en.variants.size(), 2);
            for (auto& v : t.en.variants) {
                push_uint(out, v.first, 4);
                enc_name(out, v.second);
            }
        }
    }
    push_uint(out, root, 2);
    // Defaults section — appended only if some field has a default, so a schema
    // without defaults is byte-identical to the pre-defaults format.
    std::vector<std::tuple<uint16_t, uint16_t, const Type*, uint64_t>> defaults;
    for (size_t ti = 0; ti < types.size(); ti++)
        if (types[ti].is_struct)
            for (auto& f : types[ti].st.fields)
                if (f.has_default)
                    defaults.push_back({uint16_t(ti), f.id, &f.ty, f.default_bits});
    if (!defaults.empty()) {
        push_uint(out, defaults.size(), 2);
        for (auto& d : defaults) {
            push_uint(out, std::get<0>(d), 2);
            push_uint(out, std::get<1>(d), 2);
            size_t size = default_size(*std::get<2>(d));
            uint64_t bits = std::get<3>(d);
            for (size_t i = 0; i < size; i++) out.push_back(uint8_t(bits >> (8 * i)));
        }
    }
    return out;
}

struct Cur {
    const std::vector<uint8_t>& b;
    size_t p = 0;
    const uint8_t* take(size_t n) {
        if (p + n > b.size()) throw Error("schema truncated");
        const uint8_t* s = b.data() + p;
        p += n;
        return s;
    }
    uint8_t u8() { return take(1)[0]; }
    uint16_t u16() { return uint16_t(get_uint(take(2), 0, 2)); }
    uint32_t u32() { return uint32_t(get_uint(take(4), 0, 4)); }
    std::string name() {
        size_t n = u16();
        const uint8_t* s = take(n);
        if (!valid_utf8(s, n)) throw Error("schema name is not valid UTF-8");
        return std::string(reinterpret_cast<const char*>(s), n);
    }
    Type type_expr(uint16_t type_count, uint32_t depth = 0) {
        if (depth > MAX_TYPE_DEPTH) throw Error("type nesting exceeds limit");
        uint8_t code = u8();
        switch (code) {
            case 0x01: return Type::scalar(Type::Bool);
            case 0x02: return Type::scalar(Type::U8);
            case 0x03: return Type::scalar(Type::U16);
            case 0x04: return Type::scalar(Type::U32);
            case 0x05: return Type::scalar(Type::U64);
            case 0x06: return Type::scalar(Type::I8);
            case 0x07: return Type::scalar(Type::I16);
            case 0x08: return Type::scalar(Type::I32);
            case 0x09: return Type::scalar(Type::I64);
            case 0x0A: return Type::scalar(Type::F32);
            case 0x0B: return Type::scalar(Type::F64);
            case 0x10: return Type::scalar(Type::String);
            case 0x11: return Type::scalar(Type::Bytes);
            case 0x20: {
                uint16_t i = u16();
                if (i >= type_count) throw Error("struct index out of range");
                return Type::make_struct(i);
            }
            case 0x21: {
                uint16_t i = u16();
                if (i >= type_count) throw Error("enum index out of range");
                return Type::make_enum(i);
            }
            case 0x22: return Type::list(type_expr(type_count, depth + 1));
            case 0x23: {
                Type key = type_expr(type_count, depth + 1);
                Type value = type_expr(type_count, depth + 1);
                return Type::make_map(std::move(key), std::move(value));
            }
            case 0x24: {
                uint16_t n = u16();
                if (n == 0) throw Error("union has no variants");
                std::vector<Type> vs;
                for (uint16_t i = 0; i < n; i++) vs.push_back(type_expr(type_count, depth + 1));
                return Type::make_union(std::move(vs));
            }
            default: throw Error("unknown type code");
        }
    }
};

inline void validate(const std::vector<TypeDef>& types, uint16_t root) {
    if (types.empty()) throw Error("schema has no types");
    for (size_t i = 1; i < types.size(); i++)
        if (types[i - 1].name() >= types[i].name()) throw Error("types not in canonical order");
    std::function<void(const Type&, uint32_t)> check_ref = [&](const Type& t, uint32_t depth) {
        if (depth > MAX_TYPE_DEPTH) throw Error("type nesting exceeds limit");
        if (t.kind == Type::Struct) {
            if (!(t.index < types.size() && types[t.index].is_struct))
                throw Error("type ref is not a struct");
        } else if (t.kind == Type::Enum) {
            if (!(t.index < types.size() && !types[t.index].is_struct))
                throw Error("type ref is not an enum");
        } else if (t.kind == Type::List) {
            check_ref(*t.elem, depth + 1);
        } else if (t.kind == Type::Map) {
            if (!t.elem->is_valid_map_key()) throw Error("map key type is not a valid key");
            check_ref(*t.elem, depth + 1);
            check_ref(*t.val, depth + 1);
        } else if (t.kind == Type::Union) {
            if (t.variants.empty()) throw Error("union has no variants");
            for (auto& vt : t.variants) check_ref(vt, depth + 1);
        }
    };
    for (auto& t : types) {
        if (t.is_struct) {
            if (t.st.name.empty()) throw Error("empty type name");
            if (t.st.mode == Mode::Packed && t.st.fields.size() > 64)
                throw Error("packed struct limited to 64 fields");
            for (size_t i = 1; i < t.st.fields.size(); i++)
                if (t.st.fields[i - 1].id >= t.st.fields[i].id)
                    throw Error("fields not ascending by id");
            for (auto& f : t.st.fields) {
                if (f.name.empty()) throw Error("empty field name");
                check_ref(f.ty, 0);
                if (f.has_default && default_size(f.ty) == 0)
                    throw Error("a default is only allowed on a scalar field");
            }
        } else {
            for (size_t i = 1; i < t.en.variants.size(); i++)
                if (t.en.variants[i - 1].first >= t.en.variants[i].first)
                    throw Error("variants not ascending by value");
        }
    }
    if (!(root < types.size() && types[root].is_struct)) throw Error("root must be a struct");
}

inline Schema::Schema(std::vector<TypeDef> t, uint16_t r) : types(std::move(t)), root(r) {
    validate(types, root);
    canonical = encode_canonical(types, root);
    id = schema_id(canonical);
    layouts.resize(types.size());
    for (size_t i = 0; i < types.size(); i++) {
        if (!types[i].is_struct) {
            layouts[i] = nullptr;
            continue;
        }
        auto lay = std::make_shared<Layout>();
        if (types[i].st.mode == Mode::Packed) {
            lay->packed = true;
            lay->pk = compute_packed(types[i].st.fields);
        } else {
            lay->packed = false;
            lay->fixed = compute_fixed(types[i].st.fields, types[i].st.mode == Mode::Dense);
        }
        layouts[i] = lay;
    }
}

inline Schema decode_canonical(const std::vector<uint8_t>& data) {
    Cur cur{data};
    if (std::memcmp(cur.take(4), SCHEMA_MAGIC, 4) != 0) throw Error("bad VSC1 magic");
    uint16_t type_count = cur.u16();
    std::vector<TypeDef> types;
    for (int t = 0; t < type_count; t++) {
        uint8_t kind = cur.u8();
        std::string name = cur.name();
        if (kind == 0 || kind == 2 || kind == 3) {
            uint16_t fc = cur.u16();
            std::vector<FieldDef> fields;
            for (int i = 0; i < fc; i++) {
                uint16_t fid = cur.u16();
                std::string fname = cur.name();
                Type ty = cur.type_expr(type_count);
                fields.push_back(FieldDef{fid, fname, ty});
            }
            Mode mode = kind == 2 ? Mode::Dense : (kind == 3 ? Mode::Packed : Mode::Sparse);
            types.push_back(TypeDef{true, StructDef{name, fields, mode}, EnumDef{}});
        } else if (kind == 1) {
            uint16_t vc = cur.u16();
            std::vector<std::pair<uint32_t, std::string>> variants;
            for (int i = 0; i < vc; i++) {
                uint32_t v = cur.u32();
                variants.emplace_back(v, cur.name());
            }
            types.push_back(TypeDef{false, StructDef{}, EnumDef{name, variants}});
        } else {
            throw Error("unknown type kind");
        }
    }
    uint16_t root = cur.u16();
    // Optional defaults section.
    if (cur.p < data.size()) {
        uint16_t count = cur.u16();
        // The encoder omits the section when there are no defaults, so a
        // present-but-empty section (count 0) is a non-canonical encoding.
        if (count == 0) throw Error("empty defaults section must be omitted, not encoded as count 0");
        for (uint16_t i = 0; i < count; i++) {
            uint16_t ti = cur.u16();
            uint16_t fid = cur.u16();
            if (ti >= types.size() || !types[ti].is_struct)
                throw Error("default references unknown type");
            FieldDef* fld = nullptr;
            for (auto& f : types[ti].st.fields)
                if (f.id == fid) { fld = &f; break; }
            if (!fld) throw Error("default references unknown field");
            size_t size = default_size(fld->ty);
            if (size == 0) throw Error("default on a non-scalar field");
            const uint8_t* raw = cur.take(size);
            uint64_t bits = 0;
            for (size_t k = 0; k < size; k++) bits |= uint64_t(raw[k]) << (8 * k);
            fld->has_default = true;
            fld->default_bits = bits;
        }
    }
    if (cur.p != data.size()) throw Error("trailing bytes after schema");
    Schema schema(std::move(types), root);
    // Strict canonicity: the decoded schema must re-encode to exactly its input
    // bytes. The structural checks above miss some non-canonical forms (e.g. a
    // bool default byte other than 0/1, or defaults-section entries out of order
    // or duplicated); the byte comparison closes the whole class, keeping one
    // schema id <-> one byte string (matches the Rust engine).
    if (schema.canonical != data) throw Error("schema is not in canonical form (re-encoding differs)");
    return schema;
}

// ---------------------------------------------------------------------------
// Builder
// ---------------------------------------------------------------------------

struct Dt {
    enum { Scalar, Named, List, MapT, UnionT } k;
    std::string s;
    std::shared_ptr<Dt> elem;  // list element, or map key
    std::shared_ptr<Dt> val;   // map value
    std::vector<Dt> variants;  // union
    Dt(const char* name) : k(Scalar), s(name) {}
    Dt(const std::string& name) : k(Scalar), s(name) {}
    Dt() : k(Scalar) {}
    static Dt make_named(const std::string& n) {
        Dt d; d.k = Named; d.s = n; return d;
    }
    static Dt make_list(Dt e) {
        Dt d; d.k = List; d.elem = std::make_shared<Dt>(std::move(e)); return d;
    }
    static Dt make_map(Dt key, Dt value) {
        Dt d; d.k = MapT;
        d.elem = std::make_shared<Dt>(std::move(key));
        d.val = std::make_shared<Dt>(std::move(value));
        return d;
    }
    static Dt make_union(std::vector<Dt> vs) {
        Dt d; d.k = UnionT; d.variants = std::move(vs); return d;
    }
};
inline Dt named(const std::string& n) { return Dt::make_named(n); }
inline Dt list_of(Dt e) { return Dt::make_list(std::move(e)); }
inline Dt map_of(Dt k, Dt v) { return Dt::make_map(std::move(k), std::move(v)); }
inline Dt union_of(std::vector<Dt> vs) { return Dt::make_union(std::move(vs)); }

struct DraftField {
    uint16_t id;
    std::string name;
    Dt ty;
};

struct Value;  // forward declaration: set_default takes a scalar Value

class SchemaBuilder {
    struct Draft {
        std::string name;
        bool is_struct;
        Mode mode;
        std::vector<DraftField> fields;
        std::vector<std::pair<uint32_t, std::string>> variants;
    };
    std::vector<Draft> drafts_;
    std::vector<std::tuple<std::string, uint16_t, std::shared_ptr<Value>>> defaults_;
    // Apply pending custom defaults to their fields (defined after Value).
    void apply_defaults(std::vector<TypeDef>& types) const;

public:
    // Give a scalar field a custom default (surfaced by
    // StructReader::get_or_default). Defined out-of-line, after Value.
    SchemaBuilder& set_default(const std::string& struct_name, uint16_t field_id, const Value& value);

    SchemaBuilder& add_struct(const std::string& n, std::vector<DraftField> f) {
        drafts_.push_back({n, true, Mode::Sparse, std::move(f), {}});
        return *this;
    }
    SchemaBuilder& add_dense_struct(const std::string& n, std::vector<DraftField> f) {
        drafts_.push_back({n, true, Mode::Dense, std::move(f), {}});
        return *this;
    }
    SchemaBuilder& add_packed_struct(const std::string& n, std::vector<DraftField> f) {
        drafts_.push_back({n, true, Mode::Packed, std::move(f), {}});
        return *this;
    }
    SchemaBuilder& add_enum(const std::string& n,
                            std::vector<std::pair<uint32_t, std::string>> v) {
        drafts_.push_back({n, false, Mode::Sparse, {}, std::move(v)});
        return *this;
    }

    Schema build(const std::string& root) {
        std::sort(drafts_.begin(), drafts_.end(),
                  [](const Draft& a, const Draft& b) { return a.name < b.name; });
        for (size_t i = 1; i < drafts_.size(); i++)
            if (drafts_[i - 1].name == drafts_[i].name) throw Error("duplicate type name");
        std::vector<std::string> names;
        for (auto& d : drafts_) names.push_back(d.name);
        auto index_of = [&](const std::string& n) -> uint16_t {
            for (size_t i = 0; i < names.size(); i++)
                if (names[i] == n) return uint16_t(i);
            throw Error("unknown type name " + n);
        };
        std::function<Type(const Dt&)> resolve = [&](const Dt& dt) -> Type {
            if (dt.k == Dt::Scalar) {
                const std::string& s = dt.s;
                if (s == "bool") return Type::scalar(Type::Bool);
                if (s == "u8") return Type::scalar(Type::U8);
                if (s == "u16") return Type::scalar(Type::U16);
                if (s == "u32") return Type::scalar(Type::U32);
                if (s == "u64") return Type::scalar(Type::U64);
                if (s == "i8") return Type::scalar(Type::I8);
                if (s == "i16") return Type::scalar(Type::I16);
                if (s == "i32") return Type::scalar(Type::I32);
                if (s == "i64") return Type::scalar(Type::I64);
                if (s == "f32") return Type::scalar(Type::F32);
                if (s == "f64") return Type::scalar(Type::F64);
                if (s == "str" || s == "string") return Type::scalar(Type::String);
                if (s == "bytes") return Type::scalar(Type::Bytes);
                throw Error("unknown scalar " + s);
            }
            if (dt.k == Dt::Named) {
                uint16_t i = index_of(dt.s);
                return drafts_[i].is_struct ? Type::make_struct(i) : Type::make_enum(i);
            }
            if (dt.k == Dt::MapT) return Type::make_map(resolve(*dt.elem), resolve(*dt.val));
            if (dt.k == Dt::UnionT) {
                std::vector<Type> vs;
                for (auto& v : dt.variants) vs.push_back(resolve(v));
                return Type::make_union(std::move(vs));
            }
            return Type::list(resolve(*dt.elem));
        };

        std::vector<TypeDef> types;
        for (auto& d : drafts_) {
            if (d.is_struct) {
                std::vector<FieldDef> fields;
                for (auto& f : d.fields) fields.push_back(FieldDef{f.id, f.name, resolve(f.ty)});
                std::sort(fields.begin(), fields.end(),
                          [](const FieldDef& a, const FieldDef& b) { return a.id < b.id; });
                for (size_t i = 1; i < fields.size(); i++)
                    if (fields[i - 1].id == fields[i].id) throw Error("duplicate field id");
                types.push_back(TypeDef{true, StructDef{d.name, fields, d.mode}, EnumDef{}});
            } else {
                auto vs = d.variants;
                std::sort(vs.begin(), vs.end(),
                          [](auto& a, auto& b) { return a.first < b.first; });
                for (size_t i = 1; i < vs.size(); i++)
                    if (vs[i - 1].first == vs[i].first) throw Error("duplicate variant value");
                types.push_back(TypeDef{false, StructDef{}, EnumDef{d.name, vs}});
            }
        }
        apply_defaults(types);
        return Schema(std::move(types), index_of(root));
    }
};

// ---------------------------------------------------------------------------
// Value (write path)
// ---------------------------------------------------------------------------

struct Value {
    enum Tag { Bool, I64, U64, F64, Str, Bytes, List, Struct, Map, Union } tag;
    bool b = false;
    int64_t i = 0;
    uint64_t u = 0;
    double d = 0;
    std::string s;
    std::vector<uint8_t> bytes;
    std::vector<Value> list;
    std::vector<std::pair<uint16_t, Value>> fields;
    std::vector<std::pair<Value, Value>> map_entries;
    uint32_t union_tag = 0;
    std::shared_ptr<Value> union_val;

    static Value boolean(bool x) { Value v; v.tag = Bool; v.b = x; return v; }
    static Value i64(int64_t x) { Value v; v.tag = I64; v.i = x; return v; }
    static Value u64(uint64_t x) { Value v; v.tag = U64; v.u = x; return v; }
    static Value en(uint32_t x) { Value v; v.tag = U64; v.u = x; return v; }
    static Value f64(double x) { Value v; v.tag = F64; v.d = x; return v; }
    static Value str(std::string x) { Value v; v.tag = Str; v.s = std::move(x); return v; }
    static Value of_bytes(std::vector<uint8_t> x) { Value v; v.tag = Bytes; v.bytes = std::move(x); return v; }
    static Value of_list(std::vector<Value> x) { Value v; v.tag = List; v.list = std::move(x); return v; }
    static Value strct(std::vector<std::pair<uint16_t, Value>> x) {
        Value v; v.tag = Struct; v.fields = std::move(x); return v;
    }
    static Value of_map(std::vector<std::pair<Value, Value>> x) {
        Value v; v.tag = Map; v.map_entries = std::move(x); return v;
    }
    static Value of_union(uint32_t tag, Value inner) {
        Value v; v.tag = Union; v.union_tag = tag;
        v.union_val = std::make_shared<Value>(std::move(inner));
        return v;
    }

    uint64_t as_uint() const { return tag == U64 ? u : uint64_t(i); }
    int64_t as_int() const { return tag == I64 ? i : int64_t(u); }
    double as_double() const { return d; }
};

// The low bytes a scalar default of type `ty` contributes to the canonical
// schema (normalized like the reader's representation).
inline uint64_t value_to_default_bits(const Value& v, const Type& ty) {
    switch (ty.kind) {
        case Type::Bool: return v.b ? 1 : 0;
        case Type::U8: case Type::U16: case Type::U32: case Type::U64: case Type::Enum:
            return v.as_uint();
        case Type::I8: case Type::I16: case Type::I32: case Type::I64:
            return uint64_t(v.as_int());
        case Type::F32: return f32_bits(float(v.as_double()));
        case Type::F64: return f64_bits(v.as_double());
        default: return 0;
    }
}

inline SchemaBuilder& SchemaBuilder::set_default(const std::string& struct_name, uint16_t field_id,
                                                 const Value& value) {
    defaults_.push_back({struct_name, field_id, std::make_shared<Value>(value)});
    return *this;
}

inline void SchemaBuilder::apply_defaults(std::vector<TypeDef>& types) const {
    for (auto& d : defaults_) {
        const std::string& sname = std::get<0>(d);
        uint16_t fid = std::get<1>(d);
        TypeDef* td = nullptr;
        for (auto& t : types)
            if (t.is_struct && t.st.name == sname) { td = &t; break; }
        if (!td) throw Error("default references unknown type " + sname);
        FieldDef* fld = nullptr;
        for (auto& f : td->st.fields)
            if (f.id == fid) { fld = &f; break; }
        if (!fld) throw Error("default references unknown field in " + sname);
        if (default_size(fld->ty) == 0) throw Error("a default is only allowed on a scalar field");
        fld->has_default = true;
        fld->default_bits = value_to_default_bits(*std::get<2>(d), fld->ty);
    }
}

// ---------------------------------------------------------------------------
// Encoder
// ---------------------------------------------------------------------------

class Encoder {
public:
    const Schema& schema;
    std::vector<uint8_t> buf;
    explicit Encoder(const Schema& s) : schema(s) {}

    uint32_t pad_to(uint32_t a) {
        uint32_t target = align_up(uint32_t(buf.size()), a);
        buf.resize(target, 0);
        return target;
    }
    void patch_u32(uint32_t at, uint32_t v) { put_uint(buf, at, v, 4); }

    uint32_t write_struct(uint16_t ti, const Value& value) {
        const StructDef& sd = schema.struct_def(ti);
        if (sd.is_packed()) return write_packed(ti, value);
        const FixedLayout& lay = schema.layout(ti).fixed;
        uint32_t base = pad_to(lay.align);
        buf.resize(buf.size() + lay.size, 0);
        fill_fixed(base, ti, value);
        return base;
    }

    void fill_fixed(uint32_t base, uint16_t ti, const Value& value) {
        const StructDef& sd = schema.struct_def(ti);
        const FixedLayout& lay = schema.layout(ti).fixed;
        std::vector<char> seen(sd.fields.size(), 0);
        std::vector<std::tuple<uint32_t, const Value*, const Type*>> heap;
        for (auto& fv : value.fields) {
            size_t pos = field_pos(sd, fv.first);
            if (seen[pos]) throw Error("duplicate field id");
            seen[pos] = 1;
            if (!sd.is_dense()) buf[base + pos / 8] |= uint8_t(1 << (pos % 8));
            uint32_t slot = base + lay.slots[pos];
            const Type& ty = sd.fields[pos].ty;
            if (is_heap(ty))
                heap.push_back({slot, &fv.second, &ty});
            else
                store_scalar(slot, fv.second, ty);
        }
        if (sd.is_dense()) {
            for (size_t p = 0; p < sd.fields.size(); p++)
                if (!seen[p]) throw Error("dense struct missing field");
        }
        for (auto& h : heap) patch_u32(std::get<0>(h), write_heap(*std::get<1>(h), *std::get<2>(h)));
    }

    uint32_t write_packed(uint16_t ti, const Value& value) {
        const StructDef& sd = schema.struct_def(ti);
        const PackedLayout& lay = schema.layout(ti).pk;
        uint64_t bitmap = 0;
        std::vector<std::tuple<size_t, const Value*, const Type*>> present;
        for (auto& fv : value.fields) {
            size_t pos = field_pos(sd, fv.first);
            uint64_t bit = uint64_t(1) << pos;
            if (bitmap & bit) throw Error("duplicate field id");
            bitmap |= bit;
            present.push_back({pos, &fv.second, &sd.fields[pos].ty});
        }
        uint32_t size = lay.block_size(bitmap);
        uint32_t base = pad_to(lay.align);
        buf.resize(buf.size() + size, 0);
        for (uint32_t i = 0; i < lay.bitmap_bytes; i++)
            buf[base + i] = uint8_t(bitmap >> (8 * i));
        std::vector<std::tuple<uint32_t, const Value*, const Type*>> heap;
        for (auto& pr : present) {
            uint32_t slot = base + lay.field_offset(bitmap, std::get<0>(pr));
            const Type& ty = *std::get<2>(pr);
            if (is_heap(ty))
                heap.push_back({slot, std::get<1>(pr), &ty});
            else
                store_scalar(slot, *std::get<1>(pr), ty);
        }
        for (auto& h : heap) patch_u32(std::get<0>(h), write_heap(*std::get<1>(h), *std::get<2>(h)));
        return base;
    }

private:
    static bool is_heap(const Type& t) {
        return t.kind == Type::String || t.kind == Type::Bytes || t.kind == Type::List ||
               t.kind == Type::Struct || t.kind == Type::Map || t.kind == Type::Union;
    }
    // Canonical key order: strings by UTF-8 bytes (std::string compare), signed
    // ints by value, everything else (bool/unsigned/enum) by unsigned value.
    static bool map_key_less(const Value& a, const Value& b, const Type& keyTy) {
        if (keyTy.kind == Type::String) return a.s < b.s;
        if (keyTy.kind >= Type::I8 && keyTy.kind <= Type::I64) return a.as_int() < b.as_int();
        return a.as_uint() < b.as_uint();
    }
    static size_t field_pos(const StructDef& sd, uint16_t id) {
        for (size_t i = 0; i < sd.fields.size(); i++)
            if (sd.fields[i].id == id) return i;
        throw Error("unknown field id");
    }

    void store_scalar(uint32_t at, const Value& v, const Type& ty) {
        switch (ty.kind) {
            case Type::Bool: buf[at] = v.b ? 1 : 0; break;
            case Type::U8: buf[at] = uint8_t(v.as_uint()); break;
            case Type::U16: put_uint(buf, at, v.as_uint(), 2); break;
            case Type::U32: put_uint(buf, at, v.as_uint(), 4); break;
            case Type::U64: put_uint(buf, at, v.as_uint(), 8); break;
            case Type::I8: buf[at] = uint8_t(v.as_int()); break;
            case Type::I16: put_uint(buf, at, uint64_t(v.as_int()), 2); break;
            case Type::I32: put_uint(buf, at, uint64_t(v.as_int()), 4); break;
            case Type::I64: put_uint(buf, at, uint64_t(v.as_int()), 8); break;
            case Type::F32: put_uint(buf, at, f32_bits(float(v.as_double())), 4); break;
            case Type::F64: put_uint(buf, at, f64_bits(v.as_double()), 8); break;
            case Type::Enum: put_uint(buf, at, v.as_uint(), 4); break;
            default: throw Error("not a scalar");
        }
    }
    void push_scalar(const Value& v, const Type& ty) {
        switch (ty.kind) {
            case Type::Bool: buf.push_back(v.b ? 1 : 0); break;
            case Type::U8: buf.push_back(uint8_t(v.as_uint())); break;
            case Type::U16: push_uint(buf, v.as_uint(), 2); break;
            case Type::U32: push_uint(buf, v.as_uint(), 4); break;
            case Type::U64: push_uint(buf, v.as_uint(), 8); break;
            case Type::I8: buf.push_back(uint8_t(v.as_int())); break;
            case Type::I16: push_uint(buf, uint64_t(v.as_int()), 2); break;
            case Type::I32: push_uint(buf, uint64_t(v.as_int()), 4); break;
            case Type::I64: push_uint(buf, uint64_t(v.as_int()), 8); break;
            case Type::F32: push_uint(buf, f32_bits(float(v.as_double())), 4); break;
            case Type::F64: push_uint(buf, f64_bits(v.as_double()), 8); break;
            case Type::Enum: push_uint(buf, v.as_uint(), 4); break;
            default: throw Error("not a scalar");
        }
    }
    uint32_t write_heap(const Value& v, const Type& ty) {
        if (ty.kind == Type::String) return write_blob(reinterpret_cast<const uint8_t*>(v.s.data()), v.s.size());
        if (ty.kind == Type::Bytes) return write_blob(v.bytes.data(), v.bytes.size());
        if (ty.kind == Type::Struct) return write_struct(ty.index, v);
        if (ty.kind == Type::List) return write_list(*ty.elem, v.list);
        if (ty.kind == Type::Map) return write_map(*ty.elem, *ty.val, v.map_entries);
        if (ty.kind == Type::Union) return write_union(ty.variants, v.union_tag, *v.union_val);
        throw Error("not a heap type");
    }
    uint32_t write_union(const std::vector<Type>& variants, uint32_t tag, const Value& inner) {
        if (tag >= variants.size()) throw Error("union tag out of range");
        const Type& vty = variants[tag];
        auto sa = slot_size_align(vty);
        uint32_t payload_off = align_up(4, sa.second);
        uint32_t block_align = std::max<uint32_t>(4, sa.second);
        uint32_t block_size = align_up(payload_off + sa.first, block_align);
        uint32_t base = pad_to(block_align);
        buf.resize(buf.size() + block_size, 0);
        patch_u32(base, tag);
        uint32_t slot = base + payload_off;
        if (is_heap(vty))
            patch_u32(slot, write_heap(inner, vty));
        else
            store_scalar(slot, inner, vty);
        return base;
    }
    uint32_t write_map(const Type& keyTy, const Type& valTy,
                       std::vector<std::pair<Value, Value>> entries) {
        FixedLayout lay = map_entry_layout(keyTy, valTy);
        std::stable_sort(entries.begin(), entries.end(),
                         [&](const auto& a, const auto& b) { return map_key_less(a.first, b.first, keyTy); });
        for (size_t i = 1; i < entries.size(); i++)
            if (!map_key_less(entries[i - 1].first, entries[i].first, keyTy))
                throw Error("duplicate map key");
        uint32_t off = pad_to(4);
        push_uint(buf, entries.size(), 4);
        uint32_t base = pad_to(lay.align);
        buf.resize(buf.size() + size_t(lay.size) * entries.size(), 0);
        std::vector<std::tuple<uint32_t, const Value*, const Type*>> heap;
        for (size_t r = 0; r < entries.size(); r++) {
            uint32_t entry_base = base + uint32_t(r) * lay.size;
            const std::tuple<uint32_t, const Type*, const Value*> pairs[2] = {
                {lay.slots[0], &keyTy, &entries[r].first},
                {lay.slots[1], &valTy, &entries[r].second},
            };
            for (auto& p : pairs) {
                uint32_t slot = entry_base + std::get<0>(p);
                if (is_heap(*std::get<1>(p)))
                    heap.push_back({slot, std::get<2>(p), std::get<1>(p)});
                else
                    store_scalar(slot, *std::get<2>(p), *std::get<1>(p));
            }
        }
        for (auto& h : heap) patch_u32(std::get<0>(h), write_heap(*std::get<1>(h), *std::get<2>(h)));
        return off;
    }
    uint32_t write_blob(const uint8_t* data, size_t len) {
        uint32_t off = pad_to(4);
        push_uint(buf, len, 4);
        buf.insert(buf.end(), data, data + len);
        return off;
    }
    // returns (stride, align, kind): 0=scalar,1=ref,2=inline struct
    std::tuple<uint32_t, uint32_t, int> elem_info(const Type& elem) {
        if (elem.kind == Type::Struct) {
            const Layout& lay = schema.layout(elem.index);
            if (lay.packed) return {4, 4, 1};
            return {lay.fixed.size, lay.fixed.align, 2};
        }
        if (elem.kind == Type::String || elem.kind == Type::Bytes || elem.kind == Type::List ||
            elem.kind == Type::Map || elem.kind == Type::Union)
            return {4, 4, 1};
        auto sa = slot_size_align(elem);
        return {sa.first, sa.second, 0};
    }
    uint32_t write_list(const Type& elem, const std::vector<Value>& items) {
        auto info = elem_info(elem);
        uint32_t off = pad_to(4);
        push_uint(buf, items.size(), 4);
        pad_to(std::get<1>(info));
        int kind = std::get<2>(info);
        if (kind == 0) {
            for (auto& it : items) push_scalar(it, elem);
        } else if (kind == 1) {
            uint32_t slots_base = uint32_t(buf.size());
            buf.resize(buf.size() + items.size() * 4, 0);
            for (size_t i = 0; i < items.size(); i++)
                patch_u32(slots_base + uint32_t(i) * 4, write_heap(items[i], elem));
        } else {
            uint32_t stride = std::get<0>(info);
            uint32_t base = uint32_t(buf.size());
            buf.resize(buf.size() + size_t(stride) * items.size(), 0);
            for (size_t i = 0; i < items.size(); i++)
                fill_fixed(base + uint32_t(i) * stride, elem.index, items[i]);
        }
        return off;
    }
};

inline std::vector<uint8_t> encode(const Schema& schema, const Value& root,
                                   SchemaMode mode = SchemaMode::HashOnly) {
    if (root.tag != Value::Struct) throw Error("root value must be a struct");
    Encoder enc(schema);
    bool inl = mode == SchemaMode::Inline;
    enc.buf.insert(enc.buf.end(), MESSAGE_MAGIC, MESSAGE_MAGIC + 4);
    push_uint(enc.buf, inl ? FLAG_INLINE_SCHEMA : 0, 2);
    push_uint(enc.buf, 0, 2);  // reserved
    for (int i = 0; i < 16; i++) enc.buf.push_back(schema.id[15 - i]);  // u128 little-endian
    push_uint(enc.buf, 0, 4);  // root offset placeholder
    const std::vector<uint8_t>& canon = schema.canonical;
    push_uint(enc.buf, inl ? canon.size() : 0, 4);
    if (inl) enc.buf.insert(enc.buf.end(), canon.begin(), canon.end());
    enc.pad_to(8);
    uint32_t root_off = enc.write_struct(schema.root, root);
    enc.patch_u32(24, root_off);
    return enc.buf;
}

// ---------------------------------------------------------------------------
// Resolver
// ---------------------------------------------------------------------------

struct ElemPlan;
struct MapPlan;
struct UnionPlan;
struct Load {
    enum { Bool, Num, Enum, Str, Bytes, Struct, List, Map, Union } kind;
    Type::Kind from = Type::Bool, to = Type::Bool;  // Num
    size_t plan_index = 0;                          // Struct
    std::shared_ptr<ElemPlan> elem;                 // List
    std::shared_ptr<MapPlan> mp;                    // Map
    std::shared_ptr<UnionPlan> un;                  // Union
};
struct ElemPlan {
    Load load;
    uint32_t stride, align;
    bool inl;
};
struct MapPlan {
    Load key, value;
    uint32_t stride, align, key_off, value_off;
};
struct VariantPlan {
    Load load;
    uint32_t payload_off;
};
struct UnionPlan {
    std::vector<VariantPlan> variants;
};

inline bool type_eq(const Type& a, const Type& b) {
    if (a.kind != b.kind) return false;
    if (a.kind == Type::Struct || a.kind == Type::Enum) return a.index == b.index;
    if (a.kind == Type::List) return type_eq(*a.elem, *b.elem);
    if (a.kind == Type::Map) return type_eq(*a.elem, *b.elem) && type_eq(*a.val, *b.val);
    if (a.kind == Type::Union) {
        if (a.variants.size() != b.variants.size()) return false;
        for (size_t i = 0; i < a.variants.size(); i++)
            if (!type_eq(a.variants[i], b.variants[i])) return false;
        return true;
    }
    return true;
}
struct FieldSource {
    enum { Absent, Slot, Packed } kind;
    uint32_t offset = 0, presence_byte = 0, writer_pos = 0;
    uint8_t presence_mask = 0;
    Load load;
};
struct StructPlan {
    uint16_t reader_type, writer_type;
    bool writer_packed;
    std::vector<std::pair<uint16_t, FieldSource>> fields;
};

inline bool is_num_kind(Type::Kind k) { return k >= Type::U8 && k <= Type::F64; }
inline bool widenable(Type::Kind f, Type::Kind t) {
    if (f == t) return true;
    using K = Type;
    static const std::pair<Type::Kind, Type::Kind> ok[] = {
        {K::U8, K::U16}, {K::U8, K::U32}, {K::U8, K::U64}, {K::U16, K::U32}, {K::U16, K::U64},
        {K::U32, K::U64}, {K::I8, K::I16}, {K::I8, K::I32}, {K::I8, K::I64}, {K::I16, K::I32},
        {K::I16, K::I64}, {K::I32, K::I64}, {K::F32, K::F64}};
    for (auto& p : ok)
        if (p.first == f && p.second == t) return true;
    return false;
}

class Resolver {
public:
    Schema writer, reader;
    std::vector<StructPlan> plans;
    size_t root_plan;

    Resolver(const Schema& w, const Schema& r) : writer(w), reader(r) {
        root_plan = pair(writer.root, reader.root, 0);
    }
    static Resolver identity(const Schema& s) { return Resolver(s, s); }
    const Id& writer_id() const { return writer.id; }

private:
    std::vector<std::pair<std::pair<uint16_t, uint16_t>, size_t>> memo_;

    size_t pair(uint16_t wi, uint16_t ri, uint32_t depth) {
        if (depth > MAX_RESOLVE_DEPTH) throw Error("schema resolution exceeds depth limit");
        for (auto& m : memo_)
            if (m.first.first == wi && m.first.second == ri) return m.second;
        size_t idx = plans.size();
        const StructDef& wsd = writer.struct_def(wi);
        StructPlan plan;
        plan.reader_type = ri;
        plan.writer_type = wi;
        plan.writer_packed = wsd.is_packed();
        plans.push_back(plan);
        memo_.push_back({{wi, ri}, idx});

        const StructDef& rsd = reader.struct_def(ri);
        const Layout& wlay = writer.layout(wi);
        std::vector<std::pair<uint16_t, FieldSource>> fields;
        for (auto& rf : rsd.fields) {
            FieldSource src;
            const FieldDef* wf = nullptr;
            size_t wpos = 0;
            for (size_t i = 0; i < wsd.fields.size(); i++)
                if (wsd.fields[i].id == rf.id) { wf = &wsd.fields[i]; wpos = i; break; }
            if (!wf) {
                src.kind = FieldSource::Absent;
            } else {
                Load load = compat(wf->ty, rf.ty, rf, depth + 1);
                if (plan.writer_packed) {
                    src.kind = FieldSource::Packed;
                    src.writer_pos = uint32_t(wpos);
                    src.load = load;
                } else {
                    src.kind = FieldSource::Slot;
                    src.offset = wlay.fixed.slots[wpos];
                    src.presence_byte = wsd.is_dense() ? 0 : uint32_t(wpos / 8);
                    src.presence_mask = wsd.is_dense() ? 0 : uint8_t(1 << (wpos % 8));
                    src.load = load;
                }
            }
            fields.push_back({rf.id, src});
        }
        plans[idx].fields = std::move(fields);
        return idx;
    }

    Load compat(const Type& w, const Type& r, const FieldDef& rf, uint32_t depth) {
        if (depth > MAX_RESOLVE_DEPTH) throw Error("schema resolution exceeds depth limit");
        if (is_num_kind(w.kind) && is_num_kind(r.kind)) {
            if (widenable(w.kind, r.kind)) return Load{Load::Num, w.kind, r.kind, 0, nullptr};
            throw Error("field " + rf.name + ": cannot widen");
        }
        if (w.kind == Type::Bool && r.kind == Type::Bool) return Load{Load::Bool};
        if (w.kind == Type::String && r.kind == Type::String) return Load{Load::Str};
        if (w.kind == Type::Bytes && r.kind == Type::Bytes) return Load{Load::Bytes};
        if (w.kind == Type::Enum && r.kind == Type::Enum) return Load{Load::Enum};
        if (w.kind == Type::Struct && r.kind == Type::Struct) {
            Load l{Load::Struct};
            l.plan_index = pair(w.index, r.index, depth + 1);
            return l;
        }
        if (w.kind == Type::List && r.kind == Type::List) {
            Load inner = compat(*w.elem, *r.elem, rf, depth + 1);
            auto se = writer_elem(w.elem.get());
            Load l{Load::List};
            l.elem = std::make_shared<ElemPlan>(
                ElemPlan{inner, std::get<0>(se), std::get<1>(se), std::get<2>(se)});
            return l;
        }
        if (w.kind == Type::Map && r.kind == Type::Map) {
            if (!type_eq(*w.elem, *r.elem)) throw Error("field " + rf.name + ": map key type changed");
            Load key = compat(*w.elem, *r.elem, rf, depth + 1);
            Load value = compat(*w.val, *r.val, rf, depth + 1);
            FixedLayout lay = map_entry_layout(*w.elem, *w.val);
            Load l{Load::Map};
            l.mp = std::make_shared<MapPlan>(
                MapPlan{key, value, lay.size, lay.align, lay.slots[0], lay.slots[1]});
            return l;
        }
        if (w.kind == Type::Union && r.kind == Type::Union) {
            if (w.variants.size() != r.variants.size())
                throw Error("field " + rf.name + ": union variant count changed");
            UnionPlan up;
            for (size_t i = 0; i < w.variants.size(); i++)
                up.variants.push_back(
                    VariantPlan{compat(w.variants[i], r.variants[i], rf, depth + 1),
                                union_payload_offset(w.variants[i])});
            Load l{Load::Union};
            l.un = std::make_shared<UnionPlan>(std::move(up));
            return l;
        }
        throw Error("field " + rf.name + ": incompatible types");
    }

    std::tuple<uint32_t, uint32_t, bool> writer_elem(const Type* elem) {
        if (elem->kind == Type::Struct) {
            const Layout& lay = writer.layout(elem->index);
            if (lay.packed) return {4, 4, false};
            return {lay.fixed.size, lay.fixed.align, true};
        }
        if (elem->kind == Type::String || elem->kind == Type::Bytes || elem->kind == Type::List)
            return {4, 4, false};
        auto sa = slot_size_align(*elem);
        return {sa.first, sa.second, false};
    }
};

// ---------------------------------------------------------------------------
// Reader (zero-copy)
// ---------------------------------------------------------------------------

struct StructReader;
struct ListReader;
struct MapReader;
struct UnionReader;

struct Ref {
    enum Tag {
        Bool, U8, U16, U32, U64, I8, I16, I32, I64, F32, F64, Str, Bytes, Enum, Struct, List, Map, Union
    } tag;
    bool b = false;
    uint64_t u = 0;
    int64_t i = 0;
    double d = 0;
    uint32_t e = 0;
    std::string_view str;
    const uint8_t* bytes_ptr = nullptr;
    size_t bytes_len = 0;
    std::shared_ptr<StructReader> st;
    std::shared_ptr<ListReader> ls;
    std::shared_ptr<MapReader> mp;
    std::shared_ptr<UnionReader> un;

    const char* kind() const {
        static const char* names[] = {"bool", "u8", "u16", "u32", "u64", "i8", "i16", "i32",
                                      "i64", "f32", "f64", "string", "bytes", "enum", "struct",
                                      "list", "map", "union"};
        return names[tag];
    }
};

// Per-read traversal budget (the wire spec 5.2): an opt-in guard against
// amplification-DoS on untrusted messages. Offsets are absolute and may
// alias, so a small hostile message can point many fields at one large
// sub-object; a bounded read charges every byte it touches (aliased re-reads
// recharge), capping total work with a typed Error. Use with
// Message::root_bounded / Message::verify; nullptr = unbounded (the trusted,
// zero-cost path).
struct Budget {
    uint64_t remaining;
    explicit Budget(uint64_t limit) : remaining(limit) {}
};
inline void charge(Budget* budget, uint64_t n) {
    if (!budget) return;
    if (n > budget->remaining) throw Error("traversal budget exceeded");
    budget->remaining -= n;
}

void bounds(const uint8_t* buf, size_t len, uint64_t off, uint64_t n);
Ref load_at(const uint8_t* buf, size_t len, const Resolver* r, const Load& load, uint64_t at,
            Budget* budget);

// Materialize a scalar default (its low bytes) for field type `ty` into a Ref.
inline Ref default_ref(const Type& ty, uint64_t bits) {
    Ref r;
    switch (ty.kind) {
        case Type::Bool: r.tag = Ref::Bool; r.b = bits != 0; break;
        case Type::U8: r.tag = Ref::U8; r.u = uint8_t(bits); break;
        case Type::U16: r.tag = Ref::U16; r.u = uint16_t(bits); break;
        case Type::U32: r.tag = Ref::U32; r.u = uint32_t(bits); break;
        case Type::U64: r.tag = Ref::U64; r.u = bits; break;
        case Type::I8: r.tag = Ref::I8; r.i = int8_t(bits); break;
        case Type::I16: r.tag = Ref::I16; r.i = int16_t(bits); break;
        case Type::I32: r.tag = Ref::I32; r.i = int32_t(bits); break;
        case Type::I64: r.tag = Ref::I64; r.i = int64_t(bits); break;
        case Type::F32: r.tag = Ref::F32; r.d = bits_f32(uint32_t(bits)); break;
        case Type::F64: r.tag = Ref::F64; r.d = bits_f64(bits); break;
        case Type::Enum: r.tag = Ref::Enum; r.e = uint32_t(bits); break;
        default: throw Error("default on a non-scalar field");
    }
    return r;
}

struct StructReader {
    const uint8_t* buf;
    size_t len;
    uint32_t base;
    const StructPlan* plan;
    const Resolver* resolver;
    Budget* budget = nullptr;  // nullptr = unbounded

    const StructDef& struct_def() const {
        return resolver->reader.struct_def(plan->reader_type);
    }
    std::optional<Ref> get(uint16_t id) const {
        const FieldSource* src = nullptr;
        for (auto& f : plan->fields)
            if (f.first == id) { src = &f.second; break; }
        if (!src) throw Error("unknown field id");
        if (src->kind == FieldSource::Absent) return std::nullopt;
        if (src->kind == FieldSource::Slot) {
            if (src->presence_mask != 0) {
                charge(budget, 1);
                bounds(buf, len, uint64_t(base) + src->presence_byte, 1);
                if ((buf[base + src->presence_byte] & src->presence_mask) == 0) return std::nullopt;
            }
            return load_at(buf, len, resolver, src->load, uint64_t(base) + src->offset, budget);
        }
        // Packed
        const PackedLayout& lay = resolver->writer.layout(plan->writer_type).pk;
        charge(budget, lay.bitmap_bytes);
        bounds(buf, len, base, lay.bitmap_bytes);
        uint64_t bmp = get_uint(buf, base, lay.bitmap_bytes);
        if ((bmp & (uint64_t(1) << src->writer_pos)) == 0) return std::nullopt;
        uint64_t at = uint64_t(base) + lay.field_offset(bmp, src->writer_pos);
        return load_at(buf, len, resolver, src->load, at, budget);
    }
    // Like get(), but returns the reader schema's custom default when the field
    // is absent. Presence (get) is unchanged.
    std::optional<Ref> get_or_default(uint16_t id) const {
        auto v = get(id);
        if (v) return v;
        for (auto& f : struct_def().fields)
            if (f.id == id && f.has_default) return default_ref(f.ty, f.default_bits);
        return std::nullopt;
    }
    Value to_value() const;  // defined after Ref materialization
};

struct ListReader {
    const uint8_t* buf;
    size_t len;
    const Resolver* resolver;
    Load elem_load;
    uint32_t stride, align;
    bool inl;
    uint64_t elems_base;
    uint32_t count;
    Budget* budget = nullptr;  // nullptr = unbounded

    uint32_t size() const { return count; }
    Ref get(uint32_t idx) const {
        if (idx >= count) throw Error("list index out of bounds");
        uint64_t at = elems_base + uint64_t(idx) * stride;
        if (elem_load.kind == Load::Struct && inl) {
            Ref r;
            r.tag = Ref::Struct;
            r.st = std::make_shared<StructReader>(StructReader{
                buf, len, uint32_t(at), &resolver->plans[elem_load.plan_index], resolver, budget});
            return r;
        }
        return load_at(buf, len, resolver, elem_load, at, budget);
    }
};

struct MapReader {
    const uint8_t* buf;
    size_t len;
    const Resolver* resolver;
    const MapPlan* plan;
    uint64_t entries_base;
    uint32_t count;
    Budget* budget = nullptr;

    uint32_t size() const { return count; }
    std::pair<Ref, Ref> get(uint32_t idx) const {
        if (idx >= count) throw Error("map index out of bounds");
        uint64_t entry = entries_base + uint64_t(idx) * plan->stride;
        Ref key = load_at(buf, len, resolver, plan->key, entry + plan->key_off, budget);
        Ref value = load_at(buf, len, resolver, plan->value, entry + plan->value_off, budget);
        return {key, value};
    }
};

struct UnionReader {
    const uint8_t* buf;
    size_t len;
    const Resolver* resolver;
    const UnionPlan* plan;
    uint64_t base;
    uint32_t tag;
    Budget* budget = nullptr;

    Ref value() const {
        if (tag >= plan->variants.size()) throw Error("union tag out of range");
        const VariantPlan& vp = plan->variants[tag];
        return load_at(buf, len, resolver, vp.load, base + vp.payload_off, budget);
    }
};

inline void bounds(const uint8_t* buf, size_t len, uint64_t off, uint64_t n) {
    (void)buf;
    if (off + n > len) throw Error("out of bounds read");
}
inline uint32_t rd_u32(const uint8_t* buf, size_t len, uint64_t off) {
    bounds(buf, len, off, 4);
    return uint32_t(get_uint(buf, off, 4));
}

// On a bounded read (budget non-null) every byte touched is charged before/at
// the read, so aliased offsets recharge on each visit and total work is
// capped (the wire spec 5.2).
inline Ref load_at(const uint8_t* buf, size_t len, const Resolver* r, const Load& load,
                   uint64_t at, Budget* budget) {
    Ref ref;
    switch (load.kind) {
        case Load::Bool:
            charge(budget, 1);
            bounds(buf, len, at, 1);
            ref.tag = Ref::Bool;
            ref.b = buf[at] != 0;
            return ref;
        case Load::Num: {
            // Read the writer value at `from` width/sign; present it tagged as
            // the reader type `to` (widening is value-preserving). The numeric
            // Type::Kind and Ref::Tag enumerators share indices 1..10.
            Type::Kind f = load.from, t = load.to;
            ref.tag = Ref::Tag(int(t));
            if (f == Type::F32 || f == Type::F64) {
                uint32_t sz = f == Type::F32 ? 4 : 8;
                charge(budget, sz);
                bounds(buf, len, at, sz);
                uint64_t raw = get_uint(buf, at, sz);
                ref.d = f == Type::F32 ? double(bits_f32(uint32_t(raw))) : bits_f64(raw);
                return ref;
            }
            uint32_t sz = slot_size_align(Type::scalar(f)).first;
            charge(budget, sz);
            bounds(buf, len, at, sz);
            uint64_t raw = get_uint(buf, at, sz);
            bool sign = f == Type::I8 || f == Type::I16 || f == Type::I32 || f == Type::I64;
            if (sign) {
                int bits = int(sz) * 8;
                ref.i = int64_t(raw << (64 - bits)) >> (64 - bits);
            } else {
                ref.u = raw;
            }
            return ref;
        }
        case Load::Enum:
            charge(budget, 4);
            ref.tag = Ref::Enum;
            ref.e = rd_u32(buf, len, at);
            return ref;
        case Load::Str: {
            charge(budget, 8);
            uint64_t off = rd_u32(buf, len, at);
            uint64_t n = rd_u32(buf, len, off);
            charge(budget, n);
            bounds(buf, len, off + 4, n);
            if (!valid_utf8(buf + off + 4, size_t(n))) throw Error("string field is not valid UTF-8");
            ref.tag = Ref::Str;
            ref.str = std::string_view(reinterpret_cast<const char*>(buf + off + 4), size_t(n));
            return ref;
        }
        case Load::Bytes: {
            charge(budget, 8);
            uint64_t off = rd_u32(buf, len, at);
            uint64_t n = rd_u32(buf, len, off);
            charge(budget, n);
            bounds(buf, len, off + 4, n);
            ref.tag = Ref::Bytes;
            ref.bytes_ptr = buf + off + 4;
            ref.bytes_len = size_t(n);
            return ref;
        }
        case Load::Struct: {
            charge(budget, 4);
            uint32_t off = rd_u32(buf, len, at);
            ref.tag = Ref::Struct;
            ref.st = std::make_shared<StructReader>(
                StructReader{buf, len, off, &r->plans[load.plan_index], r, budget});
            return ref;
        }
        case Load::List: {
            charge(budget, 8);
            uint32_t off = rd_u32(buf, len, at);
            uint32_t count = rd_u32(buf, len, off);
            uint64_t elems_base = align_up(off + 4, load.elem->align);
            ref.tag = Ref::List;
            ref.ls = std::make_shared<ListReader>(ListReader{
                buf, len, r, load.elem->load, load.elem->stride, load.elem->align,
                load.elem->inl, elems_base, count, budget});
            return ref;
        }
        case Load::Map: {
            charge(budget, 8);
            uint32_t off = rd_u32(buf, len, at);
            uint32_t count = rd_u32(buf, len, off);
            uint64_t entries_base = align_up(off + 4, load.mp->align);
            ref.tag = Ref::Map;
            ref.mp = std::make_shared<MapReader>(
                MapReader{buf, len, r, load.mp.get(), entries_base, count, budget});
            return ref;
        }
        case Load::Union: {
            charge(budget, 8);
            uint32_t off = rd_u32(buf, len, at);
            uint32_t tag = rd_u32(buf, len, off);
            ref.tag = Ref::Union;
            ref.un = std::make_shared<UnionReader>(
                UnionReader{buf, len, r, load.un.get(), off, tag, budget});
            return ref;
        }
    }
    throw Error("bad load");
}

// materialize Ref -> Value (tag-driven; used for transcoding)
inline Value ref_to_value(const Ref& v) {
    switch (v.tag) {
        case Ref::Bool: return Value::boolean(v.b);
        case Ref::U8: case Ref::U16: case Ref::U32: case Ref::U64: return Value::u64(v.u);
        case Ref::I8: case Ref::I16: case Ref::I32: case Ref::I64: return Value::i64(v.i);
        case Ref::F32: case Ref::F64: return Value::f64(v.d);
        case Ref::Str: return Value::str(std::string(v.str));
        case Ref::Bytes:
            return Value::of_bytes(std::vector<uint8_t>(v.bytes_ptr, v.bytes_ptr + v.bytes_len));
        case Ref::Enum: return Value::en(v.e);
        case Ref::Struct: return v.st->to_value();
        case Ref::List: {
            std::vector<Value> items;
            for (uint32_t i = 0; i < v.ls->size(); i++) items.push_back(ref_to_value(v.ls->get(i)));
            return Value::of_list(std::move(items));
        }
        case Ref::Map: {
            std::vector<std::pair<Value, Value>> entries;
            for (uint32_t i = 0; i < v.mp->size(); i++) {
                auto kv = v.mp->get(i);
                entries.push_back({ref_to_value(kv.first), ref_to_value(kv.second)});
            }
            return Value::of_map(std::move(entries));
        }
        case Ref::Union:
            return Value::of_union(v.un->tag, ref_to_value(v.un->value()));
    }
    throw Error("bad ref");
}

inline Value StructReader::to_value() const {
    std::vector<std::pair<uint16_t, Value>> out;
    for (auto& f : struct_def().fields) {
        auto v = get(f.id);
        if (v) out.push_back({f.id, ref_to_value(*v)});
    }
    return Value::strct(std::move(out));
}

// ---------------------------------------------------------------------------
// Message
// ---------------------------------------------------------------------------

class Message {
public:
    const uint8_t* buf;
    size_t len;
    uint16_t flags;
    Id schema_id;
    uint32_t root_offset;
    std::optional<std::pair<size_t, size_t>> schema_range;

    static Message parse(const uint8_t* buf, size_t len) {
        if (len < HEADER_LEN) throw Error("truncated");
        // Magic is "VRT" + version digit (the wire spec 1): a wrong version digit is
        // a distinct, explicit error so a vN message is never misread as vM.
        if (std::memcmp(buf, MESSAGE_MAGIC, 4) != 0) {
            if (std::memcmp(buf, MESSAGE_MAGIC, 3) == 0)
                throw Error(std::string("unsupported wire version: message is v") +
                            char(buf[3]) + ", this build is v" + MESSAGE_MAGIC[3]);
            throw Error("bad magic");
        }
        Message m;
        m.buf = buf;
        m.len = len;
        m.flags = uint16_t(get_uint(buf, 4, 2));
        // Reject undefined flag bits and a nonzero reserved field (the wire spec 1.3).
        if (m.flags & ~FLAG_INLINE_SCHEMA) throw Error("malformed header: unknown flag bit set");
        if (get_uint(buf, 6, 2) != 0) throw Error("malformed header: reserved field is not zero");
        for (int i = 0; i < 16; i++) m.schema_id[i] = buf[8 + 15 - i];  // little-endian -> big
        m.root_offset = uint32_t(get_uint(buf, 24, 4));
        uint32_t slen = uint32_t(get_uint(buf, 28, 4));
        if (m.flags & FLAG_INLINE_SCHEMA) {
            size_t end = HEADER_LEN + slen;
            if (end > len) throw Error("truncated inline schema");
            m.schema_range = std::make_pair(HEADER_LEN, end);
        }
        return m;
    }
    static Message parse(const std::vector<uint8_t>& b) { return parse(b.data(), b.size()); }

    bool has_inline_schema() const { return schema_range.has_value(); }

    std::optional<Schema> writer_schema() const {
        if (!schema_range) return std::nullopt;
        std::vector<uint8_t> sub(buf + schema_range->first, buf + schema_range->second);
        Schema s = Schema::from_canonical(sub);
        if (s.id != schema_id) throw Error("inline schema id mismatch");
        return s;
    }

    // Unbounded root: memory-safe on any input, but no cap on total traversal
    // work — for trusted data, or untrusted data behind root_bounded / an
    // upstream size cap.
    StructReader root(const Resolver& resolver) const { return root_bounded(resolver, nullptr); }

    // Bounded root: every byte the readers touch is charged against `budget`
    // — the amplification-DoS guard for untrusted input (the wire spec 5.2).
    StructReader root_bounded(const Resolver& resolver, Budget* budget) const {
        if (resolver.writer_id() != schema_id) throw Error("schema id mismatch");
        return StructReader{buf, len, root_offset, &resolver.plans[resolver.root_plan], &resolver,
                            budget};
    }

    // Default traversal limit: max(64 KiB, 64 x message length).
    uint64_t suggested_budget() const {
        uint64_t n = uint64_t(len) * 64;
        return n < 64 * 1024 ? 64 * 1024 : n;
    }

    // Walk every reachable field/element once under `budget` (and a depth
    // limit). If it returns, one subsequent full read of the same bytes cannot
    // exceed the budget — check untrusted bytes once, then read normally.
    void verify(const Resolver& resolver, Budget* budget) const;
};

namespace detail {
constexpr uint32_t MAX_VERIFY_DEPTH = 128;
inline void verify_ref(const Ref& v, uint32_t depth);
inline void verify_struct(const StructReader& sr, uint32_t depth) {
    if (depth > MAX_VERIFY_DEPTH) throw Error("depth limit exceeded");
    for (const auto& f : sr.struct_def().fields) {
        auto v = sr.get(f.id);
        if (v) verify_ref(*v, depth);
    }
}
inline void verify_ref(const Ref& v, uint32_t depth) {
    if (v.tag == Ref::Struct && v.st) verify_struct(*v.st, depth + 1);
    else if (v.tag == Ref::List && v.ls) {
        for (uint32_t i = 0; i < v.ls->size(); i++) verify_ref(v.ls->get(i), depth + 1);
    } else if (v.tag == Ref::Map && v.mp) {
        for (uint32_t i = 0; i < v.mp->size(); i++) {
            auto kv = v.mp->get(i);
            verify_ref(kv.first, depth + 1);
            verify_ref(kv.second, depth + 1);
        }
    } else if (v.tag == Ref::Union && v.un) {
        verify_ref(v.un->value(), depth + 1);
    }
}
}  // namespace detail

inline void Message::verify(const Resolver& resolver, Budget* budget) const {
    detail::verify_struct(root_bounded(resolver, budget), 0);
}

// ---------------------------------------------------------------------------
// dump_json (self-description)
// ---------------------------------------------------------------------------

inline void json_str(std::string& out, std::string_view s) {
    out.push_back('"');
    for (char c : s) {
        unsigned char uc = uint8_t(c);
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (uc < 0x20) {
            char buf[8];
            std::snprintf(buf, sizeof(buf), "\\u%04x", uc);
            out += buf;
        } else out.push_back(c);
    }
    out.push_back('"');
}

inline std::string fmt_double(double x) {
    if (std::isnan(x) || std::isinf(x)) return "null";
    if (x == std::floor(x) && std::abs(x) < 1e18) {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "%lld", (long long)x);
        return buf;
    }
    for (int prec = 1; prec <= 17; prec++) {
        char buf[64];
        std::snprintf(buf, sizeof(buf), "%.*g", prec, x);
        if (std::strtod(buf, nullptr) == x) return buf;
    }
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.17g", x);
    return buf;
}

void dump_struct(std::string& out, const Schema& schema, const StructReader& sr, uint32_t depth);

// A map key rendered as a JSON string (JSON object keys are always strings).
inline std::string map_key_str(const Ref& k) {
    switch (k.tag) {
        case Ref::Str: return std::string(k.str);
        case Ref::Bool: return k.b ? "true" : "false";
        case Ref::U8: case Ref::U16: case Ref::U32: case Ref::U64: return std::to_string(k.u);
        case Ref::I8: case Ref::I16: case Ref::I32: case Ref::I64: return std::to_string(k.i);
        case Ref::Enum: return std::to_string(k.e);
        default: return "";
    }
}

inline void dump_value(std::string& out, const Schema& schema, const Type& ty, const Ref& v,
                       uint32_t depth) {
    if (depth > MAX_DUMP_DEPTH) throw Error("depth limit exceeded");
    switch (v.tag) {
        case Ref::Bool: out += v.b ? "true" : "false"; break;
        case Ref::U8: case Ref::U16: case Ref::U32: case Ref::U64:
            out += std::to_string(v.u); break;
        case Ref::I8: case Ref::I16: case Ref::I32: case Ref::I64:
            out += std::to_string(v.i); break;
        case Ref::F32: case Ref::F64: out += fmt_double(v.d); break;
        case Ref::Str: json_str(out, v.str); break;
        case Ref::Bytes: {
            out.push_back('"');
            static const char* hexd = "0123456789abcdef";
            for (size_t k = 0; k < v.bytes_len; k++) {
                out.push_back(hexd[v.bytes_ptr[k] >> 4]);
                out.push_back(hexd[v.bytes_ptr[k] & 0xf]);
            }
            out.push_back('"');
            break;
        }
        case Ref::Enum: {
            const std::string* name =
                ty.kind == Type::Enum ? schema.enum_def(ty.index).name_of(v.e) : nullptr;
            if (name) json_str(out, *name);
            else out += std::to_string(v.e);
            break;
        }
        case Ref::Struct: dump_struct(out, schema, *v.st, depth + 1); break;
        case Ref::List: {
            out.push_back('[');
            for (uint32_t k = 0; k < v.ls->size(); k++) {
                if (k) out.push_back(',');
                dump_value(out, schema, *ty.elem, v.ls->get(k), depth + 1);
            }
            out.push_back(']');
            break;
        }
        case Ref::Map: {
            out.push_back('{');
            for (uint32_t k = 0; k < v.mp->size(); k++) {
                if (k) out.push_back(',');
                auto kv = v.mp->get(k);
                json_str(out, map_key_str(kv.first));
                out.push_back(':');
                dump_value(out, schema, *ty.val, kv.second, depth + 1);
            }
            out.push_back('}');
            break;
        }
        case Ref::Union: {
            out.push_back('{');
            json_str(out, std::to_string(v.un->tag));
            out.push_back(':');
            dump_value(out, schema, ty.variants[v.un->tag], v.un->value(), depth + 1);
            out.push_back('}');
            break;
        }
    }
}

inline void dump_struct(std::string& out, const Schema& schema, const StructReader& sr,
                        uint32_t depth) {
    if (depth > MAX_DUMP_DEPTH) throw Error("depth limit exceeded");
    out.push_back('{');
    bool first = true;
    for (auto& f : sr.struct_def().fields) {
        auto v = sr.get_or_default(f.id);
        if (!v) continue;
        if (!first) out.push_back(',');
        first = false;
        json_str(out, f.name);
        out.push_back(':');
        dump_value(out, schema, f.ty, *v, depth);
    }
    out.push_back('}');
}

inline std::string dump_json(const uint8_t* buf, size_t len) {
    Message msg = Message::parse(buf, len);
    auto schema = msg.writer_schema();
    if (!schema) throw Error("message carries no inline schema");
    Resolver resolver = Resolver::identity(*schema);
    // The dump walks the entire message, so it is budgeted by default: a
    // crafted offset-aliasing message trips the traversal budget instead of
    // doing work super-linear in the buffer (the wire spec 5.2).
    Budget budget(msg.suggested_budget());
    StructReader root = msg.root_bounded(resolver, &budget);
    std::string out;
    dump_struct(out, *schema, root, 0);
    return out;
}
inline std::string dump_json(const std::vector<uint8_t>& b) { return dump_json(b.data(), b.size()); }

// ---------------------------------------------------------------------------
// The `.verit` file (VRTF) — see the File Format Specification
// ---------------------------------------------------------------------------
//
// One self-contained, appendable file holding many messages plus the schemas to
// read them. Reads are zero-copy: get() returns a (ptr,len) view into the image.
//
// FileView and FileBuilder are pure memory — no I/O, so they work over an mmap
// you manage yourself. On-disk mutation (append/commit/compact with fsync) is
// deferred per ADR-0002 §6, which stages writers by demand.

constexpr const char* FILE_MAGIC = "VRTF";
constexpr uint8_t FILE_VERSION = 1;
constexpr size_t FILE_HEADER_LEN = 32;
// One cache line, with eight reserved bytes so the next footer field does not
// require a version bump.
constexpr size_t FOOTER_LEN = 64;
// id(8) + offset(8) + length(8) + schema_id(16).
constexpr size_t INDEX_ENTRY_LEN = 40;
// Record ids start at 1, so 0 is available as "no record".
constexpr uint64_t FIRST_RECORD_ID = 1;
constexpr const char* BUNDLE_MAGIC = "VRSB";
constexpr uint8_t BUNDLE_VERSION = 1;
constexpr size_t BUNDLE_HEADER_LEN = 12;
constexpr uint64_t FILE_ALIGN = 8;

// CRC-32 (IEEE, reflected, poly 0xEDB88320) — the footer's commit check.
// Bitwise rather than table-driven: it only ever covers the 56-byte footer
// prefix, and the loop is trivially portable.
inline uint32_t crc32_file(const uint8_t* data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int k = 0; k < 8; k++) {
            uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

inline uint64_t file_align_up(uint64_t x) { return (x + FILE_ALIGN - 1) & ~(FILE_ALIGN - 1); }

// One index entry: a record's identity, extent, and schema.
struct FileRecord {
    // Monotonic, never reused, preserved across removal and compaction —
    // unlike its position.
    uint64_t id = 0;
    uint64_t offset = 0;
    uint64_t length = 0;
    Id schema_id{};
};

// The authoritative statement of a file's committed state (spec §7).
struct FileFooter {
    uint64_t generation = 0;
    uint64_t index_offset = 0;
    uint64_t schema_offset = 0;
    uint32_t schema_len = 0;
    uint32_t record_count = 0;
    uint64_t file_len = 0;
    // Persisted rather than derived: deriving it as max+1 would reissue an id
    // after the highest-id record is removed.
    uint64_t next_record_id = 0;
};

inline std::vector<uint8_t> encode_file_footer(const FileFooter& f) {
    std::vector<uint8_t> b(FOOTER_LEN, 0);
    put_uint(b, 0, f.generation, 8);
    put_uint(b, 8, f.index_offset, 8);
    put_uint(b, 16, f.schema_offset, 8);
    put_uint(b, 24, f.schema_len, 4);
    put_uint(b, 28, f.record_count, 4);
    put_uint(b, 32, f.file_len, 8);
    put_uint(b, 40, f.next_record_id, 8);
    // b[48..56] reserved, stays zero.
    put_uint(b, 56, crc32_file(b.data(), 56), 4);
    std::memcpy(b.data() + 60, FILE_MAGIC, 4);
    return b;
}

// A footer candidate at absolute offset `at`, accepted only if the trailing
// magic, the CRC, the zero reserved field, and the self-referential
// file_len == at + FOOTER_LEN all agree. That last check pins a footer to its
// own position, so VRTF bytes inside record data cannot be mistaken for one.
inline bool decode_file_footer_at(const uint8_t* buf, size_t len, uint64_t at, FileFooter& out) {
    if (at + FOOTER_LEN > len) return false;
    const uint8_t* f = buf + at;
    if (std::memcmp(f + 60, FILE_MAGIC, 4) != 0) return false;
    if (uint32_t(get_uint(f, 56, 4)) != crc32_file(f, 56)) return false;
    if (get_uint(f, 48, 8) != 0) return false;
    uint64_t file_len = get_uint(f, 32, 8);
    if (file_len != at + FOOTER_LEN) return false;
    out.generation = get_uint(f, 0, 8);
    out.index_offset = get_uint(f, 8, 8);
    out.schema_offset = get_uint(f, 16, 8);
    out.schema_len = uint32_t(get_uint(f, 24, 4));
    out.record_count = uint32_t(get_uint(f, 28, 4));
    out.file_len = file_len;
    out.next_record_id = get_uint(f, 40, 8);
    return true;
}

inline std::vector<uint8_t> file_header_bytes() {
    std::vector<uint8_t> h(FILE_HEADER_LEN, 0);
    std::memcpy(h.data(), FILE_MAGIC, 4);
    h[4] = FILE_VERSION;
    return h;
}

// Decode a VRSB schema bundle. Every schema is decoded from its canonical bytes
// and its id recomputed, so a tampered bundle is rejected rather than trusted.
inline std::map<Id, Schema> parse_bundle(const uint8_t* data, size_t len) {
    if (len < BUNDLE_HEADER_LEN) throw Error("schema bundle truncated");
    if (std::memcmp(data, BUNDLE_MAGIC, 4) != 0) throw Error("bad schema-bundle magic");
    if (data[4] != BUNDLE_VERSION) throw Error("unsupported schema-bundle version");
    size_t count = size_t(get_uint(data, 8, 4));
    std::map<Id, Schema> out;
    size_t pos = BUNDLE_HEADER_LEN;
    for (size_t i = 0; i < count; i++) {
        if (pos + 4 > len) throw Error("schema bundle truncated");
        size_t n = size_t(get_uint(data, pos, 4));
        pos += 4;
        if (pos + n > len) throw Error("schema bundle entry out of bounds");
        std::vector<uint8_t> canon(data + pos, data + pos + n);
        Schema s = Schema::from_canonical(canon);
        out.emplace(s.id, s);
        pos += n;
    }
    if (pos != len) throw Error("trailing bytes after schema bundle");
    return out;
}

// Serialize schemas into a VRSB bundle, ordered by id so the bytes are
// deterministic. Id is big-endian, so std::map's ordering IS ordering by the
// u128 value.
inline std::vector<uint8_t> to_bundle(const std::map<Id, Schema>& schemas) {
    std::vector<uint8_t> out;
    out.insert(out.end(), BUNDLE_MAGIC, BUNDLE_MAGIC + 4);
    out.push_back(BUNDLE_VERSION);
    out.insert(out.end(), {0, 0, 0});
    push_uint(out, schemas.size(), 4);
    for (const auto& kv : schemas) {
        push_uint(out, kv.second.canonical.size(), 4);
        out.insert(out.end(), kv.second.canonical.begin(), kv.second.canonical.end());
    }
    return out;
}

// A read-only, zero-copy view over a .verit file image.
//
// open() validates the header, footer, schema section, and every index entry up
// front, so each later get() is a bounds-free view.
class FileView {
public:
    const uint8_t* buf = nullptr;
    size_t buf_len = 0;
    FileFooter footer;
    std::map<Id, Schema> schemas;

    static FileView open(const uint8_t* buf, size_t len) {
        FileView v;
        v.buf = buf;
        v.buf_len = len;
        v.check_header();
        if (len < FILE_HEADER_LEN + FOOTER_LEN) throw Error("truncated");
        v.footer = v.find_footer();
        const FileFooter& f = v.footer;

        // Geometry (spec §6, §7).
        if (f.file_len > len) throw Error("bad .verit file: footer claims more bytes than the image has");
        if (f.schema_offset % FILE_ALIGN != 0 || f.index_offset % FILE_ALIGN != 0)
            throw Error("bad .verit file: misaligned schema or index offset");
        if (f.schema_offset < FILE_HEADER_LEN)
            throw Error("bad .verit file: schema section overlaps the header");
        uint64_t schema_end = f.schema_offset + f.schema_len;
        if (schema_end < f.schema_offset || schema_end > f.index_offset)
            throw Error("bad .verit file: schema section overlaps the index");
        // record_count is attacker-controlled: proven by arithmetic before
        // anything is allocated or indexed (spec §10).
        uint64_t index_bytes = uint64_t(f.record_count) * INDEX_ENTRY_LEN;
        uint64_t index_end = f.index_offset + index_bytes;
        if (index_end < f.index_offset || index_end != f.file_len - FOOTER_LEN)
            throw Error("bad .verit file: index does not end at the footer");

        v.schemas = parse_bundle(buf + f.schema_offset, size_t(schema_end - f.schema_offset));

        // Every entry, once (spec §6).
        uint64_t prev_id = 0;
        for (size_t i = 0; i < v.size(); i++) {
            FileRecord r = v.record(i);
            if (r.id == 0) throw Error("bad .verit file: record id 0 is reserved");
            if (r.id <= prev_id) throw Error("bad .verit file: record ids are not strictly ascending");
            prev_id = r.id;
            if (r.offset % FILE_ALIGN != 0) throw Error("bad .verit file: misaligned record");
            if (r.offset < FILE_HEADER_LEN) throw Error("bad .verit file: record overlaps the header");
            uint64_t end = r.offset + r.length;
            if (end < r.offset || end > f.schema_offset)
                throw Error("bad .verit file: record outside the record region");
            if (v.schemas.find(r.schema_id) == v.schemas.end())
                throw Error("bad .verit file: index references schema " + id_hex(r.schema_id) +
                            ", which its schema section does not contain");
        }
        if (f.next_record_id <= prev_id)
            throw Error("bad .verit file: next_record_id does not exceed every record id");
        return v;
    }

    static FileView open(const std::vector<uint8_t>& b) { return open(b.data(), b.size()); }

    size_t size() const { return footer.record_count; }
    bool empty() const { return footer.record_count == 0; }
    uint64_t generation() const { return footer.generation; }
    uint64_t next_record_id() const { return footer.next_record_id; }
    uint64_t file_len() const { return footer.file_len; }

    FileRecord record(size_t i) const {
        if (i >= size()) throw Error("list index out of bounds");
        size_t base = size_t(footer.index_offset) + i * INDEX_ENTRY_LEN;
        FileRecord r;
        r.id = get_uint(buf, base, 8);
        r.offset = get_uint(buf, base + 8, 8);
        r.length = get_uint(buf, base + 16, 8);
        // The index stores the schema id little-endian, like every other
        // multi-byte integer on the wire; Id is big-endian here, exactly as
        // Message::parse handles the header.
        for (int k = 0; k < 16; k++) r.schema_id[size_t(k)] = buf[base + 24 + 15 - size_t(k)];
        return r;
    }

    // Record i's raw message bytes, borrowing the image.
    std::pair<const uint8_t*, size_t> get(size_t i) const {
        FileRecord r = record(i);
        return {buf + r.offset, size_t(r.length)};
    }

    // Read from the index — no record bytes are touched, so filtering a large
    // mapped file by type stays in one contiguous region.
    Id schema_id_of(size_t i) const { return record(i).schema_id; }

    const Schema& schema_of(size_t i) const {
        auto it = schemas.find(schema_id_of(i));
        if (it == schemas.end()) throw Error("schema missing from the file's schema section");
        return it->second;
    }

    Message message_at(size_t i) const {
        auto [p, n] = get(i);
        return Message::parse(p, n);
    }

    // The position of the record with this id, or size() if absent.
    //
    // A binary search: ids ascend with the index (appends are monotonic and
    // neither removal nor compaction reorders), and open() proved it.
    size_t find_by_id(uint64_t id) const {
        size_t lo = 0, hi = size();
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            uint64_t mid_id = record(mid).id;
            if (mid_id == id) return mid;
            if (mid_id < id) lo = mid + 1; else hi = mid;
        }
        return size();
    }

    // Every record whose id exceeds `id`, in order — a tailing reader's
    // "everything since my checkpoint". Pass 0 for the whole file.
    std::vector<FileRecord> records_after(uint64_t id) const {
        size_t lo = 0, hi = size();
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (record(mid).id <= id) lo = mid + 1; else hi = mid;
        }
        std::vector<FileRecord> out;
        for (size_t i = lo; i < size(); i++) out.push_back(record(i));
        return out;
    }

    // Builds a resolver on every call. Resolution is a per-schema-pair cost, so
    // use resolvers() when looping over a large file.
    Resolver resolver_for(size_t i, const Schema& reader) const {
        return Resolver(schema_of(i), reader);
    }

    // Resolve every schema this file's records use into `reader`, once each.
    // Schemas that do not resolve are simply absent, so a reader can walk a
    // mixed-schema file and skip what is not for it.
    std::map<Id, Resolver> resolvers(const Schema& reader) const {
        std::map<Id, Resolver> out;
        for (size_t i = 0; i < size(); i++) {
            Id sid = schema_id_of(i);
            if (out.find(sid) != out.end()) continue;
            auto it = schemas.find(sid);
            if (it == schemas.end()) continue;
            try {
                out.emplace(sid, Resolver(it->second, reader));
            } catch (const Error&) { /* not for this reader */ }
        }
        return out;
    }

    // Render record i as JSON using only this file's bytes.
    std::string dump_json_at(size_t i) const {
        const Schema& schema = schema_of(i);
        Message msg = message_at(i);
        if (msg.schema_id != schema.id) throw Error("schema id mismatch");
        Resolver resolver = Resolver::identity(schema);
        Budget budget(msg.suggested_budget());
        StructReader root = msg.root_bounded(resolver, &budget);
        std::string out;
        dump_struct(out, schema, root, 0);
        return out;
    }

private:
    void check_header() const {
        if (buf_len < FILE_HEADER_LEN) throw Error("truncated");
        if (std::memcmp(buf, FILE_MAGIC, 4) != 0) {
            if (std::memcmp(buf, "VRTC", 4) == 0)
                throw Error("bad .verit file: this is a deprecated .vertc container");
            throw Error("bad .verit file: bad magic (not a .verit file)");
        }
        if (buf[4] != FILE_VERSION) throw Error("bad .verit file: unsupported .verit file version");
        if (buf[5] != 0 || get_uint(buf, 6, 2) != 0)
            throw Error("bad .verit file: nonzero reserved header field");
        uint32_t required = uint32_t(get_uint(buf, 8, 4));
        if (required != 0) throw Error("bad .verit file: unsupported required feature bits");
        // buf[12..16] is optional_features: unknown bits are ignored by design.
        if (get_uint(buf, 16, 8) != 0 || get_uint(buf, 24, 8) != 0)
            throw Error("bad .verit file: nonzero reserved header field");
    }

    // Scan back from the end over 8-aligned offsets for the newest valid
    // footer. An intact file resolves on the first candidate; one torn
    // mid-commit transparently opens at the previous generation (spec §7.2).
    FileFooter find_footer() const {
        uint64_t pos = (uint64_t(buf_len) - FOOTER_LEN) & ~(FILE_ALIGN - 1);
        for (;;) {
            FileFooter f;
            if (decode_file_footer_at(buf, buf_len, pos, f)) return f;
            if (pos < FILE_HEADER_LEN + FILE_ALIGN) throw Error("no valid footer in .verit file");
            pos -= FILE_ALIGN;
        }
    }
};

// The tail of a commit: the schema section and index, then the footer that
// commits them.
//
// Kept in two pieces on purpose. Spec 7.1 requires everything the footer points
// at to be durable *before* the footer exists, so an on-disk writer must be
// able to flush between them. Skipping that is the one way this design corrupts
// a file.
struct CommitTail {
    // Schema section, alignment padding, and the index.
    std::vector<uint8_t> body;
    // The 64-byte commit point, written only after `body` is durable.
    std::vector<uint8_t> footer;
    // Total committed extent this tail produces.
    uint64_t file_len = 0;
};

// Serialize the tail for records already placed below `tail_start` (8-aligned).
// Shared by FileBuilder and the on-disk FileWriter in veritate_file_io.hpp, so
// the in-memory and incremental writers cannot produce different bytes.
inline CommitTail commit_tail(const std::vector<FileRecord>& index,
                              const std::map<Id, Schema>& schemas,
                              uint64_t tail_start,
                              uint64_t generation,
                              uint64_t next_record_id) {
    std::map<Id, Schema> live;
    for (const auto& r : index) {
        auto it = schemas.find(r.schema_id);
        if (it == schemas.end())
            throw Error("schema " + id_hex(r.schema_id) + " missing for a record");
        live.emplace(r.schema_id, it->second);
    }
    std::vector<uint8_t> section = to_bundle(live);

    uint64_t schema_offset = tail_start;
    uint64_t index_offset = file_align_up(schema_offset + section.size());
    uint64_t file_len =
        index_offset + uint64_t(index.size()) * INDEX_ENTRY_LEN + FOOTER_LEN;

    CommitTail out;
    out.file_len = file_len;
    out.body = section;
    out.body.resize(size_t(index_offset - schema_offset), 0);  // pad to the index
    for (const auto& r : index) {
        push_uint(out.body, r.id, 8);
        push_uint(out.body, r.offset, 8);
        push_uint(out.body, r.length, 8);
        // big-endian id -> little-endian wire
        for (int k = 15; k >= 0; k--) out.body.push_back(r.schema_id[size_t(k)]);
    }

    FileFooter f;
    f.generation = generation;
    f.index_offset = index_offset;
    f.schema_offset = schema_offset;
    f.schema_len = uint32_t(section.size());
    f.record_count = uint32_t(index.size());
    f.file_len = file_len;
    f.next_record_id = next_record_id;
    out.footer = encode_file_footer(f);
    return out;
}

// Build a complete generation-1 .verit file in memory.
//
// Deterministic: the same records added in the same order always produce the
// same bytes, which is what makes it checkable against the golden corpus
// (spec §11.5).
class FileBuilder {
public:
    FileBuilder() : buf_(file_header_bytes()) {}

    // Encode `value` against `schema` and append it, returning its record id.
    // Written hash-only — the schema goes to the file's schema section once.
    uint64_t append(const Schema& schema, const Value& value) {
        return append_message(schema, encode(schema, value, SchemaMode::HashOnly));
    }

    uint64_t append_message(const Schema& schema, const std::vector<uint8_t>& data) {
        return append_message_with_id(schema, data, next_id_);
    }

    // Append under an explicit id — the compaction path, where ids are
    // preserved rather than reassigned. Ids must ascend strictly.
    uint64_t append_message_with_id(const Schema& schema, const std::vector<uint8_t>& data, uint64_t id) {
        return append_message_with_id(schema, data.data(), data.size(), id);
    }

    uint64_t append_message_with_id(const Schema& schema, const uint8_t* data, size_t len, uint64_t id) {
        if (id < next_id_) throw Error("record ids must be strictly ascending");
        Message msg = Message::parse(data, len);
        if (msg.schema_id != schema.id) throw Error("schema id mismatch");
        schemas_.emplace(schema.id, schema);
        return push(data, len, schema.id, id);
    }

    // Append an inline-schema message, lifting its schema out of the message.
    uint64_t append_self_describing(const uint8_t* data, size_t len) {
        Message msg = Message::parse(data, len);
        auto schema = msg.writer_schema();
        if (!schema) throw Error("message carries no inline schema");
        schemas_.emplace(schema->id, *schema);
        return push(data, len, schema->id, next_id_);
    }

    // Ensure the finished file's next_record_id is at least n — how compaction
    // carries the id counter across a rewrite, so a purged record's id is never
    // reissued.
    FileBuilder& reserve_next_record_id(uint64_t n) {
        if (n > next_id_) next_id_ = n;
        return *this;
    }

    size_t size() const { return index_.size(); }

    // Append the schema section, index, and generation-1 footer.
    std::vector<uint8_t> finish() {
        uint64_t tail_start = file_align_up(buf_.size());
        buf_.resize(size_t(tail_start), 0);
        CommitTail tail = commit_tail(index_, schemas_, tail_start, 1, next_id_);
        buf_.insert(buf_.end(), tail.body.begin(), tail.body.end());
        buf_.insert(buf_.end(), tail.footer.begin(), tail.footer.end());
        if (buf_.size() != tail.file_len) throw Error("internal: file length mismatch");
        return buf_;
    }

    // The records placed so far, and the schemas they reference. Exposed so an
    // on-disk writer can rebuild a file through this same builder.
    const std::vector<FileRecord>& index() const { return index_; }
    const std::map<Id, Schema>& schemas() const { return schemas_; }
    uint64_t next_record_id() const { return next_id_; }

private:
    uint64_t push(const uint8_t* data, size_t len, const Id& schema_id, uint64_t id) {
        uint64_t offset = file_align_up(buf_.size());
        buf_.resize(size_t(offset), 0);
        buf_.insert(buf_.end(), data, data + len);
        FileRecord r;
        r.id = id;
        r.offset = offset;
        r.length = len;
        r.schema_id = schema_id;
        index_.push_back(r);
        next_id_ = id + 1;
        return id;
    }

    std::vector<uint8_t> buf_;
    std::vector<FileRecord> index_;
    std::map<Id, Schema> schemas_;
    uint64_t next_id_ = FIRST_RECORD_ID;
};

}  // namespace veritate

