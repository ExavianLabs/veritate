// Cross-language interop harness (Go side). Mirrors examples/interop.rs and
// py/interop.py, ts/interop.ts, cpp/interop.cpp — same corpus, same field
// order (id-ascending), so encodings are byte-identical across every language.
//
//	go run ./cmd/interop emit   <dir>
//	go run ./cmd/interop verify <dir>
//
// `verify` transcodes each foreign fixture (decode -> re-encode) and asserts the
// bytes reproduce exactly, plus schema-id and dump_json agreement.
package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	v "github.com/exavianlabs/veritate/ports/go"
)

type kase struct {
	name   string
	schema *v.Schema
	value  v.Struct
}

func corpus() []kase {
	var cases []kase

	scalars := build(v.NewBuilder().AddStruct("Rec", []v.DraftField{
		v.F(1, "flag", v.Sc("bool")), v.F(2, "n", v.Sc("u32")), v.F(3, "big", v.Sc("u64")),
		v.F(4, "sign", v.Sc("i32")), v.F(5, "ratio", v.Sc("f64")), v.F(6, "name", v.Sc("str")),
		v.F(7, "blob", v.Sc("bytes")),
	}), "Rec")
	cases = append(cases, kase{"scalars", scalars, v.St(
		v.KV{ID: 1, V: true}, v.KV{ID: 2, V: uint32(42)}, v.KV{ID: 3, V: uint64(0xFFFFFFFF0000)},
		v.KV{ID: 4, V: int32(-12345)}, v.KV{ID: 5, V: float64(2.5)}, v.KV{ID: 6, V: "veritate"},
		v.KV{ID: 7, V: []byte{0xde, 0xad}},
	)})

	nested := build(v.NewBuilder().
		AddEnum("Level", []v.Variant{
			{Value: 0, Name: "Debug"}, {Value: 1, Name: "Info"}, {Value: 2, Name: "Error"}}).
		AddDenseStruct("Point", []v.DraftField{v.F(1, "x", v.Sc("f64")), v.F(2, "y", v.Sc("f64"))}).
		AddStruct("Doc", []v.DraftField{
			v.F(1, "title", v.Sc("str")), v.F(2, "level", v.Named("Level")),
			v.F(3, "origin", v.Named("Point")), v.F(4, "path", v.List(v.Named("Point"))),
			v.F(5, "tags", v.List(v.Sc("str"))),
		}), "Doc")
	cases = append(cases, kase{"nested", nested, v.St(
		v.KV{ID: 1, V: "doc"}, v.KV{ID: 2, V: uint32(2)},
		v.KV{ID: 3, V: v.St(v.KV{ID: 1, V: float64(1.5)}, v.KV{ID: 2, V: float64(-2.5)})},
		v.KV{ID: 4, V: []any{
			v.St(v.KV{ID: 1, V: float64(0.0)}, v.KV{ID: 2, V: float64(0.0)}),
			v.St(v.KV{ID: 1, V: float64(1.0)}, v.KV{ID: 2, V: float64(1.0)}),
		}},
		v.KV{ID: 5, V: []any{"a", "bb"}},
	)})

	packed := build(v.NewBuilder().AddPackedStruct("Wide", []v.DraftField{
		v.F(1, "a", v.Sc("u8")), v.F(2, "b", v.Sc("u64")), v.F(3, "c", v.Sc("str")),
		v.F(4, "d", v.Sc("u32")), v.F(5, "e", v.Sc("bool")), v.F(6, "f", v.Sc("f64")),
	}), "Wide")
	cases = append(cases, kase{"packed", packed, v.St(
		v.KV{ID: 2, V: uint64(9)}, v.KV{ID: 3, V: "packed"}, v.KV{ID: 6, V: float64(3.25)},
	)})

	nestedlists := build(v.NewBuilder().AddStruct("M", []v.DraftField{
		v.F(1, "grid", v.List(v.List(v.Sc("u16")))), v.F(2, "words", v.List(v.Sc("str"))),
	}), "M")
	cases = append(cases, kase{"nestedlists", nestedlists, v.St(
		v.KV{ID: 1, V: []any{
			[]any{uint16(1), uint16(2), uint16(3)}, []any{}, []any{uint16(9)},
		}},
		v.KV{ID: 2, V: []any{"x", "yy", "zzz"}},
	)})

	maps := build(v.NewBuilder().AddStruct("Maps", []v.DraftField{
		v.F(1, "labels", v.Map(v.Sc("u32"), v.Sc("string"))),
		v.F(2, "ratios", v.Map(v.Sc("string"), v.Sc("f64"))),
	}), "Maps")
	cases = append(cases, kase{"maps", maps, v.St(
		v.KV{ID: 1, V: []v.MapEntry{{K: uint32(10), V: "ten"}, {K: uint32(2), V: "two"}, {K: uint32(7), V: "seven"}}},
		v.KV{ID: 2, V: []v.MapEntry{{K: "half", V: float64(0.5)}, {K: "quarter", V: float64(0.25)}}},
	)})

	unions := build(v.NewBuilder().
		AddDenseStruct("Point", []v.DraftField{v.F(1, "x", v.Sc("f64")), v.F(2, "y", v.Sc("f64"))}).
		AddStruct("Variants", []v.DraftField{
			v.F(1, "a", v.Union([]v.Dt{v.Sc("u32"), v.Sc("string")})),
			v.F(2, "b", v.Union([]v.Dt{v.Named("Point"), v.Sc("bool")})),
		}), "Variants")
	cases = append(cases, kase{"unions", unions, v.St(
		v.KV{ID: 1, V: v.UnionV{Tag: 1, V: "hi"}},
		v.KV{ID: 2, V: v.UnionV{Tag: 0, V: v.St(v.KV{ID: 1, V: float64(1.5)}, v.KV{ID: 2, V: float64(-2.5)})}},
	)})

	defaults := build(v.NewBuilder().AddStruct("Cfg", []v.DraftField{
		v.F(1, "retries", v.Sc("u32")), v.F(2, "name", v.Sc("str")),
	}).SetDefault("Cfg", 1, uint32(3)), "Cfg")
	cases = append(cases, kase{"defaults", defaults, v.St(v.KV{ID: 2, V: "svc"})})

	empty := build(v.NewBuilder().AddStruct("E", []v.DraftField{
		v.F(1, "a", v.Sc("u32")), v.F(2, "b", v.Sc("str")),
	}), "E")
	cases = append(cases, kase{"empty", empty, v.St()})

	return cases
}

func build(b *v.Builder, root string) *v.Schema {
	s, err := b.Build(root)
	if err != nil {
		panic(err)
	}
	return s
}

func emit(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	var lines []string
	cases := corpus()
	for _, c := range cases {
		data, err := v.Encode(c.schema, c.value, v.Inline)
		if err != nil {
			return fmt.Errorf("encode %s: %w", c.name, err)
		}
		if err := os.WriteFile(filepath.Join(dir, c.name+".bin"), data, 0o644); err != nil {
			return err
		}
		dump, err := v.DumpJSON(data)
		if err != nil {
			return fmt.Errorf("dump %s: %w", c.name, err)
		}
		lines = append(lines, fmt.Sprintf("%s\t%s\t%s", c.name, c.schema.IDHex(), dump))
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.tsv"),
		[]byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Printf("go: emitted %d cases to %s\n", len(cases), dir)
	return nil
}

// tryTranscode runs the decode->re-encode path with panics recovered as errors,
// since the reader surface signals malformed structure via panic.
func tryTranscode(schema *v.Schema, data []byte) (reenc []byte, dump string, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	resolver := v.Identity(schema)
	msg, e := v.Parse(data)
	if e != nil {
		return nil, "", e
	}
	root, e := msg.Root(resolver)
	if e != nil {
		return nil, "", e
	}
	value := root.ToValue()
	reenc, e = v.Encode(schema, value, v.Inline)
	if e != nil {
		return nil, "", e
	}
	dump, e = v.DumpJSON(data)
	if e != nil {
		return nil, "", e
	}
	return reenc, dump, nil
}

func verify(dir string) (bool, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.tsv"))
	if err != nil {
		return false, err
	}
	npass, nfail := 0, 0
	for _, line := range strings.Split(string(raw), "\n") {
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 3)
		if len(parts) != 3 {
			continue
		}
		name, idHex, wantDump := parts[0], parts[1], parts[2]
		var errs []string

		expected, e := v.IDFromHex(idHex)
		if e != nil {
			errs = append(errs, "bad manifest id: "+e.Error())
		}
		data, e := os.ReadFile(filepath.Join(dir, name+".bin"))
		if e != nil {
			errs = append(errs, "read bin: "+e.Error())
		}

		if len(errs) == 0 {
			msg, e := v.Parse(data)
			if e != nil {
				errs = append(errs, "parse: "+e.Error())
			} else {
				if msg.SchemaID != expected {
					errs = append(errs, "envelope schema id != manifest")
				}
				schema, e := msg.WriterSchema()
				if e != nil {
					errs = append(errs, "writer schema: "+e.Error())
				} else if schema == nil {
					errs = append(errs, "no inline schema")
				} else {
					if schema.ID != expected {
						errs = append(errs, "re-derived schema id != manifest")
					}
					reenc, dump, e := tryTranscode(schema, data)
					if e != nil {
						errs = append(errs, "transcode error: "+e.Error())
					} else {
						if !bytes.Equal(reenc, data) {
							errs = append(errs, fmt.Sprintf("transcode not byte-identical (%d vs %d bytes)", len(reenc), len(data)))
						}
						if dump != wantDump {
							errs = append(errs, fmt.Sprintf("dump mismatch: %s != %s", dump, wantDump))
						}
					}
				}
			}
		}

		if len(errs) > 0 {
			nfail++
			fmt.Printf("go verify: %-12s FAIL — %s\n", name, strings.Join(errs, "; "))
		} else {
			npass++
			fmt.Printf("go verify: %-12s PASS\n", name)
		}
	}
	fmt.Printf("go verify: %d passed, %d failed\n", npass, nfail)
	return nfail == 0, nil
}

func main() {
	if len(os.Args) != 3 || (os.Args[1] != "emit" && os.Args[1] != "verify") {
		fmt.Fprintln(os.Stderr, "usage: interop <emit|verify> <dir>")
		os.Exit(2)
	}
	if os.Args[1] == "emit" {
		if err := emit(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	ok, err := verify(os.Args[2])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if !ok {
		os.Exit(1)
	}
}
