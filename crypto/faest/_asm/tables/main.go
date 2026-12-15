// Command tables turns the constant tables of libfaest into the files that
// internal/params embeds and tests.
//
// It reads src/faest/tables.c and src/faest/qs_constants.h from a libfaest
// checkout and writes, below the output directory:
//
//   - internal/params/tables/<set>.bin, one blob per table set, and
//     internal/params/tables/qs.bin
//   - internal/params/testdata/tables.sha256, the SHA-256 of each array in
//     sha256sum format, except f_gfni, w_tree_gfni and w_gate_gfni, which the
//     port doesn't use
//
// Run it from the _asm directory against the commit that NOTICE names:
//
//	go run ./tables -src <libfaest checkout> -out ..
//
// There is no go:generate line for it, because it needs that checkout. To check
// that the committed files are current, run it against a checkout at that
// commit and run git diff --exit-code.
//
// The parser accepts only the exact shapes libfaest generates and fails on
// anything else: an array it doesn't know, a missing array, or an element
// count that differs from the declared size.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const (
	dirPerm     = 0o750
	filePerm    = 0o600
	bitsPerByte = 8
)

var errSource = errors.New("unexpected C source")

// fail returns an error that wraps errSource.
func fail(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errSource, fmt.Sprintf(format, args...))
}

// sets lists the table sets in blob order. The tables.c prefix is the part
// between the leading "t" and the array name.
//
//nolint:gochecknoglobals // read-only table
var sets = []struct{ name, prefix string }{
	{"128s", "128s"},
	{"128f", "128f"},
	{"192s", "192s"},
	{"192f", "192f"},
	{"256s", "256s"},
	{"256f", "256f"},
	{"em-192s", "em_192s"},
	{"em-192f", "em_192f"},
}

// arrays lists the arrays of each table set. Each has the C name suffix, the
// element width in bytes, and whether it goes into the blob and into the
// digest file. The blob holds the first seven, in this order.
//
// The digest file also lists the arrays that the port derives instead of
// embedding, so that a test can check them: w_crt_m4r, and w_crt_gfni and
// g_gfni for the GFNI tier. f_gfni, w_tree_gfni and w_gate_gfni are parsed
// and counted but not listed, because the port computes those products in
// generic Go.
//
//nolint:gochecknoglobals // read-only table
var arrays = []struct {
	name   string
	width  int
	blob   bool
	digest bool
}{
	{"f", 8, true, true},
	{"g", 8, true, true},
	{"w_tree", 8, true, true},
	{"w_gate", 8, true, true},
	{"w_crt", 8, true, true},
	{"m_tree", 8, true, true},
	{"moduli", 2, true, true},
	{"w_crt_gfni", 8, false, true},
	{"g_gfni", 8, false, true},
	{"w_crt_m4r", 2, false, true},
	{"f_gfni", 8, false, false},
	{"w_tree_gfni", 8, false, false},
	{"w_gate_gfni", 8, false, false},
}

// shape is what the generator expects of a C array: its element width in bytes
// and its dimensions. A nil dims accepts one dimension of any size.
type shape struct {
	width int
	dims  []int
}

// qsArrays lists the arrays of qs_constants.h in blob order, with the
// dimensions and element width libfaest declares.
//
//nolint:gochecknoglobals // read-only table
var qsArrays = []struct {
	name string
	want shape
}{
	{"tower_rows", shape{1, []int{8}}},
	{"const", shape{8, []int{3, 17, 4}}},
	{"conjugates", shape{8, []int{3, 8, 8, 4}}},
	{"pair_bits", shape{8, []int{3, 4, 8, 4}}},
}

// bytes returns the elements as little-endian integers of the C width.
func (dcl decl) bytes() []byte {
	out := make([]byte, 0, dcl.width*len(dcl.vals))

	var buf [8]byte

	for _, val := range dcl.vals {
		binary.LittleEndian.PutUint64(buf[:], val)
		out = append(out, buf[:dcl.width]...)
	}

	return out
}

func main() {
	log.SetFlags(0)

	src := flag.String("src", "", "libfaest checkout")
	out := flag.String("out", "..", "module directory of crypto/faest")

	flag.Parse()

	if *src == "" {
		log.Fatal("tables: -src is required")
	}

	err := run(*src, *out)
	if err != nil {
		log.Fatalf("tables: %v", err)
	}
}

// source holds the arrays parsed from tables.c and from qs_constants.h.
type source struct {
	tables map[string]decl // keyed by "<set>/<array>"
	qs     map[string]decl // keyed by name, without "qs_"
}

func run(src, out string) error {
	parsed, err := readSource(src)
	if err != nil {
		return err
	}

	params := filepath.Join(out, "internal", "params")

	err = os.MkdirAll(filepath.Join(params, "tables"), dirPerm)
	if err != nil {
		return fmt.Errorf("create blob directory: %w", err)
	}

	err = os.MkdirAll(filepath.Join(params, "testdata"), dirPerm)
	if err != nil {
		return fmt.Errorf("create testdata directory: %w", err)
	}

	var digests bytes.Buffer

	err = writeBlobs(filepath.Join(params, "tables"), parsed, &digests)
	if err != nil {
		return err
	}

	return writeFile(filepath.Join(params, "testdata", "tables.sha256"), digests.Bytes())
}

// writeBlobs writes one blob per table set and the qs blob to dir, and the
// digest of each array to digests.
func writeBlobs(dir string, parsed source, digests *bytes.Buffer) error {
	for _, set := range sets {
		var blob []byte

		for _, spec := range arrays {
			arr := parsed.tables[set.name+"/"+spec.name]
			if spec.blob {
				blob = append(blob, arr.bytes()...)
			}

			if spec.digest {
				writeDigest(digests, set.name+"/"+spec.name, arr)
			}
		}

		err := writeFile(filepath.Join(dir, set.name+".bin"), blob)
		if err != nil {
			return err
		}
	}

	var qsBlob []byte

	for _, spec := range qsArrays {
		arr := parsed.qs[spec.name]
		qsBlob = append(qsBlob, arr.bytes()...)
		writeDigest(digests, "qs/"+spec.name, arr)
	}

	return writeFile(filepath.Join(dir, "qs.bin"), qsBlob)
}

// readSource parses tables.c and qs_constants.h of the checkout at src.
func readSource(src string) (source, error) {
	dir := filepath.Join(src, "src", "faest")

	tablesC, err := os.ReadFile(filepath.Join(dir, "tables.c")) //nolint:gosec // src is a command-line argument
	if err != nil {
		return source{}, fmt.Errorf("read tables.c: %w", err)
	}

	qsH, err := os.ReadFile(filepath.Join(dir, "qs_constants.h")) //nolint:gosec // src is a command-line argument
	if err != nil {
		return source{}, fmt.Errorf("read qs_constants.h: %w", err)
	}

	tables, err := parseTables(string(tablesC))
	if err != nil {
		return source{}, fmt.Errorf("tables.c: %w", err)
	}

	qs, err := parseQS(string(qsH))
	if err != nil {
		return source{}, fmt.Errorf("qs_constants.h: %w", err)
	}

	return source{tables: tables, qs: qs}, nil
}

func writeFile(path string, data []byte) error {
	err := os.WriteFile(path, data, filePerm)
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}

	return nil
}

func writeDigest(w *bytes.Buffer, name string, arr decl) {
	fmt.Fprintf(w, "%x  %s\n", sha256.Sum256(arr.bytes()), name)
}

// parseTables parses tables.c and returns its arrays keyed by "<set>/<array>".
// It requires every array of every set, with the declared element count.
func parseTables(text string) (map[string]decl, error) {
	expect := make(map[string]shape)

	for _, set := range sets {
		for _, spec := range arrays {
			expect[set.name+"/"+spec.name] = shape{width: spec.width, dims: nil}
		}
	}

	return collect(text, tablesKey, expect)
}

// tablesKey maps the C name t<prefix>_<array> to "<set>/<array>".
func tablesKey(cname string) (string, error) {
	rest, ok := strings.CutPrefix(cname, "t")
	if !ok {
		return "", fail("unknown array %s", cname)
	}

	for _, set := range sets {
		if name, ok := strings.CutPrefix(rest, set.prefix+"_"); ok {
			return set.name + "/" + name, nil
		}
	}

	return "", fail("unknown table set in %s", cname)
}

// parseQS parses qs_constants.h and returns its four arrays keyed by name,
// without the "qs_" prefix.
func parseQS(text string) (map[string]decl, error) {
	expect := make(map[string]shape)
	for _, spec := range qsArrays {
		expect[spec.name] = spec.want
	}

	return collect(text, func(cname string) (string, error) {
		name, ok := strings.CutPrefix(cname, "qs_")
		if !ok {
			return "", fail("unknown array %s", cname)
		}

		return name, nil
	}, expect)
}

// collect parses every static const array in text, names it with key and checks
// it against expect. Every expected array must appear exactly once, and no
// other array may appear.
func collect(text string, key func(cname string) (string, error), expect map[string]shape) (map[string]decl, error) {
	decls, err := parseDecls(text)
	if err != nil {
		return nil, err
	}

	out := make(map[string]decl)

	for _, dcl := range decls {
		name, err := key(dcl.name)
		if err != nil {
			return nil, err
		}

		want, ok := expect[name]
		if !ok {
			return nil, fail("unknown array %s", dcl.name)
		}

		if _, dup := out[name]; dup {
			return nil, fail("array %s appears twice", dcl.name)
		}

		if dcl.width != want.width || !matchDims(dcl.dims, want.dims) {
			return nil, fail("%s has %d-byte elements and dimensions %v, want %d and %v",
				dcl.name, dcl.width, dcl.dims, want.width, want.dims)
		}

		out[name] = dcl
	}

	for name := range expect {
		if _, ok := out[name]; !ok {
			return nil, fail("missing array %s", name)
		}
	}

	return out, nil
}

// matchDims reports whether got is want, or any one-dimensional array if want
// is nil.
func matchDims(got, want []int) bool {
	if want == nil {
		return len(got) == 1
	}

	if len(got) != len(want) {
		return false
	}

	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}

	return true
}

// decl is one parsed "static const" array, flattened in C order.
type decl struct {
	name  string
	width int
	dims  []int
	vals  []uint64
}

var (
	// declRE matches the head of a declaration, up to the opening brace.
	declRE = regexp.MustCompile(`^static const uint(8|16|32|64)_t ([A-Za-z0-9_]+)((?:\[[0-9]+\])+) = \{`)
	// staticRE finds every "static const", so that a declaration declRE
	// doesn't match is an error instead of a silent gap.
	staticRE  = regexp.MustCompile(`\bstatic\s+const\b`)
	dimRE     = regexp.MustCompile(`\[([0-9]+)\]`)
	commentRE = regexp.MustCompile(`(?s)/\*.*?\*/`)
	numberRE  = regexp.MustCompile(`^(?:0[xX][0-9a-fA-F]+|[0-9]+)(?:[uU][lL]{0,2})?$`)
)

// parseDecls returns every static const array in text, in order. The brace
// structure of each initializer must match its declared dimensions.
func parseDecls(text string) ([]decl, error) {
	text = commentRE.ReplaceAllString(text, " ")

	var out []decl

	for _, loc := range staticRE.FindAllStringIndex(text, -1) {
		dcl, err := parseDecl(text[loc[0]:])
		if err != nil {
			return nil, err
		}

		out = append(out, dcl)
	}

	return out, nil
}

// parseDecl parses the declaration that starts at the beginning of rest.
func parseDecl(rest string) (decl, error) {
	head := declRE.FindStringSubmatch(rest)
	if head == nil {
		return decl{}, fail("cannot parse the declaration %.60q", rest)
	}

	bitWidth, _ := strconv.Atoi(head[1])
	name := head[2]

	var dims []int

	for _, dim := range dimRE.FindAllStringSubmatch(head[3], -1) {
		size, err := strconv.Atoi(dim[1])
		if err != nil {
			return decl{}, fail("%s: dimension %s: %v", name, dim[1], err)
		}

		dims = append(dims, size)
	}

	// The match ends with the opening brace, which the parser reads again.
	rdr := &parser{text: rest[len(head[0])-1:], bits: bitWidth, vals: nil}

	err := rdr.group(dims)
	if err != nil {
		return decl{}, fail("%s: %v", name, err)
	}

	err = rdr.expect(';')
	if err != nil {
		return decl{}, fail("%s: %v", name, err)
	}

	return decl{name: name, width: bitWidth / bitsPerByte, dims: dims, vals: rdr.vals}, nil
}

// parser reads one brace-enclosed initializer.
type parser struct {
	text string
	bits int
	vals []uint64
}

func (rdr *parser) skipSpace() {
	rdr.text = strings.TrimLeft(rdr.text, " \t\r\n")
}

func (rdr *parser) expect(char byte) error {
	rdr.skipSpace()

	if rdr.text == "" || rdr.text[0] != char {
		return fail("want %q, have %.20q", char, rdr.text)
	}

	rdr.text = rdr.text[1:]

	return nil
}

// group reads a braced list, "{ x, y, z }", with dims[0] elements, each a number when dims
// has one entry and a nested group otherwise. A trailing comma is fine.
func (rdr *parser) group(dims []int) error {
	err := rdr.expect('{')
	if err != nil {
		return err
	}

	for idx := range dims[0] {
		err = rdr.element(idx, dims)
		if err != nil {
			return err
		}
	}

	rdr.skipSpace()
	rdr.text = strings.TrimPrefix(rdr.text, ",")

	err = rdr.expect('}')
	if err != nil {
		return fail("more than %d elements: %v", dims[0], err)
	}

	return nil
}

// element reads element idx of a group with the given dimensions, and the
// comma before it unless it is the first.
func (rdr *parser) element(idx int, dims []int) error {
	if idx > 0 {
		err := rdr.expect(',')
		if err != nil {
			return fail("after element %d of %d: %v", idx, dims[0], err)
		}
	}

	rdr.skipSpace()

	if strings.HasPrefix(rdr.text, "}") {
		return fail("only %d of %d elements", idx, dims[0])
	}

	if len(dims) > 1 {
		return rdr.group(dims[1:])
	}

	return rdr.number()
}

func (rdr *parser) number() error {
	end := strings.IndexAny(rdr.text, ", \t\r\n}")
	if end < 0 {
		return fail("unterminated initializer")
	}

	tok := rdr.text[:end]
	if !numberRE.MatchString(tok) {
		return fail("not a number: %.20q", tok)
	}

	val, err := strconv.ParseUint(strings.TrimRight(tok, "uUlL"), 0, rdr.bits)
	if err != nil {
		return fail("%s: %v", tok, err)
	}

	rdr.vals = append(rdr.vals, val)
	rdr.text = rdr.text[end:]

	return nil
}
