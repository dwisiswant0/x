package params

import (
	"embed"
	"encoding/binary"
	"fmt"
	"sync"
)

const (
	wordBits  = 64
	wordBytes = wordBits / 8
	halfBytes = 2
)

// blobs holds the tables that _asm/tables writes from libfaest's tables.c.
//
//go:embed tables/*.bin
var blobs embed.FS

// Tables holds the constant tables of one table set, under the names
// tables.c gives them without the t<set>_ prefix. Callers must not modify them.
type Tables struct {
	F, G, WTree, WGate, WCRT []uint64
	MTree                    []uint64
	TreeModuli               []uint16
}

// The eight table sets. libfaest points EM-128 and EM-256 at the sets of their
// non-EM siblings (params.c:15-26), and so does this package; TestTablesShape
// checks that every Params fits the set it uses. The arguments of newTableSet
// are the lambda, tau, w_grind and n_mult of those Params, in the column order
// of params.c.
//
//nolint:gochecknoglobals,mnd // each set is a OnceValue, decoded on first use; the literals are columns of params.c
var (
	tables128s   = newTableSet("128s", lambda128, 11, 7, 312)
	tables128f   = newTableSet("128f", lambda128, 17, 8, 312)
	tables192s   = newTableSet("192s", lambda192, 16, 12, 504)
	tables192f   = newTableSet("192f", lambda192, 24, 8, 504)
	tables256s   = newTableSet("256s", lambda256, 22, 6, 696)
	tables256f   = newTableSet("256f", lambda256, 33, 8, 704)
	tablesEM192s = newTableSet("em-192s", lambda192, 16, 8, 504)
	tablesEM192f = newTableSet("em-192f", lambda192, 25, 8, 504)
)

// newTableSet returns a function that decodes tables/<name>.bin once. The
// dimensions are the Params values the set serves, and decoding panics if the
// blob doesn't have exactly the size they imply.
func newTableSet(name string, lambda, tau, wGrind, nMult int) func() *Tables {
	return sync.OnceValue(func() *Tables {
		b, err := blobs.ReadFile("tables/" + name + ".bin")
		if err != nil {
			panic("params: " + err.Error())
		}

		return decodeTables(name, b, lambda, lambda-wGrind, tau, nMult)
	})
}

// words returns ceil(n/64), the length in 64-bit words of an n-bit vector.
func words(n int) int {
	return (n + wordBits - 1) / wordBits
}

// decodeTables splits a blob into its arrays. The layout is headerless and
// little-endian: f, g, w_tree, w_gate, w_crt and m_tree as uint64 words, then
// the moduli as uint16 words. Each array has the size that the dimensions give.
func decodeTables(name string, b []byte, lambda, delta, tau, nMult int) *Tables {
	rdr := reader{name: name, b: b}

	// The struct literal evaluates its fields in order, which is the order of
	// the blob.
	tables := &Tables{
		F:          rdr.u64s("f", nMult*words(lambda)),
		G:          rdr.u64s("g", nMult*words(delta)),
		WTree:      rdr.u64s("w_tree", lambda*words(delta)),
		WGate:      rdr.u64s("w_gate", lambda*words(nMult)),
		WCRT:       rdr.u64s("w_crt", lambda*words(delta)),
		MTree:      rdr.u64s("m_tree", words(delta+1)),
		TreeModuli: rdr.u16s("moduli", tau),
	}

	rdr.done()

	return tables
}

// reader consumes a blob front to back and panics when the blob doesn't match
// the sizes it is asked for.
type reader struct {
	name string
	b    []byte
}

func (r *reader) take(array string, size int) []byte {
	if len(r.b) < size {
		panic(fmt.Sprintf("params: tables/%s.bin: %s needs %d bytes, %d left", r.name, array, size, len(r.b)))
	}

	out := r.b[:size]
	r.b = r.b[size:]

	return out
}

func (r *reader) u64s(array string, n int) []uint64 {
	raw := r.take(array, wordBytes*n)
	out := make([]uint64, n)

	for i := range out {
		out[i] = binary.LittleEndian.Uint64(raw[wordBytes*i:])
	}

	return out
}

func (r *reader) u16s(array string, n int) []uint16 {
	raw := r.take(array, halfBytes*n)
	out := make([]uint16, n)

	for i := range out {
		out[i] = binary.LittleEndian.Uint16(raw[halfBytes*i:])
	}

	return out
}

func (r *reader) done() {
	if len(r.b) != 0 {
		panic(fmt.Sprintf("params: tables/%s.bin: %d bytes left after the last array", r.name, len(r.b)))
	}
}
