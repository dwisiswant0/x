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

	wcrtM4R    func() []uint16
	wcrtGFNI   func() []uint64
	transposed func() *Transposed
}

// Transposed holds the four matrices that multiply a vector, F, WTree, WGate
// and WCRT, column by column: column c of a matrix of nrows rows is the
// ceil(nrows/64) words at [c*ceil(nrows/64):], with bit r of the column at bit
// r%64 of word r/64, and the bits above nrows are zero. The sizes are the
// nrows by ncols of linalg.MulVec's products: F is NMult by lambda, WTree and
// WCRT are lambda by DeltaBits and WGate is lambda by NMult.
type Transposed struct {
	F, WTree, WGate, WCRT []uint64
}

// Transposed returns the column-major copies of the matrices, which are derived
// on first use and shared. Callers must not modify them.
func (t *Tables) Transposed() *Transposed {
	return t.transposed()
}

// WCRTM4R returns the m4r offsets of WCRT, which libfaest's tables.c lists as
// w_crt_m4r. Row r of the matrix has ceil(delta/4) offsets, one for each group
// of 4 columns: for group g the offset is the byte position, in a table of 16
// entries of 32 bytes for each group, of the entry that the group's 4 matrix
// bits select, 32*(16*g+nibble) (gen_tables.zig m4rOffsets). A tier with 32-byte
// registers loads that entry straight from the offset, and a tier with 16-byte
// registers halves it. The offsets are derived on first use and shared, and
// callers must not modify them.
func (t *Tables) WCRTM4R() []uint16 {
	return t.wcrtM4R()
}

// WCRTGFNI returns the blocks of WCRT for GF2P8AFFINEQB, which libfaest's
// tables.c lists as w_crt_gfni. WCRT has lambda rows of delta bits, so there
// are lambda/8 output bytes o and ceil(delta/8) input bytes g, and block
// o*ng+g, with ng = ceil(delta/8), is the 8 by 8 bit matrix between them: row i
// of the block is byte g of row 8*o+i of WCRT, and it sits in byte 7-i of the
// block, where the instruction reads its rows (gfniBlocks in gen_tables.zig).
// The blocks are derived on first use and shared, and callers must not modify
// them.
func (t *Tables) WCRTGFNI() []uint64 {
	return t.wcrtGFNI()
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
		wcrtM4R:    nil,
		wcrtGFNI:   nil,
		transposed: nil,
	}

	rdr.done()

	tables.wcrtM4R = sync.OnceValue(func() []uint16 { return m4rOffsets(tables.WCRT, delta) })
	tables.wcrtGFNI = sync.OnceValue(func() []uint64 { return gfniBlocks(tables.WCRT, lambda, delta) })
	tables.transposed = sync.OnceValue(func() *Transposed {
		return &Transposed{
			F:     transposeBits(tables.F, nMult, lambda),
			WTree: transposeBits(tables.WTree, lambda, delta),
			WGate: transposeBits(tables.WGate, lambda, nMult),
			WCRT:  transposeBits(tables.WCRT, lambda, delta),
		}
	})

	return tables
}

// m4rEntryBytes is the size of one entry of an m4r table in the offsets of
// w_crt_m4r, and m4rGroupBits the number of matrix columns that a table covers.
const (
	m4rEntryBytes = 32
	m4rGroupBits  = 4
	m4rGroupSize  = 1 << m4rGroupBits
)

// m4rOffsets returns the offsets of a square matrix of n rows and columns, as
// WCRTM4R describes them.
func m4rOffsets(matrix []uint64, n int) []uint16 {
	groups := (n + m4rGroupBits - 1) / m4rGroupBits
	rowWords := words(n)
	offsets := make([]uint16, n*groups)

	for row := range n {
		for group := range groups {
			word := matrix[row*rowWords+group/(wordBits/m4rGroupBits)]
			nibble := word >> (m4rGroupBits * (group % (wordBits / m4rGroupBits))) & (m4rGroupSize - 1)
			entry := m4rGroupSize*group + int(nibble)
			offsets[row*groups+group] = uint16(m4rEntryBytes * entry)
		}
	}

	return offsets
}

// gfniDim is the number of rows and of columns of a GFNI block, and byteMask
// selects the 8 bits of a row that a block holds.
const (
	gfniDim  = 8
	byteMask = 0xff
)

// gfniBlocks returns the blocks of a matrix of outBits rows and inBits columns,
// as WCRTGFNI describes them (gfniBlocks of gen_tables.zig). The matrix is
// stored row by row in ceil(inBits/64) words each.
func gfniBlocks(matrix []uint64, outBits, inBits int) []uint64 {
	inBytes := (inBits + gfniDim - 1) / gfniDim
	outBytes := (outBits + gfniDim - 1) / gfniDim
	blocks := make([]uint64, outBytes*inBytes)

	for idx := range blocks {
		outByte, inByte := idx/inBytes, idx%inBytes

		for blockRow := range gfniDim {
			row := gfniDim*outByte + blockRow
			if row >= outBits {
				break
			}

			bits := matrix[row*words(inBits)+inByte/wordBytes] >> (gfniDim * (inByte % wordBytes)) & byteMask
			blocks[idx] |= bits << (gfniDim * (gfniDim - 1 - blockRow))
		}
	}

	return blocks
}

// transposeBits returns the columns of a matrix of nrows rows and ncols
// columns, which is stored row by row in ceil(ncols/64) words each, as
// Transposed describes. It runs once for each matrix, on public data, so it
// goes bit by bit.
func transposeBits(matrix []uint64, nrows, ncols int) []uint64 {
	rowWords, colWords := words(ncols), words(nrows)
	cols := make([]uint64, ncols*colWords)

	for row := range nrows {
		for col := range ncols {
			bit := matrix[row*rowWords+col/wordBits] >> (col % wordBits) & 1
			cols[col*colWords+row/wordBits] |= bit << (row % wordBits)
		}
	}

	return cols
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
