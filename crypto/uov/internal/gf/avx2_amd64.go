//go:build !purego

package gf

// The avx2 tier is rust-uov's Avx2Gf16 and Avx2Gf256 backends, built on
// VPSHUFB, which looks up each byte of a vector in a table of 16 bytes by the
// byte's low nibble. A GF(16) multiplier is the table of the element times 0
// to 15. A GF(256) multiplier is two tables: the element times 0x00 to 0x0f,
// and times 0x00 to 0xf0. A GF(256) element is the sum of a low and a high
// nibble, so its product is the sum of one lookup in each table.
//
// The kernels are in _asm/amd64. A call updates one chunk of the columns, in
// 1 to 6 vectors, of every row of C, as simd.rs's columns does. The loop over
// the chunks is here.

const (
	vecLen  = 32 // the size in bytes of a ymm register
	maxVecs = 6  // the most vectors that a kernel call updates

	// splitVecs is the size of the first chunk of a row of maxVecs+1 vectors.
	// The 3 that follow make a chunk of their own: see [columns].
	splitVecs = 4

	tableLen           = 16           // the size in bytes of a table of 16 products
	multiplierLenGF16  = tableLen     // the size in bytes of a GF(16) multiplier
	multiplierLenGF256 = 2 * tableLen // the size in bytes of a GF(256) multiplier
)

// avx2GF16 and avx2GF256 are the avx2 kernels of GF(16) and GF(256).
//
//nolint:gochecknoglobals // immutable kernel tables, as the tiers that hold them
var (
	avx2GF16 = &Field{
		Bits: bits16, MultiplierLen: multiplierLenGF16, Batch: 1, Prepare: prepareAVX2GF16, MulAdd: mulAddAVX2GF16,
	}
	avx2GF256 = &Field{
		Bits: bits256, MultiplierLen: multiplierLenGF256, Batch: 1, Prepare: prepareAVX2GF256, MulAdd: mulAddAVX2GF256,
	}
)

// mulAdd16Cols updates vectors of the columns that start at c, in every row of
// C, which are rows. It adds the products of the same columns of the first inner
// rows of B, which start at b, with the multipliers in a, as MulAdd takes them.
// The rows of B and C are rowLen bytes apart. The vectors are 32 bytes apart,
// except that the last is last bytes from the start, and may overlap the one
// before it. The kernel reads and writes only the bytes of those vectors.
//
//go:noescape
//uov:ct
func mulAdd16Cols(vectors int, a *byte, stride int, b *byte, inner int, c *byte, rows, rowLen, last int)

// mulAdd256Cols is mulAdd16Cols for GF(256).
//
//go:noescape
//uov:ct
func mulAdd256Cols(vectors int, a *byte, stride int, b *byte, inner int, c *byte, rows, rowLen, last int)

// prepareAVX2GF16 writes to out the table of each element of elems.
func prepareAVX2GF16(elems, out []byte) {
	for i, elem := range elems {
		table := table16(elem)

		copy(out[i*multiplierLenGF16:], table[:])
	}
}

// prepareAVX2GF256 writes to out the two tables of each element of elems.
func prepareAVX2GF256(elems, out []byte) {
	for i, elem := range elems {
		tables := tables256(elem)

		copy(out[i*multiplierLenGF256:], tables[:])
	}
}

// nibbles holds the number i in nibble i.
const nibbles = 0xfedc_ba98_7654_3210

// The indexes of the lookups of a GF(256) element, 8 to a word: 0 to 7 and 8
// to 15 for the low nibble, and the same in the high nibble.
const (
	lowIndexes0   = 0x0706_0504_0302_0100
	lowIndexes8   = 0x0f0e_0d0c_0b0a_0908
	highIndexes0  = 0x7060_5040_3020_1000
	highIndexes8  = 0xf0e0_d0c0_b0a0_9080
	tables256Word = multiplierLenGF256 / wordLen
)

// table16 returns the table of the GF(16) element a: its product with i at
// byte i. It puts 0 to 15 in the nibbles of one word and multiplies them all
// at once, so no step depends on a.
//
//uov:ct
func table16(a byte) [tableLen]byte {
	products := multiply(nibbles, spread(uint64(a), bits16), bits16)

	var table [tableLen]byte

	for i := range uint(tableLen) {
		table[i] = byte(products >> (bits16 * i) & (1<<bits16 - 1))
	}

	return table
}

// tables256 returns the two tables of the GF(256) element a: its products with
// 0x00 to 0x0f, and with 0x00 to 0xf0.
//
//uov:ct
func tables256(a byte) [multiplierLenGF256]byte {
	mult := spread(uint64(a), bits256)

	words := [tables256Word]uint64{
		multiply(lowIndexes0, mult, bits256),
		multiply(lowIndexes8, mult, bits256),
		multiply(highIndexes0, mult, bits256),
		multiply(highIndexes8, mult, bits256),
	}

	var tables [multiplierLenGF256]byte

	for i, word := range words {
		store64(tables[wordLen*i:], word)
	}

	return tables
}

// columns returns the number of vectors that the kernel updates for the chunk
// that starts at pos, and the offset from pos of the last of them.
//
// A chunk takes up to maxVecs vectors. Its last vector is the one that ends at
// the end of the row if the row doesn't have room for as many whole vectors, so
// it may overlap the one before it. The rest of the row after a chunk must
// therefore hold two vectors or more: with less, the next chunk's last vector
// would reach back into this chunk and add to its bytes again. A row of
// maxVecs+1 vectors is split in 4 and 3 for this reason, as simd.rs does, and
// the other lengths already leave at least 2.
func columns(rowLen, pos int) (int, int) {
	vectors := (rowLen - pos + vecLen - 1) / vecLen

	switch {
	case vectors == maxVecs+1:
		vectors = splitVecs
	case vectors > maxVecs:
		vectors = maxVecs
	}

	return vectors, min(pos+(vectors-1)*vecLen, rowLen-vecLen) - pos
}

// checkMulAdd checks the arguments of a MulAdd with multipliers of
// multiplierLen bytes, and returns the number of rows of C and of B. The
// kernels read a up to the last multiplier that the rows use, and the rows of b
// and c as they are laid out, and nothing else.
//
//nolint:varnamelen // a, b and c are the matrices of C += A·B
func checkMulAdd(a []byte, stride int, b, c []byte, rowLen, multiplierLen int) (int, int) {
	if rowLen < vecLen {
		panic("gf: a row is shorter than a vector")
	}

	rows, inner := len(c)/rowLen, len(b)/rowLen
	if rows == 0 || inner == 0 {
		return 0, 0
	}

	// The division is exact: stride is in range if the multipliers of the last
	// row end inside a, and the product that it replaces could overflow.
	span := inner * multiplierLen
	if len(a) < span || rows > 1 && (stride < 0 || stride > (len(a)-span)/(rows-1)) {
		panic("gf: the multipliers are shorter than the rows use")
	}

	return rows, inner
}

func mulAddAVX2GF16(a []byte, stride int, b, c []byte, rowLen int) {
	mulAddAVX2(true, a, stride, b, c, rowLen)
}

func mulAddAVX2GF256(a []byte, stride int, b, c []byte, rowLen int) {
	mulAddAVX2(false, a, stride, b, c, rowLen)
}

// mulAddAVX2 is the MulAdd of the avx2 kernels of GF(16) if gf16 is set, and of
// GF(256) if not.
//
//nolint:varnamelen // a, b and c are the matrices of C += A·B
func mulAddAVX2(gf16 bool, a []byte, stride int, b, c []byte, rowLen int) {
	multiplierLen := multiplierLenGF256
	if gf16 {
		multiplierLen = multiplierLenGF16
	}

	rows, inner := checkMulAdd(a, stride, b, c, rowLen, multiplierLen)
	if rows == 0 {
		return
	}

	first := &a[0]

	for pos := 0; pos < rowLen; {
		vectors, last := columns(rowLen, pos)

		if gf16 {
			mulAdd16Cols(vectors, first, stride, &b[pos], inner, &c[pos], rows, rowLen, last)
		} else {
			mulAdd256Cols(vectors, first, stride, &b[pos], inner, &c[pos], rows, rowLen, last)
		}

		pos += vectors * vecLen
	}
}
