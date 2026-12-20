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
// 1 to 6 vectors, of every row of C, as simd.rs's columns does. A row that
// takes more than one chunk goes through [mulAddChunks]. Prepare takes whole
// batches of elements, as the crate's does: 32 for GF(16) and 4 for GF(256),
// the elements that its kernels turn into multipliers together.

const (
	vecLen = 32 // the size in bytes of a ymm register

	tableLen           = 16           // the size in bytes of a table of 16 products
	multiplierLenGF16  = tableLen     // the size in bytes of a GF(16) multiplier
	multiplierLenGF256 = 2 * tableLen // the size in bytes of a GF(256) multiplier

	batchGF16  = 32 // the elements that the GF(16) kernel prepares at once, one in each byte of a ymm register
	batchGF256 = 4  // the elements that the GF(256) kernel prepares at once, one in each qword of a ymm register
)

// avx2GF16 and avx2GF256 are the avx2 kernels of GF(16) and GF(256).
//
//nolint:gochecknoglobals // immutable kernel tables, as the tiers that hold them
var (
	avx2GF16 = &Field{
		Bits: bits16, MultiplierLen: multiplierLenGF16, Batch: batchGF16,
		Prepare: prepareAVX2GF16, MulAdd: mulAddAVX2GF16, Inverse: inverseAVX2GF16,
	}
	avx2GF256 = &Field{
		Bits: bits256, MultiplierLen: multiplierLenGF256, Batch: batchGF256,
		Prepare: prepareAVX2GF256, MulAdd: mulAddAVX2GF256, Inverse: inverse256,
	}
)

// inverseAVX2GF16 is the Inverse of GF(16) of the avx2, gfni and avx512 tiers:
// one VPSHUFB in a table of the 16 inverses.
//
//uov:ct
func inverseAVX2GF16(pivots uint64) uint64

// mulAdd16Cols is a [colsKernel] for GF(16): the vectors are 32 bytes apart.
//
//go:noescape
//uov:ct
func mulAdd16Cols(vectors int, a *byte, stride int, b *byte, inner int, c *byte, rows, rowLen, last int)

// mulAdd256Cols is mulAdd16Cols for GF(256).
//
//go:noescape
//uov:ct
func mulAdd256Cols(vectors int, a *byte, stride int, b *byte, inner int, c *byte, rows, rowLen, last int)

// prepare16Batches writes to out the tables of the elements that start at
// elems, in their order: 16 bytes each. It takes batches groups of batchGF16
// elements.
//
//go:noescape
//uov:ct
func prepare16Batches(elems, out *byte, batches int)

// prepare256Batches is prepare16Batches for GF(256): groups of batchGF256
// elements, and 32 bytes each.
//
//go:noescape
//uov:ct
func prepare256Batches(elems, out *byte, batches int)

// checkPrepare checks the arguments of a Prepare of multipliers of
// multiplierLen bytes in batches of batch elements, and returns the number of
// batches. The kernels read the batches of elems and write the multipliers of
// every element to out, and nothing else.
func checkPrepare(elems, out []byte, batch, multiplierLen int) int {
	if len(elems)%batch != 0 {
		panic("gf: the elements are not a whole number of batches")
	}

	// Divide instead of multiplying, so that the product can't overflow.
	if len(out)/multiplierLen < len(elems) {
		panic("gf: out is shorter than the multipliers of the elements")
	}

	return len(elems) / batch
}

// prepareAVX2GF16 writes to out the table of each element of elems.
func prepareAVX2GF16(elems, out []byte) {
	batches := checkPrepare(elems, out, batchGF16, multiplierLenGF16)
	if batches == 0 {
		return
	}

	prepare16Batches(&elems[0], &out[0], batches)
}

// prepareAVX2GF256 writes to out the two tables of each element of elems.
func prepareAVX2GF256(elems, out []byte) {
	batches := checkPrepare(elems, out, batchGF256, multiplierLenGF256)
	if batches == 0 {
		return
	}

	prepare256Batches(&elems[0], &out[0], batches)
}

// mulAddAVX2GF16 is the MulAdd of the avx2 kernel of GF(16). It calls the
// kernel itself when the row takes one chunk: see [mulAddChunks].
//
//nolint:varnamelen // a, b and c are the matrices of C += A·B
func mulAddAVX2GF16(a []byte, stride int, b, c []byte, rowLen int) {
	rows, inner := checkMulAdd(a, stride, b, c, rowLen, multiplierLenGF16)
	if rows == 0 {
		return
	}

	vectors, last, ok := oneChunk(rowLen, vecLen)
	if !ok {
		mulAddChunks(mulAdd16Cols, vecLen, &a[0], stride, b, inner, c, rows, rowLen)

		return
	}

	mulAdd16Cols(vectors, &a[0], stride, &b[0], inner, &c[0], rows, rowLen, last)
}

// mulAddAVX2GF256 is mulAddAVX2GF16 for GF(256).
//
//nolint:varnamelen // a, b and c are the matrices of C += A·B
func mulAddAVX2GF256(a []byte, stride int, b, c []byte, rowLen int) {
	rows, inner := checkMulAdd(a, stride, b, c, rowLen, multiplierLenGF256)
	if rows == 0 {
		return
	}

	vectors, last, ok := oneChunk(rowLen, vecLen)
	if !ok {
		mulAddChunks(mulAdd256Cols, vecLen, &a[0], stride, b, inner, c, rows, rowLen)

		return
	}

	mulAdd256Cols(vectors, &a[0], stride, &b[0], inner, &c[0], rows, rowLen, last)
}
