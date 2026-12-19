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
// the chunks is here. Prepare takes whole batches of elements, as the crate's
// does: 32 for GF(16) and 4 for GF(256), the elements that its kernels turn
// into multipliers together.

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
		Prepare: prepareAVX2GF16, MulAdd: mulAddAVX2GF16,
	}
	avx2GF256 = &Field{
		Bits: bits256, MultiplierLen: multiplierLenGF256, Batch: batchGF256,
		Prepare: prepareAVX2GF256, MulAdd: mulAddAVX2GF256,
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
		vectors, last := columns(rowLen, pos, vecLen)

		if gf16 {
			mulAdd16Cols(vectors, first, stride, &b[pos], inner, &c[pos], rows, rowLen, last)
		} else {
			mulAdd256Cols(vectors, first, stride, &b[pos], inner, &c[pos], rows, rowLen, last)
		}

		pos += vectors * vecLen
	}
}
