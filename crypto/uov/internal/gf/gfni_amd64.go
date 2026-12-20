//go:build !purego

package gf

// The gfni tier is rust-uov's GfniGf16 and GfniGf256 backends, built on the
// Galois-field instructions of GFNI. A GF(256) multiplier is the element
// itself, which VGF2P8MULB multiplies into every byte of a vector in UOV's own
// field. A GF(16) multiplier is the 8×8 bit matrix of the multiplication by
// the element, the same 4×4 block on each nibble, which VGF2P8AFFINEQB applies
// to every byte, so it multiplies the two elements of a byte at once.
//
// The kernels are in _asm/amd64. A call updates one chunk of the columns, as
// the avx2 kernels do, and the same [mulAddChunks] takes a longer row. The
// tier needs AVX2 as well as GFNI, because the broadcasts of the multipliers,
// the xors, and the shuffles of the prepare on ymm are AVX2 instructions.

const (
	multiplierLenGFNI16  = 8 // the size in bytes of a GF(16) multiplier: a bit matrix
	multiplierLenGFNI256 = 1 // the size in bytes of a GF(256) multiplier: the element
)

// gfniGF16 and gfniGF256 are the gfni kernels of GF(16) and GF(256). GF(16)
// prepares in batches of batchGF16 elements, the 32 that one register holds,
// and GF(256) in batches of one, because it copies the elements.
//
//nolint:gochecknoglobals // immutable kernel tables, as the tiers that hold them
var (
	gfniGF16 = &Field{
		Bits: bits16, MultiplierLen: multiplierLenGFNI16, Batch: batchGF16,
		Prepare: prepareGFNIGF16, MulAdd: mulAddGFNIGF16, Inverse: inverseAVX2GF16,
	}
	gfniGF256 = &Field{
		Bits: bits256, MultiplierLen: multiplierLenGFNI256, Batch: 1,
		Prepare: prepareGFNIGF256, MulAdd: mulAddGFNIGF256, Inverse: inverseGFNIGF256,
	}
)

// inverseGFNIGF256 is the Inverse of GF(256) of the gfni and avx512 tiers: one
// VGF2P8AFFINEINVQB, which inverts in UOV's field.
//
//uov:ct
func inverseGFNIGF256(pivots uint64) uint64

// mulAddGFNI16Cols is a [colsKernel] for GF(16): the vectors are 32 bytes
// apart.
//
//go:noescape
//uov:ct
func mulAddGFNI16Cols(vectors int, a *byte, stride int, b *byte, inner int, c *byte, rows, rowLen, last int)

// mulAddGFNI256Cols is mulAddGFNI16Cols for GF(256).
//
//go:noescape
//uov:ct
func mulAddGFNI256Cols(vectors int, a *byte, stride int, b *byte, inner int, c *byte, rows, rowLen, last int)

// prepareGFNI16Batches writes to out the matrices of the elements that start at
// elems, in their order: 8 bytes each. It takes batches groups of batchGF16
// elements.
//
//go:noescape
//uov:ct
func prepareGFNI16Batches(elems, out *byte, batches int)

// prepareGFNIGF16 writes to out the matrix of each element of elems.
func prepareGFNIGF16(elems, out []byte) {
	batches := checkPrepare(elems, out, batchGF16, multiplierLenGFNI16)
	if batches == 0 {
		return
	}

	prepareGFNI16Batches(&elems[0], &out[0], batches)
}

// prepareGFNIGF256 writes to out each element of elems, which is its own
// multiplier.
func prepareGFNIGF256(elems, out []byte) {
	checkPrepare(elems, out, 1, multiplierLenGFNI256)
	copy(out, elems)
}

// mulAddGFNIGF16 is the MulAdd of the gfni kernel of GF(16). It calls the
// kernel itself when the row takes one chunk: see [mulAddChunks].
//
//nolint:varnamelen // a, b and c are the matrices of C += A·B
func mulAddGFNIGF16(a []byte, stride int, b, c []byte, rowLen int) {
	rows, inner := checkMulAdd(a, stride, b, c, rowLen, multiplierLenGFNI16)
	if rows == 0 {
		return
	}

	vectors, last, ok := oneChunk(rowLen, vecLen)
	if !ok {
		mulAddChunks(mulAddGFNI16Cols, vecLen, &a[0], stride, b, inner, c, rows, rowLen)

		return
	}

	mulAddGFNI16Cols(vectors, &a[0], stride, &b[0], inner, &c[0], rows, rowLen, last)
}

// mulAddGFNIGF256 is mulAddGFNIGF16 for GF(256).
//
//nolint:varnamelen // a, b and c are the matrices of C += A·B
func mulAddGFNIGF256(a []byte, stride int, b, c []byte, rowLen int) {
	rows, inner := checkMulAdd(a, stride, b, c, rowLen, multiplierLenGFNI256)
	if rows == 0 {
		return
	}

	vectors, last, ok := oneChunk(rowLen, vecLen)
	if !ok {
		mulAddChunks(mulAddGFNI256Cols, vecLen, &a[0], stride, b, inner, c, rows, rowLen)

		return
	}

	mulAddGFNI256Cols(vectors, &a[0], stride, &b[0], inner, &c[0], rows, rowLen, last)
}
