//go:build !purego

package gf

// The avx512 tier is the gfni tier on zmm registers: the same multipliers, and
// the same VGF2P8MULB and VGF2P8AFFINEQB, on vectors of 64 bytes. rust-uov has
// no AVX-512 backend, so this tier goes beyond the crate, and the generic tier
// and the known-answer tests are its reference.
//
// The multipliers are those of the gfni tier, so the two share Batch, Prepare
// and MultiplierLen. The kernels are in _asm/amd64, and a call updates one
// chunk of the columns, as the avx2 and gfni kernels do. A row of 32 to 63
// bytes holds no zmm vector, because the last vector of a chunk ends at the end
// of the row and would start before it: [Field.MulAdd] calls the gfni kernels
// for it, which is why the tier needs all of the gfni tier's CPU features.

const vecLenAVX512 = 64 // the size in bytes of a zmm register

// avx512GF16 and avx512GF256 are the avx512 kernels of GF(16) and GF(256).
//
//nolint:gochecknoglobals // immutable kernel tables, as the tiers that hold them
var (
	avx512GF16 = &Field{
		Bits: bits16, MultiplierLen: multiplierLenGFNI16, Batch: batchGF16,
		Prepare: prepareGFNIGF16, MulAdd: mulAddAVX512GF16, Inverse: inverseAVX2GF16,
	}
	avx512GF256 = &Field{
		Bits: bits256, MultiplierLen: multiplierLenGFNI256, Batch: 1,
		Prepare: prepareGFNIGF256, MulAdd: mulAddAVX512GF256, Inverse: inverseGFNIGF256,
	}
)

// mulAddAVX512GF16Cols is a [colsKernel] for GF(16): the vectors are 64 bytes
// apart. The row has to be at least 64 bytes, or the last vector would start
// before it.
//
//go:noescape
//uov:ct
func mulAddAVX512GF16Cols(vectors int, a *byte, stride int, b *byte, inner int, c *byte, rows, rowLen, last int)

// mulAddAVX512GF256Cols is mulAddAVX512GF16Cols for GF(256).
//
//go:noescape
//uov:ct
func mulAddAVX512GF256Cols(vectors int, a *byte, stride int, b *byte, inner int, c *byte, rows, rowLen, last int)

// mulAddAVX512GF16 is the MulAdd of the avx512 kernel of GF(16). A row of fewer
// than 64 bytes takes the gfni kernel on ymm registers, and any other row the
// zmm kernel, in one call when it takes one chunk: see [mulAddChunks].
//
//nolint:varnamelen // a, b and c are the matrices of C += A·B
func mulAddAVX512GF16(a []byte, stride int, b, c []byte, rowLen int) {
	rows, inner := checkMulAdd(a, stride, b, c, rowLen, multiplierLenGFNI16)
	if rows == 0 {
		return
	}

	if rowLen < vecLenAVX512 {
		// The row is 32 to 63 bytes: one chunk of 1 or 2 ymm vectors.
		vectors, last, _ := oneChunk(rowLen, vecLen)

		mulAddGFNI16Cols(vectors, &a[0], stride, &b[0], inner, &c[0], rows, rowLen, last)

		return
	}

	vectors, last, ok := oneChunk(rowLen, vecLenAVX512)
	if !ok {
		mulAddChunks(mulAddAVX512GF16Cols, vecLenAVX512, &a[0], stride, b, inner, c, rows, rowLen)

		return
	}

	mulAddAVX512GF16Cols(vectors, &a[0], stride, &b[0], inner, &c[0], rows, rowLen, last)
}

// mulAddAVX512GF256 is mulAddAVX512GF16 for GF(256).
//
//nolint:varnamelen // a, b and c are the matrices of C += A·B
func mulAddAVX512GF256(a []byte, stride int, b, c []byte, rowLen int) {
	rows, inner := checkMulAdd(a, stride, b, c, rowLen, multiplierLenGFNI256)
	if rows == 0 {
		return
	}

	if rowLen < vecLenAVX512 {
		vectors, last, _ := oneChunk(rowLen, vecLen)

		mulAddGFNI256Cols(vectors, &a[0], stride, &b[0], inner, &c[0], rows, rowLen, last)

		return
	}

	vectors, last, ok := oneChunk(rowLen, vecLenAVX512)
	if !ok {
		mulAddChunks(mulAddAVX512GF256Cols, vecLenAVX512, &a[0], stride, b, inner, c, rows, rowLen)

		return
	}

	mulAddAVX512GF256Cols(vectors, &a[0], stride, &b[0], inner, &c[0], rows, rowLen, last)
}
