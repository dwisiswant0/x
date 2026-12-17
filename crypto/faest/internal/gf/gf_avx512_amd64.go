//go:build !purego

package gf

// ScratchAVX512 is the scratch, in bytes, that the avx512 kernels of this
// package use: the hash key and the unreduced products of the leaf hash, or
// the powers of the challenge points of the vole hash, each in the forms that
// the multiplications read. It must match scratchGFAVX512 in _asm/amd64, which
// the tests there check.
const ScratchAVX512 = 6592

// The avx512 kernels multiply with VPCLMULQDQ on zmm registers, four lanes at a
// time. They port the field arithmetic of src/faest/fast/field.h and
// leaf_hash_lanes and vole_hash_impl at LANES 4, and keep every
// secret-dependent value in scratch, never in their frames.

// leafHash128AVX512 and its siblings are the bodies of LeafHashAVX512. n, the
// number of leaves, is at least 1.
//
//go:noescape
//faest:ct
func leafHash128AVX512(uhash *[96]byte, leaves, out []byte, n int, scratch []byte)

//go:noescape
//faest:ct
func leafHash192AVX512(uhash *[96]byte, leaves, out []byte, n int, scratch []byte)

//go:noescape
//faest:ct
func leafHash256AVX512(uhash *[96]byte, leaves, out []byte, n int, scratch []byte)

// voleHashBits128AVX512 and its siblings are the bodies of VoleHashAVX512 for
// bits, and voleHashRows128AVX512 and its siblings for rows.
//
//go:noescape
//faest:ct
func voleHashBits128AVX512(chall1, data []byte, ell int, masks *[10][32]byte, out, scratch []byte)

//go:noescape
//faest:ct
func voleHashBits192AVX512(chall1, data []byte, ell int, masks *[10][32]byte, out, scratch []byte)

//go:noescape
//faest:ct
func voleHashBits256AVX512(chall1, data []byte, ell int, masks *[10][32]byte, out, scratch []byte)

//go:noescape
//faest:ct
func voleHashRows128AVX512(chall1, data []byte, ell int, masks *[10][32]byte, out, scratch []byte)

//go:noescape
//faest:ct
func voleHashRows192AVX512(chall1, data []byte, ell int, masks *[10][32]byte, out, scratch []byte)

//go:noescape
//faest:ct
func voleHashRows256AVX512(chall1, data []byte, ell int, masks *[10][32]byte, out, scratch []byte)

// checkScratchAVX512 panics if scratch is shorter than the kernels need.
func checkScratchAVX512(scratch []byte) {
	if len(scratch) < ScratchAVX512 {
		panic("gf: scratch is too short")
	}
}

// LeafHashAVX512 is LeafHash on VPCLMULQDQ with zmm registers. It also takes
// scratch of at least ScratchAVX512 bytes, whose content is undefined on entry
// and on exit.
func LeafHashAVX512(lambda int, uhash *[96]byte, leaves, out, scratch []byte) {
	lambdaBytes := lambda / 8 //nolint:mnd // bits to bytes

	checkLeafHash(lambdaBytes, leaves, out)
	checkScratchAVX512(scratch)

	if len(out) == 0 {
		return
	}

	leaves1 := len(out) / (3 * lambdaBytes) //nolint:mnd // a leaf gives 3 field elements

	switch lambda {
	case sizeLambda128:
		leafHash128AVX512(uhash, leaves, out, leaves1, scratch)
	case sizeLambda192:
		leafHash192AVX512(uhash, leaves, out, leaves1, scratch)
	case sizeLambda256:
		leafHash256AVX512(uhash, leaves, out, leaves1, scratch)
	default:
		panic("gf: unsupported field size")
	}
}

// VoleHashAVX512 is VoleHash on VPCLMULQDQ with zmm registers. It also takes
// scratch of at least ScratchAVX512 bytes, as LeafHashAVX512 does.
func VoleHashAVX512(
	lambda, ell int, chall1, bits, rows []byte, masks *[10][32]byte, out, scratch []byte,
) {
	checkVoleHash(lambda/8, ell, chall1, bits, rows, out) //nolint:mnd // bits to bytes
	checkScratchAVX512(scratch)

	if bits != nil {
		voleHashBitsAVX512(lambda, chall1, bits, ell, masks, out, scratch)

		return
	}

	switch lambda {
	case sizeLambda128:
		voleHashRows128AVX512(chall1, rows, ell, masks, out, scratch)
	case sizeLambda192:
		voleHashRows192AVX512(chall1, rows, ell, masks, out, scratch)
	case sizeLambda256:
		voleHashRows256AVX512(chall1, rows, ell, masks, out, scratch)
	default:
		panic("gf: unsupported field size")
	}
}

// voleHashBitsAVX512 is the VoleHashAVX512 of the packed bits of the witness.
func voleHashBitsAVX512(
	lambda int, chall1, bits []byte, ell int, masks *[10][32]byte, out, scratch []byte,
) {
	switch lambda {
	case sizeLambda128:
		voleHashBits128AVX512(chall1, bits, ell, masks, out, scratch)
	case sizeLambda192:
		voleHashBits192AVX512(chall1, bits, ell, masks, out, scratch)
	case sizeLambda256:
		voleHashBits256AVX512(chall1, bits, ell, masks, out, scratch)
	default:
		panic("gf: unsupported field size")
	}
}
