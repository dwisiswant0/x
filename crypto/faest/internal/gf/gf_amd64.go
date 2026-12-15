//go:build !purego

package gf

// ScratchPCLMUL is the scratch, in bytes, that the pclmul kernels of this
// package use: the hash key, the unreduced product and the powers of the
// challenge points. It must match scratchGF and scratchVH in
// _asm/amd64, which the tests there check.
const ScratchPCLMUL = 1440

// The pclmul kernels multiply with carry-less multiplication. They port the
// field arithmetic of src/faest/fast/field.h for one lane, and keep every
// secret-dependent value in scratch, never in their frames.

// leafHash128PCLMUL and its siblings are the bodies of LeafHashPCLMUL. n, the
// number of leaves, is at least 1.
//
//go:noescape
//faest:ct
func leafHash128PCLMUL(uhash *[96]byte, leaves, out []byte, n int, scratch []byte)

//go:noescape
//faest:ct
func leafHash192PCLMUL(uhash *[96]byte, leaves, out []byte, n int, scratch []byte)

//go:noescape
//faest:ct
func leafHash256PCLMUL(uhash *[96]byte, leaves, out []byte, n int, scratch []byte)

// voleHashBits128PCLMUL and its siblings are the bodies of VoleHashPCLMUL for
// bits, and voleHashRows128PCLMUL and its siblings for rows. ell is at least 1.
//
//go:noescape
//faest:ct
func voleHashBits128PCLMUL(chall1, data []byte, ell int, masks *[10][32]byte, out, scratch []byte)

//go:noescape
//faest:ct
func voleHashBits192PCLMUL(chall1, data []byte, ell int, masks *[10][32]byte, out, scratch []byte)

//go:noescape
//faest:ct
func voleHashBits256PCLMUL(chall1, data []byte, ell int, masks *[10][32]byte, out, scratch []byte)

//go:noescape
//faest:ct
func voleHashRows128PCLMUL(chall1, data []byte, ell int, masks *[10][32]byte, out, scratch []byte)

//go:noescape
//faest:ct
func voleHashRows192PCLMUL(chall1, data []byte, ell int, masks *[10][32]byte, out, scratch []byte)

//go:noescape
//faest:ct
func voleHashRows256PCLMUL(chall1, data []byte, ell int, masks *[10][32]byte, out, scratch []byte)

// The field sizes the kernels are generated for.
const (
	sizeLambda128 = 128
	sizeLambda192 = 192
	sizeLambda256 = 256
)

// checkScratchPCLMUL panics if scratch is shorter than the kernels need.
func checkScratchPCLMUL(scratch []byte) {
	if len(scratch) < ScratchPCLMUL {
		panic("gf: scratch is too short")
	}
}

// LeafHashPCLMUL is LeafHash on PCLMULQDQ. It also takes scratch of at least
// ScratchPCLMUL bytes, whose content is undefined on entry and on exit.
func LeafHashPCLMUL(lambda int, uhash *[96]byte, leaves, out, scratch []byte) {
	lambdaBytes := lambda / 8 //nolint:mnd // bits to bytes

	checkLeafHash(lambdaBytes, leaves, out)
	checkScratchPCLMUL(scratch)

	if len(out) == 0 {
		return
	}

	leaves1 := len(out) / (3 * lambdaBytes) //nolint:mnd // a leaf gives 3 field elements

	switch lambda {
	case sizeLambda128:
		leafHash128PCLMUL(uhash, leaves, out, leaves1, scratch)
	case sizeLambda192:
		leafHash192PCLMUL(uhash, leaves, out, leaves1, scratch)
	case sizeLambda256:
		leafHash256PCLMUL(uhash, leaves, out, leaves1, scratch)
	default:
		panic("gf: unsupported field size")
	}
}

// VoleHashPCLMUL is VoleHash on PCLMULQDQ. It also takes scratch of at least
// ScratchPCLMUL bytes, as LeafHashPCLMUL does.
func VoleHashPCLMUL(
	lambda, ell int, chall1, bits, rows []byte, masks *[10][32]byte, out, scratch []byte,
) {
	checkVoleHash(lambda/8, ell, chall1, bits, rows, out) //nolint:mnd // bits to bytes
	checkScratchPCLMUL(scratch)

	if bits != nil {
		voleHashBitsPCLMUL(lambda, chall1, bits, ell, masks, out, scratch)

		return
	}

	switch lambda {
	case sizeLambda128:
		voleHashRows128PCLMUL(chall1, rows, ell, masks, out, scratch)
	case sizeLambda192:
		voleHashRows192PCLMUL(chall1, rows, ell, masks, out, scratch)
	case sizeLambda256:
		voleHashRows256PCLMUL(chall1, rows, ell, masks, out, scratch)
	default:
		panic("gf: unsupported field size")
	}
}

// voleHashBitsPCLMUL is the VoleHashPCLMUL of the packed bits of the witness.
func voleHashBitsPCLMUL(
	lambda int, chall1, bits []byte, ell int, masks *[10][32]byte, out, scratch []byte,
) {
	switch lambda {
	case sizeLambda128:
		voleHashBits128PCLMUL(chall1, bits, ell, masks, out, scratch)
	case sizeLambda192:
		voleHashBits192PCLMUL(chall1, bits, ell, masks, out, scratch)
	case sizeLambda256:
		voleHashBits256PCLMUL(chall1, bits, ell, masks, out, scratch)
	default:
		panic("gf: unsupported field size")
	}
}
