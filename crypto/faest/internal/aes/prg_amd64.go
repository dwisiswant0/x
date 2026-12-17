//go:build !purego

package aes

// ScratchAESNI is the scratch, in bytes, that the aesni kernels of this
// package use: the key schedules of up to 16 keys, the round keys, and a stage
// for the last block of an output. It must match scratchAES in
// _asm/amd64/aes.go, which aes_test.go there checks.
const ScratchAESNI = 5248

// The aesni kernels encrypt the counter blocks of the keystream with AES-NI.
// Each takes the 4 keys of a group at a time and runs the key schedule on all
// of them as the transposed words, as src/faest/fast/aes.h does. A kernel
// keeps every key-dependent value in scratch, never in its frame.

// prgMany128AESNI and its siblings are the bodies of PRGManyAESNI. n, the
// number of keys, is len(tweaks) and is at least 1, and outLen is at least 1.
//
//go:noescape
//faest:ct
func prgMany128AESNI(
	iv *[16]byte, keys []byte, keyStride int, tweaks []uint32, out []byte, outStride, outLen int, scratch []byte,
)

//go:noescape
//faest:ct
func prgMany192AESNI(
	iv *[16]byte, keys []byte, keyStride int, tweaks []uint32, out []byte, outStride, outLen int, scratch []byte,
)

//go:noescape
//faest:ct
func prgMany256AESNI(
	iv *[16]byte, keys []byte, keyStride int, tweaks []uint32, out []byte, outStride, outLen int, scratch []byte,
)

// expandLevel128AESNI and its siblings are the bodies of ExpandLevelAESNI.
// count is at least 1.
//
//go:noescape
//faest:ct
func expandLevel128AESNI(iv *[16]byte, nodes []byte, first uint32, count int, scratch []byte)

//go:noescape
//faest:ct
func expandLevel192AESNI(iv *[16]byte, nodes []byte, first uint32, count int, scratch []byte)

//go:noescape
//faest:ct
func expandLevel256AESNI(iv *[16]byte, nodes []byte, first uint32, count int, scratch []byte)

// voleRows128AESNI and its siblings are the bodies of VoleRowsAESNI. nb is at
// least 1.
//
//go:noescape
//faest:ct
func voleRows128AESNI(
	iv *[16]byte, tweak uint32, seeds []byte, seedStride, nb int, acc []byte, stride int, total, scratch []byte,
)

//go:noescape
//faest:ct
func voleRows192AESNI(
	iv *[16]byte, tweak uint32, seeds []byte, seedStride, nb int, acc []byte, stride int, total, scratch []byte,
)

//go:noescape
//faest:ct
func voleRows256AESNI(
	iv *[16]byte, tweak uint32, seeds []byte, seedStride, nb int, acc []byte, stride int, total, scratch []byte,
)

// checkScratchAESNI panics if scratch is shorter than the kernels need.
func checkScratchAESNI(scratch []byte) {
	if len(scratch) < ScratchAESNI {
		panic("aes: scratch is too short")
	}
}

// PRGManyAESNI is PRGMany on AES-NI. It also takes scratch of at least
// ScratchAESNI bytes, where it keeps the key schedules; its content is
// undefined on entry and on exit.
func PRGManyAESNI(
	lambda int,
	ivec *[16]byte,
	keys []byte, keyStride int,
	tweaks []uint32,
	out []byte, outStride, outLen int,
	scratch []byte,
) {
	checkPRGMany(lambda, keys, keyStride, tweaks, out, outStride, outLen)
	checkScratchAESNI(scratch)

	if len(tweaks) == 0 || outLen <= 0 {
		return
	}

	switch lambda {
	case lambda128:
		prgMany128AESNI(ivec, keys, keyStride, tweaks, out, outStride, outLen, scratch)
	case lambda192:
		prgMany192AESNI(ivec, keys, keyStride, tweaks, out, outStride, outLen, scratch)
	default:
		prgMany256AESNI(ivec, keys, keyStride, tweaks, out, outStride, outLen, scratch)
	}
}

// ExpandLevelAESNI is ExpandLevel on AES-NI. It also takes scratch of at least
// ScratchAESNI bytes, as PRGManyAESNI does.
func ExpandLevelAESNI(lambda int, ivec *[16]byte, nodes []byte, first uint32, count int, scratch []byte) {
	checkExpandLevel(lambda, nodes, count)
	checkScratchAESNI(scratch)

	if count <= 0 {
		return
	}

	switch lambda {
	case lambda128:
		expandLevel128AESNI(ivec, nodes, first, count, scratch)
	case lambda192:
		expandLevel192AESNI(ivec, nodes, first, count, scratch)
	default:
		expandLevel256AESNI(ivec, nodes, first, count, scratch)
	}
}

// VoleRowsAESNI is VoleRows on AES-NI. It also takes scratch of at least
// ScratchAESNI bytes, as PRGManyAESNI does. The layout of acc is that of
// VoleRows, so VoleFinish reads it.
func VoleRowsAESNI(
	lambda int,
	ivec *[16]byte,
	tweak uint32,
	seeds []byte, seedStride, nblocks int,
	acc []byte, stride int,
	total, scratch []byte,
) {
	checkVoleRows(lambda, seeds, seedStride, nblocks, acc, stride, total)
	checkScratchAESNI(scratch)

	clear(total[blockBytes*max(nblocks, 0) : stride])

	if nblocks <= 0 {
		return
	}

	switch lambda {
	case lambda128:
		voleRows128AESNI(ivec, tweak, seeds, seedStride, nblocks, acc, stride, total, scratch)
	case lambda192:
		voleRows192AESNI(ivec, tweak, seeds, seedStride, nblocks, acc, stride, total, scratch)
	default:
		voleRows256AESNI(ivec, tweak, seeds, seedStride, nblocks, acc, stride, total, scratch)
	}
}
