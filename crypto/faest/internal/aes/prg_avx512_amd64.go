//go:build !purego

package aes

// ScratchAVX512 is the scratch, in bytes, that the avx512 kernels of this
// package use: the key schedule of 16 keys, their round keys, and the output
// pointers of one batch. It must match scratchAES512 in
// _asm/amd64/aes512.go, which TestScratchSizes there checks.
const ScratchAVX512 = 9088

// The avx512 kernels encrypt with VAES on zmm registers, 4 blocks per
// instruction. Each takes 16 keys at a time and runs the key schedule on all
// of them as the transposed words, as src/faest/fast/aes.h does with LANES=4.
// A kernel keeps every key-dependent value in scratch, never in its frame.

// prgMany128AVX512 and its siblings are the bodies of PRGManyAVX512. n, the
// number of keys, is len(tweaks) and is at least 1, and outLen is at least 1.
//
//go:noescape
//faest:ct
func prgMany128AVX512(
	iv *[16]byte, keys []byte, keyStride int, tweaks []uint32, out []byte, outStride, outLen int, scratch []byte,
)

//go:noescape
//faest:ct
func prgMany192AVX512(
	iv *[16]byte, keys []byte, keyStride int, tweaks []uint32, out []byte, outStride, outLen int, scratch []byte,
)

//go:noescape
//faest:ct
func prgMany256AVX512(
	iv *[16]byte, keys []byte, keyStride int, tweaks []uint32, out []byte, outStride, outLen int, scratch []byte,
)

// expandLevel128AVX512 and its siblings are the bodies of ExpandLevelAVX512.
// count is at least 1.
//
//go:noescape
//faest:ct
func expandLevel128AVX512(iv *[16]byte, nodes []byte, first uint32, count int, scratch []byte)

//go:noescape
//faest:ct
func expandLevel192AVX512(iv *[16]byte, nodes []byte, first uint32, count int, scratch []byte)

//go:noescape
//faest:ct
func expandLevel256AVX512(iv *[16]byte, nodes []byte, first uint32, count int, scratch []byte)

// voleRows128AVX512 and its siblings are the bodies of VoleRowsAVX512. nb is
// at least 1.
//
//go:noescape
//faest:ct
func voleRows128AVX512(
	iv *[16]byte, tweak uint32, seeds []byte, seedStride, nb int, acc []byte, stride int, total, scratch []byte,
)

//go:noescape
//faest:ct
func voleRows192AVX512(
	iv *[16]byte, tweak uint32, seeds []byte, seedStride, nb int, acc []byte, stride int, total, scratch []byte,
)

//go:noescape
//faest:ct
func voleRows256AVX512(
	iv *[16]byte, tweak uint32, seeds []byte, seedStride, nb int, acc []byte, stride int, total, scratch []byte,
)

// checkScratchAVX512 panics if scratch is shorter than the kernels need.
func checkScratchAVX512(scratch []byte) {
	if len(scratch) < ScratchAVX512 {
		panic("aes: scratch is too short")
	}
}

// minKeysAVX512 is the fewest keys for which PRGManyAVX512 runs its own
// kernel. The kernel schedules a batch of 16 keys whatever n is. At 4 keys it
// takes 57 ns at lambda 128 and 85 ns at 256 on a Zen 5 core, where the aesni
// kernel, which schedules 4 keys at a time, takes 52 and 80 ns.
const minKeysAVX512 = 5

// PRGManyAVX512 is PRGMany on VAES. It also takes scratch of at least
// ScratchAVX512 bytes, where it keeps the key schedules; its content is
// undefined on entry and on exit. It leaves fewer than minKeysAVX512 keys to
// the aesni kernel, which needs no more scratch.
func PRGManyAVX512(
	lambda int,
	ivec *[16]byte,
	keys []byte, keyStride int,
	tweaks []uint32,
	out []byte, outStride, outLen int,
	scratch []byte,
) {
	checkPRGMany(lambda, keys, keyStride, tweaks, out, outStride, outLen)
	checkScratchAVX512(scratch)

	if len(tweaks) == 0 || outLen <= 0 {
		return
	}

	if len(tweaks) < minKeysAVX512 {
		PRGManyAESNI(lambda, ivec, keys, keyStride, tweaks, out, outStride, outLen, scratch)

		return
	}

	switch lambda {
	case lambda128:
		prgMany128AVX512(ivec, keys, keyStride, tweaks, out, outStride, outLen, scratch)
	case lambda192:
		prgMany192AVX512(ivec, keys, keyStride, tweaks, out, outStride, outLen, scratch)
	default:
		prgMany256AVX512(ivec, keys, keyStride, tweaks, out, outStride, outLen, scratch)
	}
}

// ExpandLevelAVX512 is ExpandLevel on VAES. It also takes scratch of at least
// ScratchAVX512 bytes, as PRGManyAVX512 does.
func ExpandLevelAVX512(lambda int, ivec *[16]byte, nodes []byte, first uint32, count int, scratch []byte) {
	checkExpandLevel(lambda, nodes, count)
	checkScratchAVX512(scratch)

	if count <= 0 {
		return
	}

	switch lambda {
	case lambda128:
		expandLevel128AVX512(ivec, nodes, first, count, scratch)
	case lambda192:
		expandLevel192AVX512(ivec, nodes, first, count, scratch)
	default:
		expandLevel256AVX512(ivec, nodes, first, count, scratch)
	}
}

// VoleRowsAVX512 is VoleRows on VAES. It also takes scratch of at least
// ScratchAVX512 bytes, as PRGManyAVX512 does. The layout of acc is that of
// VoleRows, so VoleFinish reads it.
func VoleRowsAVX512(
	lambda int,
	ivec *[16]byte,
	tweak uint32,
	seeds []byte, seedStride, nblocks int,
	acc []byte, stride int,
	total, scratch []byte,
) {
	checkVoleRows(lambda, seeds, seedStride, nblocks, acc, stride, total)
	checkScratchAVX512(scratch)

	clear(total[blockBytes*max(nblocks, 0) : stride])

	if nblocks <= 0 {
		return
	}

	switch lambda {
	case lambda128:
		voleRows128AVX512(ivec, tweak, seeds, seedStride, nblocks, acc, stride, total, scratch)
	case lambda192:
		voleRows192AVX512(ivec, tweak, seeds, seedStride, nblocks, acc, stride, total, scratch)
	default:
		voleRows256AVX512(ivec, tweak, seeds, seedStride, nblocks, acc, stride, total, scratch)
	}
}
