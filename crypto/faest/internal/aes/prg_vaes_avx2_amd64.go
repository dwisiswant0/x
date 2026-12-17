//go:build !purego

package aes

// ScratchVAESAVX2 is the scratch, in bytes, that the vaes_avx2 kernels of this
// package use: the key schedule of 16 keys as 2 groups of 8, their round keys,
// a stage for the last blocks of an output, and the output pointers of one
// batch. It must match scratchAESAVX2 in _asm/amd64/aes.go, which
// TestScratchSizes there checks.
const ScratchVAESAVX2 = 6720

// The vaes_avx2 kernels encrypt with VAES on ymm registers, 2 blocks per
// instruction. Each takes 8 keys at a time, two to a vector, and runs the key
// schedule on all of them as the transposed words, as src/faest/fast/aes.h
// does with LANES=2. A kernel keeps every key-dependent value in scratch,
// never in its frame.

// prgMany128VAESAVX2 and its siblings are the bodies of PRGManyVAESAVX2. n, the
// number of keys, is len(tweaks) and is at least 1, and outLen is at least 1.
//
//go:noescape
//faest:ct
func prgMany128VAESAVX2(
	iv *[16]byte, keys []byte, keyStride int, tweaks []uint32, out []byte, outStride, outLen int, scratch []byte,
)

//go:noescape
//faest:ct
func prgMany192VAESAVX2(
	iv *[16]byte, keys []byte, keyStride int, tweaks []uint32, out []byte, outStride, outLen int, scratch []byte,
)

//go:noescape
//faest:ct
func prgMany256VAESAVX2(
	iv *[16]byte, keys []byte, keyStride int, tweaks []uint32, out []byte, outStride, outLen int, scratch []byte,
)

// expandLevel128VAESAVX2 and its siblings are the bodies of ExpandLevelVAESAVX2.
// count is at least 1.
//
//go:noescape
//faest:ct
func expandLevel128VAESAVX2(iv *[16]byte, nodes []byte, first uint32, count int, scratch []byte)

//go:noescape
//faest:ct
func expandLevel192VAESAVX2(iv *[16]byte, nodes []byte, first uint32, count int, scratch []byte)

//go:noescape
//faest:ct
func expandLevel256VAESAVX2(iv *[16]byte, nodes []byte, first uint32, count int, scratch []byte)

// voleRows128VAESAVX2 and its siblings are the bodies of VoleRowsVAESAVX2. nb is
// at least 1.
//
//go:noescape
//faest:ct
func voleRows128VAESAVX2(
	iv *[16]byte, tweak uint32, seeds []byte, seedStride, nb int, acc []byte, stride int, total, scratch []byte,
)

//go:noescape
//faest:ct
func voleRows192VAESAVX2(
	iv *[16]byte, tweak uint32, seeds []byte, seedStride, nb int, acc []byte, stride int, total, scratch []byte,
)

//go:noescape
//faest:ct
func voleRows256VAESAVX2(
	iv *[16]byte, tweak uint32, seeds []byte, seedStride, nb int, acc []byte, stride int, total, scratch []byte,
)

// checkScratchVAESAVX2 panics if scratch is shorter than the kernels need.
func checkScratchVAESAVX2(scratch []byte) {
	if len(scratch) < ScratchVAESAVX2 {
		panic("aes: scratch is too short")
	}
}

// minKeysVAESAVX2 is the fewest keys for which PRGManyVAESAVX2 runs its own
// kernel. The kernel schedules a batch of 8 keys whatever n is. On an EPYC 7763
// core, with lambda/2 bytes of output per key, at 4 keys it takes 99 ns at
// lambda 128, 127 at 192 and 169 at 256, where the aesni kernel, which
// schedules 4 keys at a time, takes 89, 114 and 151 ns. At 5 keys it takes 100,
// 128 and 170 ns against 168, 232 and 292.
const minKeysVAESAVX2 = 5

// PRGManyVAESAVX2 is PRGMany on VAES. It also takes scratch of at least
// ScratchVAESAVX2 bytes, where it keeps the key schedules; its content is
// undefined on entry and on exit. It leaves fewer than minKeysVAESAVX2 keys to
// the aesni kernel, which needs no more scratch.
func PRGManyVAESAVX2(
	lambda int,
	ivec *[16]byte,
	keys []byte, keyStride int,
	tweaks []uint32,
	out []byte, outStride, outLen int,
	scratch []byte,
) {
	checkPRGMany(lambda, keys, keyStride, tweaks, out, outStride, outLen)
	checkScratchVAESAVX2(scratch)

	if len(tweaks) == 0 || outLen <= 0 {
		return
	}

	// Fewer keys than a batch go to the aesni kernel. The stubs are called
	// from here, because PRGManyAESNI would check the arguments again, which
	// costs 6 to 11 percent of the kernel at 3 keys, and a helper that holds
	// the switch would add a call.
	if len(tweaks) < minKeysVAESAVX2 {
		switch lambda {
		case lambda128:
			prgMany128AESNI(ivec, keys, keyStride, tweaks, out, outStride, outLen, scratch)
		case lambda192:
			prgMany192AESNI(ivec, keys, keyStride, tweaks, out, outStride, outLen, scratch)
		default:
			prgMany256AESNI(ivec, keys, keyStride, tweaks, out, outStride, outLen, scratch)
		}

		return
	}

	switch lambda {
	case lambda128:
		prgMany128VAESAVX2(ivec, keys, keyStride, tweaks, out, outStride, outLen, scratch)
	case lambda192:
		prgMany192VAESAVX2(ivec, keys, keyStride, tweaks, out, outStride, outLen, scratch)
	default:
		prgMany256VAESAVX2(ivec, keys, keyStride, tweaks, out, outStride, outLen, scratch)
	}
}

// ExpandLevelVAESAVX2 is ExpandLevel on VAES. It also takes scratch of at least
// ScratchVAESAVX2 bytes, as PRGManyVAESAVX2 does.
func ExpandLevelVAESAVX2(lambda int, ivec *[16]byte, nodes []byte, first uint32, count int, scratch []byte) {
	checkExpandLevel(lambda, nodes, count)
	checkScratchVAESAVX2(scratch)

	if count <= 0 {
		return
	}

	switch lambda {
	case lambda128:
		expandLevel128VAESAVX2(ivec, nodes, first, count, scratch)
	case lambda192:
		expandLevel192VAESAVX2(ivec, nodes, first, count, scratch)
	default:
		expandLevel256VAESAVX2(ivec, nodes, first, count, scratch)
	}
}

// VoleRowsVAESAVX2 is VoleRows on VAES. It also takes scratch of at least
// ScratchVAESAVX2 bytes, as PRGManyVAESAVX2 does. The layout of acc is that of
// VoleRows, so VoleFinish reads it.
func VoleRowsVAESAVX2(
	lambda int,
	ivec *[16]byte,
	tweak uint32,
	seeds []byte, seedStride, nblocks int,
	acc []byte, stride int,
	total, scratch []byte,
) {
	checkVoleRows(lambda, seeds, seedStride, nblocks, acc, stride, total)
	checkScratchVAESAVX2(scratch)

	clear(total[blockBytes*max(nblocks, 0) : stride])

	if nblocks <= 0 {
		return
	}

	switch lambda {
	case lambda128:
		voleRows128VAESAVX2(ivec, tweak, seeds, seedStride, nblocks, acc, stride, total, scratch)
	case lambda192:
		voleRows192VAESAVX2(ivec, tweak, seeds, seedStride, nblocks, acc, stride, total, scratch)
	default:
		voleRows256VAESAVX2(ivec, tweak, seeds, seedStride, nblocks, acc, stride, total, scratch)
	}
}
