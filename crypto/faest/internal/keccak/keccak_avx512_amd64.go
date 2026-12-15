//go:build !purego

package keccak

// ScratchAVX512 is the scratch, in bytes, that the avx512 kernels of this
// package use: the lanes of 8 states, a chunk of 4 blocks and the addresses and
// offsets of the loads of a group. It must match scratchKC8 in
// _asm/amd64/keccak_avx512.go, which the tests there check.
const ScratchAVX512 = 7920

// absorb8AVX512 and permute8AVX512 run 8 sponges at once, one in each 64-bit
// element of a zmm register, with the states in scratch. A group with fewer
// than 8 states repeats its last one, which computes the same result.
// absorb8AVX512 needs nblocks > 0, at least 1 state and a rate of at least
// 64 bytes, which minRateAVX512 names.
//
//go:noescape
//faest:ct
func absorb8AVX512(rate int, states [][25]uint64, data []byte, stride, nblocks int, scratch []byte)

//go:noescape
//faest:ct
func permute8AVX512(states [][25]uint64, scratch []byte)

// minRateAVX512 is the smallest rate that absorb8AVX512 takes. It loads the
// words of a block 8 at a time, with the last load ending at the end of the
// block, so a block has to hold 8 words. The rates of FAEST are 136 and 168.
const minRateAVX512 = 64

// checkScratchAVX512 panics if scratch is shorter than the kernels need.
func checkScratchAVX512(scratch []byte) {
	if len(scratch) < ScratchAVX512 {
		panic("keccak: scratch is too short")
	}
}

// AbsorbAVX512 is Absorb on AVX-512. It also takes scratch of at least
// ScratchAVX512 bytes, whose content is undefined on entry and on exit. A rate
// below minRateAVX512 takes the aesni kernel.
func AbsorbAVX512(rate int, states [][25]uint64, data []byte, stride, nblocks int, scratch []byte) {
	checkAbsorb(rate, states, data, stride, nblocks)
	checkScratchAVX512(scratch)

	if nblocks <= 0 || len(states) == 0 {
		return
	}

	if rate < minRateAVX512 {
		absorb4AESNI(rate, states, data, stride, nblocks, scratch)

		return
	}

	absorb8AVX512(rate, states, data, stride, nblocks, scratch)
}

// PermuteAVX512 is Permute on AVX-512. It also takes scratch of at least
// ScratchAVX512 bytes, as AbsorbAVX512 does.
func PermuteAVX512(states [][25]uint64, scratch []byte) {
	checkScratchAVX512(scratch)

	if len(states) == 0 {
		return
	}

	permute8AVX512(states, scratch)
}
