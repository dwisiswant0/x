//go:build !purego

package keccak

// ScratchAVX2 is the scratch, in bytes, that the avx2 kernels of this package
// use: two copies of the state of 4 sponges. It must match scratchKC in
// _asm/amd64/keccak.go, which the tests there check.
const ScratchAVX2 = 1600

// absorb4AESNI and permute4AESNI run 4 sponges at once, one in each 64-bit
// element of a ymm register, with the states in scratch. A group with fewer
// than 4 states repeats its last one, which computes the same result.
// absorb4AESNI needs nblocks > 0 and at least 1 state.
//
//go:noescape
//faest:ct
func absorb4AESNI(rate int, states [][25]uint64, data []byte, stride, nblocks int, scratch []byte)

//go:noescape
//faest:ct
func permute4AESNI(states [][25]uint64, scratch []byte)

// checkScratchAVX2 panics if scratch is shorter than the kernels need.
func checkScratchAVX2(scratch []byte) {
	if len(scratch) < ScratchAVX2 {
		panic("keccak: scratch is too short")
	}
}

// AbsorbAESNI is Absorb on AVX2. It also takes scratch of at least ScratchAVX2
// bytes, whose content is undefined on entry and on exit.
func AbsorbAESNI(rate int, states [][25]uint64, data []byte, stride, nblocks int, scratch []byte) {
	checkAbsorb(rate, states, data, stride, nblocks)
	checkScratchAVX2(scratch)

	if nblocks <= 0 || len(states) == 0 {
		return
	}

	absorb4AESNI(rate, states, data, stride, nblocks, scratch)
}

// PermuteAESNI is Permute on AVX2. It also takes scratch of at least
// ScratchAVX2 bytes, as AbsorbAESNI does.
func PermuteAESNI(states [][25]uint64, scratch []byte) {
	checkScratchAVX2(scratch)

	if len(states) == 0 {
		return
	}

	permute4AESNI(states, scratch)
}
