//go:build !purego

package keccak

// absorb2NEONSHA3 and permute2NEONSHA3 run 2 sponges at once with the SHA3
// instructions of Advanced SIMD, one in each 64-bit element of a vector
// register. The 25 lanes stay in registers, so they take no scratch. A group
// with one state computes it twice, which stores the same bytes twice.
// absorb2NEONSHA3 needs nblocks > 0 and at least 1 state, and
// permute2NEONSHA3 needs at least 1 state.
//
//go:noescape
//faest:ct
func absorb2NEONSHA3(rate int, states [][25]uint64, data []byte, stride, nblocks int)

//go:noescape
//faest:ct
func permute2NEONSHA3(states [][25]uint64)

// AbsorbNEONSHA3 is Absorb on the SHA3 instructions of Advanced SIMD. It takes
// no scratch, which is there so that it fits the kernel table.
func AbsorbNEONSHA3(rate int, states [][25]uint64, data []byte, stride, nblocks int, _ []byte) {
	checkAbsorb(rate, states, data, stride, nblocks)

	if nblocks <= 0 || len(states) == 0 {
		return
	}

	absorb2NEONSHA3(rate, states, data, stride, nblocks)
}

// PermuteNEONSHA3 is Permute on the SHA3 instructions of Advanced SIMD. Like
// AbsorbNEONSHA3 it takes no scratch.
func PermuteNEONSHA3(states [][25]uint64, _ []byte) {
	if len(states) == 0 {
		return
	}

	permute2NEONSHA3(states)
}
