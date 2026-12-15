// Package keccak is the Keccak-f[1600] permutation and the batched sponge
// absorb that FAEST uses for its commitment hashes.
//
// It ports src/faest/keccak.c and src/faest/fast/hash.h from libfaest. A
// single hash goes through crypto/sha3; this package exists only for the
// loops that advance many sponge states at once.
package keccak

import (
	"encoding/binary"
	"math/bits"

	"go.dw1.io/x/crypto/faest/internal/span" //nolint:depguard // depguard has no allowlist without a config
)

// laneBytes is the size of a lane in bytes.
const laneBytes = 8

// stateBytes is the size of the Keccak-f[1600] state. A sponge rate must stay
// below it, so that the capacity is nonzero.
const stateBytes = 200

// roundConstants are the iota constants. They match src/faest/keccak.c:5-12.
//
//nolint:gochecknoglobals // A fixed table of public constants; Go has no const arrays.
var roundConstants = [24]uint64{
	0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
	0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
	0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
	0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
	0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
	0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
}

// round applies one Keccak round to src and writes the result to dst. The two
// must not alias. It is the body of KECCAK_ROUND (src/faest/keccak.c:16-76):
// theta, rho, pi and chi are fused, with iota folded into lane 0.
//
// The lanes are indexed x+5y. It is straight-line code with no loops or
// calls, so its timing does not depend on the state.
//
//nolint:funlen,mnd // One round, line for line with keccak.c:16-76 to review against the C; rho offsets.
//faest:ct
func round(src, dst *[25]uint64, roundConst uint64) {
	parity0 := src[0] ^ src[5] ^ src[10] ^ src[15] ^ src[20]
	parity1 := src[1] ^ src[6] ^ src[11] ^ src[16] ^ src[21]
	parity2 := src[2] ^ src[7] ^ src[12] ^ src[17] ^ src[22]
	parity3 := src[3] ^ src[8] ^ src[13] ^ src[18] ^ src[23]
	parity4 := src[4] ^ src[9] ^ src[14] ^ src[19] ^ src[24]
	theta0 := parity4 ^ bits.RotateLeft64(parity1, 1)
	theta1 := parity0 ^ bits.RotateLeft64(parity2, 1)
	theta2 := parity1 ^ bits.RotateLeft64(parity3, 1)
	theta3 := parity2 ^ bits.RotateLeft64(parity4, 1)
	theta4 := parity3 ^ bits.RotateLeft64(parity0, 1)

	row0 := src[0] ^ theta0
	row1 := bits.RotateLeft64(src[6]^theta1, 44)
	row2 := bits.RotateLeft64(src[12]^theta2, 43)
	row3 := bits.RotateLeft64(src[18]^theta3, 21)
	row4 := bits.RotateLeft64(src[24]^theta4, 14)
	dst[0] = row0 ^ (row2 &^ row1) ^ roundConst
	dst[1] = row1 ^ (row3 &^ row2)
	dst[2] = row2 ^ (row4 &^ row3)
	dst[3] = row3 ^ (row0 &^ row4)
	dst[4] = row4 ^ (row1 &^ row0)

	row0 = bits.RotateLeft64(src[3]^theta3, 28)
	row1 = bits.RotateLeft64(src[9]^theta4, 20)
	row2 = bits.RotateLeft64(src[10]^theta0, 3)
	row3 = bits.RotateLeft64(src[16]^theta1, 45)
	row4 = bits.RotateLeft64(src[22]^theta2, 61)
	dst[5] = row0 ^ (row2 &^ row1)
	dst[6] = row1 ^ (row3 &^ row2)
	dst[7] = row2 ^ (row4 &^ row3)
	dst[8] = row3 ^ (row0 &^ row4)
	dst[9] = row4 ^ (row1 &^ row0)

	row0 = bits.RotateLeft64(src[1]^theta1, 1)
	row1 = bits.RotateLeft64(src[7]^theta2, 6)
	row2 = bits.RotateLeft64(src[13]^theta3, 25)
	row3 = bits.RotateLeft64(src[19]^theta4, 8)
	row4 = bits.RotateLeft64(src[20]^theta0, 18)
	dst[10] = row0 ^ (row2 &^ row1)
	dst[11] = row1 ^ (row3 &^ row2)
	dst[12] = row2 ^ (row4 &^ row3)
	dst[13] = row3 ^ (row0 &^ row4)
	dst[14] = row4 ^ (row1 &^ row0)

	row0 = bits.RotateLeft64(src[4]^theta4, 27)
	row1 = bits.RotateLeft64(src[5]^theta0, 36)
	row2 = bits.RotateLeft64(src[11]^theta1, 10)
	row3 = bits.RotateLeft64(src[17]^theta2, 15)
	row4 = bits.RotateLeft64(src[23]^theta3, 56)
	dst[15] = row0 ^ (row2 &^ row1)
	dst[16] = row1 ^ (row3 &^ row2)
	dst[17] = row2 ^ (row4 &^ row3)
	dst[18] = row3 ^ (row0 &^ row4)
	dst[19] = row4 ^ (row1 &^ row0)

	row0 = bits.RotateLeft64(src[2]^theta2, 62)
	row1 = bits.RotateLeft64(src[8]^theta3, 55)
	row2 = bits.RotateLeft64(src[14]^theta4, 39)
	row3 = bits.RotateLeft64(src[15]^theta0, 41)
	row4 = bits.RotateLeft64(src[21]^theta1, 2)
	dst[20] = row0 ^ (row2 &^ row1)
	dst[21] = row1 ^ (row3 &^ row2)
	dst[22] = row2 ^ (row4 &^ row3)
	dst[23] = row3 ^ (row0 &^ row4)
	dst[24] = row4 ^ (row1 &^ row0)
}

// F1600 applies the Keccak-f[1600] permutation to a. Lane (x, y) is a[x+5*y].
//
// It ports keccakf_rounds (src/faest/keccak.c:82-103), which runs the 24
// rounds two at a time so the lanes ping-pong between a and a scratch state.
func F1600(a *[25]uint64) {
	var t [25]uint64

	for r := 0; r < 24; r += 2 {
		round(a, &t, roundConstants[r])
		round(&t, a, roundConstants[r+1])
	}
}

// Permute applies F1600 once to each state, in place. It replaces
// keccak_lanes_once (src/faest/fast/hash.h:155-187), which XORs a block into a
// copy of the state first; the caller of Permute prepares each state itself.
func Permute(states [][25]uint64) {
	for i := range states {
		F1600(&states[i])
	}
}

// Absorb absorbs nblocks full blocks of rate bytes into each state. Block b of
// states[i] is data[i*stride+b*rate:][:rate]: its little-endian lanes are XORed
// into the first rate/8 lanes, then F1600 runs. It does no padding; the caller
// pads the final block itself.
//
// It is the per-state meaning of absorb_many (src/faest/fast/hash.h:38-153),
// without the lane scheduling that only matters to the SIMD kernels. A state
// with nblocks == 0 is left alone. Absorb panics if rate is not a positive
// multiple of 8 below 200, or if data is too short for the last block.
func Absorb(rate int, states [][25]uint64, data []byte, stride, nblocks int) {
	checkAbsorb(rate, states, data, stride, nblocks)

	if nblocks <= 0 || len(states) == 0 {
		return
	}

	for i := range states {
		absorbBlocks(&states[i], data[i*stride:], rate, nblocks)
	}
}

// checkAbsorb panics if rate is invalid, or if data is too short for the last
// block of the last state. It does nothing more when there is nothing to
// absorb: no blocks or no states.
func checkAbsorb(rate int, states [][25]uint64, data []byte, stride, nblocks int) {
	checkRate(rate)

	if nblocks <= 0 || len(states) == 0 {
		return
	}

	// The Packed test keeps nblocks*rate within len(data), so the Strided
	// test that follows does not overflow when it uses the product.
	if stride < 0 || !span.Packed(len(data), nblocks, rate) ||
		!span.Strided(len(data), len(states), stride, nblocks*rate) {
		panic("keccak: data too short")
	}
}

// checkRate panics unless rate is a positive multiple of the lane size that
// leaves a nonzero capacity: rate < stateBytes.
func checkRate(rate int) {
	if rate <= 0 || rate%laneBytes != 0 || rate >= stateBytes {
		panic("keccak: invalid rate")
	}
}

// absorbBlocks absorbs the first nblocks blocks of data into state.
func absorbBlocks(state *[25]uint64, data []byte, rate, nblocks int) {
	lanes := rate / laneBytes

	for range nblocks {
		for w := range lanes {
			state[w] ^= binary.LittleEndian.Uint64(data[laneBytes*w:])
		}

		F1600(state)

		data = data[rate:]
	}
}
