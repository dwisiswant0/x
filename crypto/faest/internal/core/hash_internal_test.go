package core

import (
	"encoding/binary"
	"testing"

	"go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config
)

// refGateState builds the padded block of the hash of a gate byte by byte, as
// hash.h:191-247 describes it, and loads it as lanes: the IV, the gate's index
// as 4 bytes, the label, the domain byte, the padding, and the end bit of the
// rate. If withU is set, the first lambda bits of u are added to the label.
func refGateState(set *params.Params, initVec, label, uRow []byte, gate int, withU bool) [25]uint64 {
	rate := set.Rate()
	blk := make([]byte, rate)

	copy(blk, initVec)
	binary.LittleEndian.PutUint32(blk[16:], uint32(gate)) //nolint:gosec // a gate index
	copy(blk[20:], label[:set.LambdaBytes])

	if withU {
		for i := range set.LambdaBytes {
			blk[20+i] ^= uRow[i]
		}
	}

	blk[20+set.LambdaBytes] = domH5
	blk[21+set.LambdaBytes] = padSHAKE
	blk[rate-1] ^= padEnd

	var state [25]uint64

	for i := range rate / 8 {
		state[i] = binary.LittleEndian.Uint64(blk[8*i:])
	}

	return state
}

// TestGateState compares the lanes that gateState writes with the lanes of the
// block built byte by byte, for every set, with and without u, on the first,
// the last and a middle gate. The state starts dirty, and the labels have
// garbage past the lambda bytes of each, as the labels of a run do.
func TestGateState(t *testing.T) {
	t.Parallel()

	for _, set := range params.All {
		t.Run(set.KeygenName, func(t *testing.T) {
			t.Parallel()

			rng := newRNG(1)
			work := newWork(set, genericSign)

			initVec, uRow := randBytes(rng, 16), randBytes(rng, 32)
			copy(work.iv[:], initVec)
			copy(work.u, uRow)
			copy(work.labels, randBytes(rng, set.NMult*32))

			for _, gate := range []int{0, set.NMult / 2, set.NMult - 1} {
				for _, withU := range []bool{false, true} {
					var state [25]uint64
					for i := range state {
						state[i] = ^uint64(0)
					}

					work.gateState(&state, gate, set.Rate(), withU)

					want := refGateState(set, initVec, work.labels[gate*32:], uRow, gate, withU)
					if state != want {
						t.Errorf("gate %d, withU %t: state %x, want %x", gate, withU, state, want)
					}
				}
			}
		})
	}
}
