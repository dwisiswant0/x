package keccak

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"testing"
)

// zeroStatePermuted is Keccak-f[1600] applied to the all-zero state, with
// lane (x, y) at index x+5*y. The Keccak team publishes it as "State after
// permutation" in the "Example with the all-zero input" section of
// KeccakF-1600-IntermediateValues.txt (XKCP, tests/TestVectors/), which lists
// the lanes five to a row. It is independent of libfaest.
//
//nolint:gochecknoglobals // A known-answer table used by one test.
var zeroStatePermuted = [25]uint64{
	0xF1258F7940E1DDE7, 0x84D5CCF933C0478A, 0xD598261EA65AA9EE, 0xBD1547306F80494D, 0x8B284E056253D057,
	0xFF97A42D7F8E6FD4, 0x90FEE5A0A44647C4, 0x8C5BDA0CD6192E76, 0xAD30A6F71B19059C, 0x30935AB7D08FFC64,
	0xEB5AA93F2317D635, 0xA9A6E6260D712103, 0x81A57C16DBCF555F, 0x43B831CD0347C826, 0x01F22F1A11A5569F,
	0x05E5635A21D9AE61, 0x64BEFEF28CC970F2, 0x613670957BC46611, 0xB87C5A554FD00ECB, 0x8C3EE88A1CCF32C8,
	0x940C7922AE3A2614, 0x1841F924A2C509E4, 0x16F53526E70465C2, 0x75F644E97F30A13B, 0xEAF1FF7B5CECA249,
}

func TestF1600ZeroState(t *testing.T) {
	t.Parallel()

	var state [25]uint64

	F1600(&state)

	if state != zeroStatePermuted {
		t.Fatalf("F1600(0) = %#x, want %#x", state, zeroStatePermuted)
	}
}

// spongeShake is SHAKE built from F1600 and Absorb the way core builds its
// hashes: full blocks through Absorb, then a hand-padded last block.
func spongeShake(rate int, msg []byte, outLen int) []byte {
	var sponge [1][25]uint64

	full := len(msg) / rate
	Absorb(rate, sponge[:], msg, 0, full)

	// SHAKE padding: domain bits 0x1f after the message, 0x80 in the last
	// byte of the block (src/faest/keccak.c:172-179).
	last := make([]byte, rate)
	copy(last, msg[full*rate:])
	last[len(msg)-full*rate] ^= 0x1f
	last[rate-1] ^= 0x80
	Absorb(rate, sponge[:], last, 0, 1)

	out := make([]byte, 0, outLen+rate)

	for len(out) < outLen {
		var block [200]byte

		for w := range rate / 8 {
			binary.LittleEndian.PutUint64(block[8*w:], sponge[0][w])
		}

		out = append(out, block[:rate]...)

		F1600(&sponge[0])
	}

	return out[:outLen]
}

func TestSpongeMatchesSHAKE(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		rate int
		sum  func(data []byte, n int) []byte
	}{
		{"SHAKE128", 168, sha3.SumSHAKE128},
		{"SHAKE256", 136, sha3.SumSHAKE256},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			msg := randBytes(newRNG(t), 3*test.rate+1)

			outLens := []int{1, 32, test.rate - 1, test.rate, test.rate + 1, 2*test.rate + 5}

			for n := 0; n <= len(msg); n++ {
				for _, outLen := range outLens {
					got := spongeShake(test.rate, msg[:n], outLen)
					if want := test.sum(msg[:n], outLen); !bytes.Equal(got, want) {
						t.Fatalf("msg len %d, out len %d: got %x, want %x", n, outLen, got, want)
					}
				}
			}
		})
	}
}

// refAbsorb is the definition of absorbing one block, written without Absorb.
func refAbsorb(state *[25]uint64, block []byte) {
	for w := range len(block) / 8 {
		state[w] ^= binary.LittleEndian.Uint64(block[8*w : 8*w+8])
	}

	F1600(state)
}

// newRNG returns a generator whose stream depends only on the test's name.
func newRNG(tb testing.TB) *rand.ChaCha8 {
	tb.Helper()

	return rand.NewChaCha8(sha256.Sum256([]byte(tb.Name())))
}

func randBytes(rng *rand.ChaCha8, n int) []byte {
	out := make([]byte, n)
	_, _ = rng.Read(out) // ChaCha8.Read never fails.

	return out
}

func randomStates(rng *rand.ChaCha8, n int) [][25]uint64 {
	states := make([][25]uint64, n)
	for i := range states {
		for w := range states[i] {
			states[i][w] = rng.Uint64()
		}
	}

	return states
}

func TestAbsorb(t *testing.T) {
	t.Parallel()

	tests := []struct {
		rate, n, nblocks, pad int
	}{
		{rate: 168, n: 1, nblocks: 1, pad: 0},
		{rate: 168, n: 3, nblocks: 2, pad: 0},
		{rate: 136, n: 5, nblocks: 3, pad: 7},
		{rate: 136, n: 16, nblocks: 1, pad: 64},
		{rate: 168, n: 4, nblocks: 0, pad: 3},
		{rate: 8, n: 2, nblocks: 4, pad: 0},
		{rate: 192, n: 2, nblocks: 2, pad: 1},
	}

	for _, test := range tests {
		name := fmt.Sprintf("rate%d/n%d/blocks%d/pad%d", test.rate, test.n, test.nblocks, test.pad)
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rng := newRNG(t)
			stride := test.nblocks*test.rate + test.pad
			data := randBytes(rng, test.n*stride)

			got := randomStates(rng, test.n)
			want := slices.Clone(got)

			for i := range want {
				for b := range test.nblocks {
					off := i*stride + b*test.rate
					refAbsorb(&want[i], data[off:off+test.rate])
				}
			}

			Absorb(test.rate, got, data, stride, test.nblocks)

			for i := range got {
				if got[i] != want[i] {
					t.Errorf("state %d = %x, want %x", i, got[i], want[i])
				}
			}
		})
	}
}

func TestAbsorbShortData(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name            string
		rate, n, stride int
		dataLen         int
		nblocks         int
	}{
		{"short last block", 136, 2, 136, 2*136 - 1, 1},
		{"short first block", 136, 1, 0, 135, 1},
		{"stride past end", 136, 3, 200, 2*200 + 135, 1},
		{"negative stride", 136, 2, -1, 1000, 1},
		{"zero rate", 0, 1, 0, 1000, 1},
		{"unaligned rate", 135, 1, 0, 1000, 1},
		{"rate equals state size", 200, 1, 0, 1000, 1},
		{"rate over state", 208, 1, 0, 1000, 1},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			defer func() {
				if recover() == nil {
					t.Error("Absorb did not panic")
				}
			}()

			Absorb(test.rate, make([][25]uint64, test.n), make([]byte, test.dataLen), test.stride, test.nblocks)
		})
	}
}

func TestPermute(t *testing.T) {
	t.Parallel()

	for _, n := range []int{0, 1, 2, 7, 16} {
		t.Run("n"+strconv.Itoa(n), func(t *testing.T) {
			t.Parallel()

			got := randomStates(newRNG(t), n)
			want := slices.Clone(got)

			for i := range want {
				F1600(&want[i])
			}

			Permute(got)

			for i := range got {
				if got[i] != want[i] {
					t.Errorf("state %d = %x, want %x", i, got[i], want[i])
				}
			}
		})
	}
}

func BenchmarkF1600(b *testing.B) {
	var a [25]uint64

	for b.Loop() {
		F1600(&a)
	}
}
