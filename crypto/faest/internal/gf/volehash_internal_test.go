package gf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"

	"go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config
)

// refVoleHash is VoleHash written as sums of powers, not Horner's rule: with
// the coefficients x_0..x_{n-1}, y_k is the sum of x_i * z_k^(n-1-i). It takes
// the ell elements as a slice and appends the 6 absorbed masks itself.
func refVoleHash(lambda int, chall1 []byte, elems []Elem, masks *[10][32]byte) []byte {
	lambdaBytes := lambda / 8

	coeffs := elems

	for j := range 6 {
		coeffs = append(coeffs, Load(lambda, masks[j][:]))
	}

	var zPoints [5]Elem

	for i := range 4 {
		zPoints[i] = Load(lambda, chall1[(4+i)*lambdaBytes:])
	}

	zPoints[4][0] = binary.LittleEndian.Uint64(chall1[8*lambdaBytes:])

	var hashes [5]Elem

	for k := range hashes {
		pow := Elem{1}

		for _, x := range slices.Backward(coeffs) {
			hashes[k] = add(hashes[k], Mul(lambda, x, pow))
			pow = Mul(lambda, pow, zPoints[k])
		}
	}

	out := make([]byte, 4*lambdaBytes)

	for i := range 4 {
		r := Load(lambda, chall1[i*lambdaBytes:])
		h := add(add(Mul(lambda, r, hashes[0]), hashes[i+1]), Load(lambda, masks[6+i][:]))

		h.Put(lambda, out[i*lambdaBytes:])
	}

	return out
}

// randMasks fills the 10 masks with lambda/8 random bytes each and leaves the
// rest of each zero.
func randMasks(rng *rand.ChaCha8, lambda int) *[10][32]byte {
	var masks [10][32]byte

	for i := range masks {
		copy(masks[i][:], randBytes(rng, lambda/8))
	}

	return &masks
}

func voleHash(lambda, ell int, chall1, bits, rows []byte, masks *[10][32]byte) []byte {
	out := make([]byte, 4*lambda/8)
	VoleHash(lambda, ell, chall1, bits, rows, masks, out)

	return out
}

// TestVoleHashReference checks both forms against the sum-of-powers reference
// at the real ell of every parameter set.
func TestVoleHashReference(t *testing.T) {
	t.Parallel()

	for _, set := range params.All {
		t.Run(set.KeygenName, func(t *testing.T) {
			t.Parallel()

			lambda, lambdaBytes, ell := set.Lambda, set.LambdaBytes, set.Ell
			rng := newRNG(t)
			chall1 := randBytes(rng, 8*lambdaBytes+8)
			masks := randMasks(rng, lambda)
			bits := randBytes(rng, (ell+7)/8)
			rows := randBytes(rng, ell*lambdaBytes)

			t.Run("bits", func(t *testing.T) {
				t.Parallel()

				elems := make([]Elem, ell)

				for i := range elems {
					elems[i][0] = uint64(bits[i/8]>>(i%8)) & 1
				}

				got := voleHash(lambda, ell, chall1, bits, nil, masks)
				if want := refVoleHash(lambda, chall1, elems, masks); !bytes.Equal(got, want) {
					t.Errorf("VoleHash(bits) = %x, want %x", got, want)
				}
			})

			t.Run("rows", func(t *testing.T) {
				t.Parallel()

				elems := make([]Elem, ell)

				for i := range elems {
					elems[i] = Load(lambda, rows[i*lambdaBytes:])
				}

				got := voleHash(lambda, ell, chall1, nil, rows, masks)
				if want := refVoleHash(lambda, chall1, elems, masks); !bytes.Equal(got, want) {
					t.Errorf("VoleHash(rows) = %x, want %x", got, want)
				}
			})
		})
	}
}

// TestVoleHashBitsAreRows checks that a bit is the field element 0 or 1: the
// bits form equals the rows form when row i is lambda/8 bytes with byte 0 set
// to bit i (soft.c:541, fe_from_u64). A row of all ones is a different element.
func TestVoleHashBitsAreRows(t *testing.T) {
	t.Parallel()

	for _, set := range params.All {
		t.Run(set.KeygenName, func(t *testing.T) {
			t.Parallel()

			lambda, lambdaBytes, ell := set.Lambda, set.LambdaBytes, set.Ell
			rng := newRNG(t)
			chall1 := randBytes(rng, 8*lambdaBytes+8)
			masks := randMasks(rng, lambda)
			bits := randBytes(rng, (ell+7)/8)
			rows := make([]byte, ell*lambdaBytes)

			for i := range ell {
				rows[i*lambdaBytes] = bits[i/8] >> (i % 8) & 1
			}

			fromBits := voleHash(lambda, ell, chall1, bits, nil, masks)
			if fromRows := voleHash(lambda, ell, chall1, nil, rows, masks); !bytes.Equal(fromBits, fromRows) {
				t.Errorf("bits form = %x, rows form = %x", fromBits, fromRows)
			}
		})
	}
}

// TestVoleHashSmall covers shapes that are not a multiple of 8, the zero-length
// input and a longer out, for each lambda and both forms.
func TestVoleHashSmall(t *testing.T) {
	t.Parallel()

	for _, lambda := range lambdas {
		for _, ell := range []int{0, 1, 7, 8, 9, 65} {
			t.Run(fmt.Sprintf("lambda%d/ell%d", lambda, ell), func(t *testing.T) {
				t.Parallel()

				lambdaBytes := lambda / 8
				rng := newRNG(t)
				chall1 := randBytes(rng, 8*lambdaBytes+8)
				masks := randMasks(rng, lambda)
				bits := randBytes(rng, (ell+7)/8+1) // The non-nil, empty case is ell 0.
				rows := randBytes(rng, ell*lambdaBytes+1)
				elems := make([]Elem, ell)

				for i := range elems {
					elems[i] = Load(lambda, rows[i*lambdaBytes:])
				}

				// A longer out must keep its tail.
				out := bytes.Repeat([]byte{0xa5}, 4*lambdaBytes+3)
				VoleHash(lambda, ell, chall1, nil, rows, masks, out)

				want := refVoleHash(lambda, chall1, elems, masks)
				if !bytes.Equal(out[:4*lambdaBytes], want) || !bytes.Equal(out[4*lambdaBytes:], []byte{0xa5, 0xa5, 0xa5}) {
					t.Errorf("rows: out = %x, want %x then a5a5a5", out, want)
				}

				for i := range elems {
					elems[i] = Elem{uint64(bits[i/8]>>(i%8)) & 1}
				}

				got := voleHash(lambda, ell, chall1, bits, nil, masks)
				if want := refVoleHash(lambda, chall1, elems, masks); !bytes.Equal(got, want) {
					t.Errorf("bits: got %x, want %x", got, want)
				}
			})
		}
	}
}

func TestVoleHashPanics(t *testing.T) {
	t.Parallel()

	const lambda, lambdaBytes, ell = 128, 16, 4

	var (
		masks  [10][32]byte
		chall1 = make([]byte, 8*lambdaBytes+8)
		bits   = make([]byte, 1)
		rows   = make([]byte, ell*lambdaBytes)
		out    = make([]byte, 4*lambdaBytes)
	)

	tests := []struct {
		name   string
		lambda int
		chall1 []byte
		bits   []byte
		rows   []byte
		out    []byte
	}{
		{"neither", lambda, chall1, nil, nil, out},
		{"both", lambda, chall1, bits, rows, out},
		{"short chall1", lambda, chall1[:8*lambdaBytes+7], bits, nil, out},
		{"short bits", lambda, chall1, bits[:0], nil, out},
		{"short rows", lambda, chall1, nil, rows[:ell*lambdaBytes-1], out},
		{"short out", lambda, chall1, bits, nil, out[:4*lambdaBytes-1]},
		{"lambda", 64, chall1, bits, nil, out},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			defer func() {
				if recover() == nil {
					t.Error("VoleHash did not panic")
				}
			}()

			VoleHash(test.lambda, ell, test.chall1, test.bits, test.rows, &masks, test.out)
		})
	}
}

func BenchmarkVoleHash(b *testing.B) {
	for _, set := range params.All {
		b.Run(set.KeygenName, func(b *testing.B) {
			rng := newRNG(b)
			chall1 := randBytes(rng, 8*set.LambdaBytes+8)
			masks := randMasks(rng, set.Lambda)
			rows := randBytes(rng, set.Ell*set.LambdaBytes)
			out := make([]byte, 4*set.LambdaBytes)

			for b.Loop() {
				VoleHash(set.Lambda, set.Ell, chall1, nil, rows, masks, out)
			}
		})
	}
}
