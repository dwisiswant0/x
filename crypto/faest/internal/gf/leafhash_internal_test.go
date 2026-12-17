package gf

import (
	"bytes"
	"fmt"
	"testing"

	"go.dw1.io/x/crypto/faest/internal/faesttest" //nolint:depguard // depguard has no allowlist without a config
)

// refLeafHash is LeafHash for one leaf, built on refMul: the first lambda/8
// bytes of leaf times uhash in GF(2^(3*lambda)), XORed with the rest of leaf.
func refLeafHash(tb testing.TB, lambda int, uhash, leaf []byte) []byte {
	tb.Helper()

	lambdaBytes := lambda / 8
	prod := refMul(3*lambda, tapsOf(tb, 3*lambda), refInt(uhash[:3*lambdaBytes]), refInt(leaf[:lambdaBytes]))
	out := refBytes(prod, 3*lambdaBytes)

	for i := range out {
		out[i] ^= leaf[lambdaBytes+i]
	}

	return out
}

func leafHash(lambda int, uhash, leaves []byte, n int) []byte {
	var key [96]byte

	copy(key[:], uhash)

	out := make([]byte, n*3*lambda/8)
	LeafHash(lambda, &key, leaves, out)

	return out
}

func TestLeafHashGolden(t *testing.T) {
	t.Parallel()

	vectors := faesttest.Load(t, "../..").LeafHash
	if len(vectors) != 6 {
		t.Fatalf("got %d leaf_hash vectors, want 6", len(vectors))
	}

	for i, v := range vectors {
		t.Run(fmt.Sprintf("%d/lambda%d", i, v.Lambda), func(t *testing.T) {
			t.Parallel()

			if got := leafHash(v.Lambda, v.UHash, v.X, 1); !bytes.Equal(got, v.Out) {
				t.Errorf("LeafHash = %x, want %x", got, []byte(v.Out))
			}
		})
	}
}

// TestLeafHashGoldenBatch hashes the two golden inputs of each lambda in one
// call. The golden file uses a different uhash for each, so the batch uses the
// first one: leaf 0 is golden and leaf 1 comes from the bit-serial reference.
func TestLeafHashGoldenBatch(t *testing.T) {
	t.Parallel()

	vectors := faesttest.Load(t, "../..").LeafHash

	for _, lambda := range lambdas {
		t.Run(fmt.Sprintf("lambda%d", lambda), func(t *testing.T) {
			t.Parallel()

			var pair []faesttest.LeafHash

			for _, v := range vectors {
				if v.Lambda == lambda {
					pair = append(pair, v)
				}
			}

			if len(pair) != 2 {
				t.Fatalf("got %d vectors, want 2", len(pair))
			}

			uhash := pair[0].UHash
			leaves := bytes.Join([][]byte{pair[0].X, pair[1].X, pair[0].X}, nil)
			want := bytes.Join([][]byte{
				pair[0].Out,
				refLeafHash(t, lambda, uhash, pair[1].X),
				pair[0].Out,
			}, nil)

			if got := leafHash(lambda, uhash, leaves, 3); !bytes.Equal(got, want) {
				t.Errorf("LeafHash batch = %x, want %x", got, want)
			}
		})
	}
}

func TestLeafHashReference(t *testing.T) {
	t.Parallel()

	for _, lambda := range lambdas {
		t.Run(fmt.Sprintf("lambda%d", lambda), func(t *testing.T) {
			t.Parallel()

			rng := newRNG(t)
			lambdaBytes := lambda / 8

			for _, count := range []int{1, 2, 5, 16} {
				uhash := randBytes(rng, 3*lambdaBytes)
				leaves := randBytes(rng, count*4*lambdaBytes)

				var want []byte
				for i := range count {
					want = append(want, refLeafHash(t, lambda, uhash, leaves[i*4*lambdaBytes:(i+1)*4*lambdaBytes])...)
				}

				if got := leafHash(lambda, uhash, leaves, count); !bytes.Equal(got, want) {
					t.Fatalf("count=%d: LeafHash = %x, want %x", count, got, want)
				}
			}
		})
	}
}

func TestLeafHashEmpty(t *testing.T) {
	t.Parallel()

	var key [96]byte

	LeafHash(128, &key, nil, nil)
}

func TestLeafHashSizeMismatch(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		lambda       int
		xLen, outLen int
	}{
		{"out not a multiple", 128, 64, 47},
		{"x too short", 128, 63, 48},
		{"x too long", 128, 65, 48},
		{"x for two leaves", 128, 64, 96},
		{"bad lambda", 100, 64, 48},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			defer func() {
				if recover() == nil {
					t.Error("LeafHash did not panic")
				}
			}()

			var key [96]byte

			LeafHash(test.lambda, &key, make([]byte, test.xLen), make([]byte, test.outLen))
		})
	}
}

func BenchmarkLeafHash(b *testing.B) {
	for _, lambda := range lambdas {
		b.Run(fmt.Sprintf("lambda%d", lambda), func(b *testing.B) {
			var key [96]byte

			leaves := make([]byte, 16*4*lambda/8)
			out := make([]byte, 16*3*lambda/8)

			for b.Loop() {
				LeafHash(lambda, &key, leaves, out)
			}
		})
	}
}
