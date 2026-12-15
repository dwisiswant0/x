//go:build amd64 && !purego

package gf

import (
	"bytes"
	"fmt"
	"testing"

	"go.dw1.io/x/crypto/faest/internal/cpu"       //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/faesttest" //nolint:depguard // depguard has no allowlist without a config
)

// guardedCopy returns a copy of b that ends at a guard page.
func guardedCopy(tb testing.TB, src []byte) []byte {
	tb.Helper()

	// A guarded empty slice may be nil, which VoleHash reads as "not set".
	if len(src) == 0 {
		return []byte{}
	}

	dst := faesttest.Guarded(tb, len(src))
	copy(dst, src)

	return dst
}

// TestLeafHashAVX512Guarded runs LeafHashAVX512 on a scratch of exactly
// ScratchAVX512 bytes that ends at a guard page, with inputs that end at one,
// and checks it against LeafHash. The counts run through every remainder of
// the groups of four leaves, and past a few full groups.
func TestLeafHashAVX512Guarded(t *testing.T) {
	t.Parallel()

	if !cpu.AVX512().Usable() {
		t.Skip("the CPU lacks the avx512 tier's features")
	}

	for _, lambda := range lambdas {
		for count := 1; count <= 9; count++ {
			t.Run(fmt.Sprintf("lambda%d/n%d", lambda, count), func(t *testing.T) {
				t.Parallel()

				lambdaBytes := lambda / 8
				rng := newRNG(t)
				uhash := [96]byte(randBytes(rng, 96))
				leaves := guardedCopy(t, randBytes(rng, count*4*lambdaBytes))

				want := make([]byte, count*3*lambdaBytes)
				LeafHash(lambda, &uhash, leaves, want)

				got := make([]byte, len(want))
				LeafHashAVX512(lambda, &uhash, leaves, got, faesttest.Guarded(t, ScratchAVX512))

				if !bytes.Equal(got, want) {
					t.Errorf("got %x, want %x", got, want)
				}
			})
		}
	}
}

// TestVoleHashAVX512Guarded does the same for VoleHashAVX512. The shapes are
// every ell up to 20, which covers the blocks of 8 with each remainder, and
// two longer ones.
func TestVoleHashAVX512Guarded(t *testing.T) {
	t.Parallel()

	if !cpu.AVX512().Usable() {
		t.Skip("the CPU lacks the avx512 tier's features")
	}

	for _, lambda := range lambdas {
		for _, ell := range append(seq(21), 64, 100, 2208) {
			t.Run(fmt.Sprintf("lambda%d/ell%d", lambda, ell), func(t *testing.T) {
				t.Parallel()

				lambdaBytes := lambda / 8
				rng := newRNG(t)
				chall1 := guardedCopy(t, randBytes(rng, 8*lambdaBytes+8))
				masks := randMasks(rng, lambda)
				bits := guardedCopy(t, randBytes(rng, (ell+7)/8))
				rows := guardedCopy(t, randBytes(rng, ell*lambdaBytes))

				for _, form := range []struct {
					name       string
					bits, rows []byte
				}{{"bits", bits, nil}, {"rows", nil, rows}} {
					want := make([]byte, 4*lambdaBytes)
					VoleHash(lambda, ell, chall1, form.bits, form.rows, masks, want)

					got := make([]byte, 4*lambdaBytes)
					VoleHashAVX512(lambda, ell, chall1, form.bits, form.rows, masks, got,
						faesttest.Guarded(t, ScratchAVX512))

					if !bytes.Equal(got, want) {
						t.Errorf("%s: got %x, want %x", form.name, got, want)
					}
				}
			})
		}
	}
}

// seq returns 0, 1, ..., n-1.
func seq(n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = i
	}

	return out
}
