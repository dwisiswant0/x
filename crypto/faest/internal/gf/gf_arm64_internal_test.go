//go:build arm64 && !purego

package gf

import (
	"bytes"
	"fmt"
	"testing"

	"go.dw1.io/x/crypto/faest/internal/faesttest" //nolint:depguard // depguard has no allowlist without a config
)

// TestVoleHashStagedBlocks checks that a VoleHash never stages more blocks than
// ScratchNEON holds, for every ell from 0 to 8192, which is more than the sets
// use.
func TestVoleHashStagedBlocks(t *testing.T) {
	t.Parallel()

	for ell := range 8193 {
		plan := planVoleHash(ell)

		if staged := plan.head + plan.tail; staged > stagedBlocks {
			t.Errorf("ell=%d: %d staged blocks, scratch holds %d", ell, staged, stagedBlocks)
		}

		if plan.pure < 0 || plan.head+plan.pure+plan.tail != plan.total {
			t.Errorf("ell=%d: blocks %d+%d+%d, want %d", ell, plan.head, plan.pure, plan.tail, plan.total)
		}
	}
}

// TestVoleHashNEONGuarded runs VoleHashNEON on a scratch of exactly ScratchNEON
// bytes that ends at a guard page, and checks it against VoleHash. The shapes
// stage only a head block (ell 0 and 1), only a tail block (ell 2 and 10, with
// no lead zeros), or both (ell 11 and 2208, the largest ell of the sets).
func TestVoleHashNEONGuarded(t *testing.T) {
	t.Parallel()

	for _, lambda := range lambdas {
		for _, ell := range []int{0, 1, 2, 10, 11, 2208} {
			t.Run(fmt.Sprintf("lambda%d/ell%d", lambda, ell), func(t *testing.T) {
				t.Parallel()

				lambdaBytes := lambda / 8
				rng := newRNG(t)
				chall1 := randBytes(rng, 8*lambdaBytes+8)
				masks := randMasks(rng, lambda)
				bits := randBytes(rng, (ell+7)/8+1)
				rows := randBytes(rng, ell*lambdaBytes+1)

				for _, form := range []struct {
					name       string
					bits, rows []byte
				}{{"bits", bits, nil}, {"rows", nil, rows}} {
					want := make([]byte, 4*lambdaBytes)
					VoleHash(lambda, ell, chall1, form.bits, form.rows, masks, want)

					got := make([]byte, 4*lambdaBytes)
					VoleHashNEON(lambda, ell, chall1, form.bits, form.rows, masks, got, faesttest.Guarded(t, ScratchNEON))

					if !bytes.Equal(got, want) {
						t.Errorf("%s: got %x, want %x", form.name, got, want)
					}
				}
			})
		}
	}
}
