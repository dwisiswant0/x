package gf

import (
	"math"
	"math/rand/v2"
	"slices"
	"testing"
)

// genericMulPoly and genericReduce are the run-time-length forms that the
// fixed-size helpers replaced, ported from gf_mul_poly and gf_reduce_limbs
// (src/faest/gf.h:76-109). They stay here as the reference that the helpers
// must match limb for limb.
func genericMulPoly(out, a, b []uint64) {
	clear(out)

	for i, ai := range a {
		for j, bj := range b {
			lo, hi := clmul64(ai, bj)
			out[i+j] ^= lo
			out[i+j+1] ^= hi
		}
	}
}

func genericReduce(p []uint64, n, m int, poly uint64) {
	for i := n + m - 1; i >= n; i-- {
		lo, hi := clmul64(p[i], poly)
		p[i-n] ^= lo
		p[i-n+1] ^= hi
	}
}

// fixedCases pairs each fixed-size form with the sizes that parameterize the
// generic one. mul and reduce take slices of the exact length and convert
// them to the array pointers the helpers want.
//
//nolint:gochecknoglobals // A fixed table shared by the tests.
var fixedCases = []struct {
	name   string
	na, nb int
	poly   uint64
	mul    func(out, a, b []uint64)
	reduce func(p []uint64)
}{
	{
		"128", 2, 2, poly128,
		func(out, a, b []uint64) { mulPoly2((*[4]uint64)(out), (*[2]uint64)(a), (*[2]uint64)(b)) },
		func(p []uint64) { reduce128((*[4]uint64)(p)) },
	},
	{
		"192", 3, 3, poly128,
		func(out, a, b []uint64) { mulPoly3((*[6]uint64)(out), (*[3]uint64)(a), (*[3]uint64)(b)) },
		func(p []uint64) { reduce192((*[6]uint64)(p)) },
	},
	{
		"256", 4, 4, poly256,
		func(out, a, b []uint64) { mulPoly4((*[8]uint64)(out), (*[4]uint64)(a), (*[4]uint64)(b)) },
		func(p []uint64) { reduce256((*[8]uint64)(p)) },
	},
	{
		"384", 2, 6, poly384,
		func(out, a, b []uint64) { mulPoly2x6((*[8]uint64)(out), (*[2]uint64)(a), (*[6]uint64)(b)) },
		func(p []uint64) { reduce384((*[8]uint64)(p)) },
	},
	{
		"576", 3, 9, poly576,
		func(out, a, b []uint64) { mulPoly3x9((*[12]uint64)(out), (*[3]uint64)(a), (*[9]uint64)(b)) },
		func(p []uint64) { reduce576((*[12]uint64)(p)) },
	},
	{
		"768", 4, 12, poly768,
		func(out, a, b []uint64) { mulPoly4x12((*[16]uint64)(out), (*[4]uint64)(a), (*[12]uint64)(b)) },
		func(p []uint64) { reduce768((*[16]uint64)(p)) },
	},
}

// fixedLimbs returns size limbs: random ones, or all zeros or all ones for
// the edge rounds.
func fixedLimbs(rng *rand.Rand, size, round int) []uint64 {
	limbs := make([]uint64, size)

	for idx := range limbs {
		switch round {
		case 0:
		case 1:
			limbs[idx] = math.MaxUint64
		default:
			limbs[idx] = rng.Uint64()
		}
	}

	return limbs
}

// TestFixedSizeAgreesWithGeneric checks every fixed-size mulPoly and reduce
// against the run-time-length forms, on all-zero, all-one and random limbs.
// The whole output array must match, including the limbs reduce leaves
// behind and the limbs mulPoly must overwrite.
func TestFixedSizeAgreesWithGeneric(t *testing.T) {
	t.Parallel()

	for _, fixed := range fixedCases {
		t.Run(fixed.name, func(t *testing.T) {
			t.Parallel()

			rng := rand.New(rand.NewChaCha8([32]byte{byte(fixed.na), byte(fixed.nb)})) //nolint:gosec // A test source.

			for round := range 200 {
				lhs, rhs := fixedLimbs(rng, fixed.na, round), fixedLimbs(rng, fixed.nb, round)

				// Stale content in out proves mulPoly clears it.
				want := fixedLimbs(rng, fixed.na+fixed.nb, 2)
				got := slices.Clone(want)

				genericMulPoly(want, lhs, rhs)
				fixed.mul(got, lhs, rhs)

				if !slices.Equal(got, want) {
					t.Fatalf("mulPoly round %d: lhs=%x rhs=%x got %x, want %x", round, lhs, rhs, got, want)
				}

				prod := fixedLimbs(rng, fixed.na+fixed.nb, round)
				want = slices.Clone(prod)

				genericReduce(want, fixed.nb, fixed.na, fixed.poly)
				fixed.reduce(prod)

				if !slices.Equal(prod, want) {
					t.Fatalf("reduce round %d: got %x, want %x", round, prod, want)
				}
			}
		})
	}
}
