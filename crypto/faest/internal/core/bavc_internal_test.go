package core

import (
	"testing"

	"go.dw1.io/x/crypto/faest/internal/faesttest" //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/params"    //nolint:depguard // depguard has no allowlist without a config
)

// TestPosInTree checks that posInTree and vectorOf are inverse and that the
// leaves of all vectors tile the last Leaves nodes of the tree.
//
//nolint:gocognit,varnamelen // test code uses short names and literals
func TestPosInTree(t *testing.T) {
	t.Parallel()

	for _, p := range params.All {
		t.Run(p.KeygenName, func(t *testing.T) {
			t.Parallel()

			seen := make([]bool, p.Leaves)

			for i := range p.Tau {
				for j := range 1 << p.Depth(i) {
					pos := int(posInTree(p, i, j)) - p.FirstLeaf

					if pos < 0 || pos >= p.Leaves {
						t.Fatalf("leaf %d of vector %d is at position %d, outside [0, %d)", j, i, pos, p.Leaves)
					}

					if seen[pos] {
						t.Fatalf("position %d is taken twice", pos)
					}

					seen[pos] = true

					if got := vectorOf(p, pos); got != i {
						t.Fatalf("vectorOf(posInTree(%d, %d) - FirstLeaf) = %d, want %d", i, j, got, i)
					}
				}
			}

			for pos, ok := range seen {
				if !ok {
					t.Fatalf("no vector has position %d", pos)
				}
			}
		})
	}
}

// TestPathsParentsCount checks that an opening reveals as many seeds as
// openingSize says, which is how big a signature's opening is, for random
// challenges and for the golden ones.
//
//nolint:varnamelen // test code uses short names and literals
func TestPathsParentsCount(t *testing.T) {
	t.Parallel()

	vectors := faesttest.Load(t, moduleRoot)

	for i, p := range params.All {
		t.Run(p.KeygenName, func(t *testing.T) {
			t.Parallel()

			rng := newRNG(uint64(i)) //nolint:gosec // a set number
			challenges := make([][]byte, 0, 65)
			challenges = append(challenges, vectors.SignatureVectors[i].Chall3)

			for range 64 {
				c := randBytes(rng, p.LambdaBytes)
				// Challenges have no more than DeltaBits bits.
				for b := p.DeltaBits; b < 8*p.LambdaBytes; b++ {
					c[b/8] &^= 1 << (b % 8)
				}

				challenges = append(challenges, c)
			}

			var pt paths

			for _, c := range challenges {
				hidden := make([]uint16, p.Tau)
				decodeChallenge(p, c, hidden)

				pt.init(p, hidden)

				if got, want := pt.parentsCount, openingSize(p, hidden); got != want {
					t.Fatalf("challenge %x: parents_count = %d, opening_size = %d", c, got, want)
				}
			}
		})
	}
}

// TestOpeningCanonical checks that an opening has to be zero after its seeds,
// and that a challenge whose paths need more than TOpen seeds has no valid
// opening.
//
//nolint:cyclop,gocognit,varnamelen // test code uses short names and literals
func TestOpeningCanonical(t *testing.T) {
	t.Parallel()

	for i, p := range params.All {
		t.Run(p.KeygenName, func(t *testing.T) {
			t.Parallel()

			rng := newRNG(uint64(100 + i)) //nolint:gosec // a set number
			short, long := 0, 0

			for range 200 {
				c := randBytes(rng, p.LambdaBytes)

				hidden := make([]uint16, p.Tau)
				decodeChallenge(p, c, hidden)

				size := openingSize(p, hidden)
				opening := make([]byte, p.OpeningLength)

				if size > p.TOpen {
					long++

					if openingIsCanonical(p, hidden, opening) {
						t.Fatalf("challenge %x needs %d seeds, more than %d, and is canonical", c, size, p.TOpen)
					}

					continue
				}

				if !openingIsCanonical(p, hidden, opening) {
					t.Fatalf("a zero opening is not canonical for challenge %x", c)
				}

				// Seeds and commitments may be anything.
				opening[0] ^= 1

				if size > 0 {
					opening[p.Tau*p.ComLength+(size-1)*p.LambdaBytes] ^= 1
				}

				if !openingIsCanonical(p, hidden, opening) {
					t.Fatalf("challenge %x: a nonzero seed made the opening non-canonical", c)
				}

				if size == p.TOpen {
					continue
				}

				short++

				opening[p.Tau*p.ComLength+size*p.LambdaBytes] ^= 1

				if openingIsCanonical(p, hidden, opening) {
					t.Fatalf("challenge %x: a nonzero byte after the seeds is canonical", c)
				}
			}

			if short == 0 {
				t.Errorf("no random challenge had an opening shorter than %d seeds (%d longer)", p.TOpen, long)
			}
		})
	}
}
