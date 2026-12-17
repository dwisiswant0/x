//go:build amd64 && !purego

package linalg

import (
	"bytes"
	"fmt"
	"testing"

	"go.dw1.io/x/crypto/faest/internal/cpu"       //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/faesttest" //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/params"    //nolint:depguard // depguard has no allowlist without a config
)

// TestScratchAVX512 checks that the scratch of the avx512 lift, which the
// kernel takes from the start of the scratch of Lift, fits in every set's.
func TestScratchAVX512(t *testing.T) {
	t.Parallel()

	for _, set := range params.All {
		if size := ScratchSize(set); size < ScratchAVX512 {
			t.Errorf("%s: ScratchSize = %d, below ScratchAVX512 = %d", set.KeygenName, size, ScratchAVX512)
		}
	}
}

// TestLiftAVX512 runs LiftAVX512 on columns that end at a guard page, so that a
// read past the 32*ceil(ell/256) bytes of the last column faults, on a scratch
// of exactly ScratchSize bytes that starts as garbage and whose bytes past
// ScratchAVX512 must stay so, and on rows that end at a guard page and start
// dirty. It compares the rows with the reference of the
// definition, for the stride of the design and the smallest one, with and
// without padding between the columns.
func TestLiftAVX512(t *testing.T) {
	t.Parallel()

	if !cpu.AVX512().Usable() {
		t.Skip("the CPU lacks the avx512 tier's features")
	}

	const garbage = 0xa5

	for _, set := range params.All {
		for _, pad := range []int{0, 64, 7} {
			t.Run(fmt.Sprintf("%s/pad%d", set.KeygenName, pad), func(t *testing.T) {
				t.Parallel()

				rng := newRNG(t)
				stride := liftColumnBytes(set) + pad

				// The last column ends where the guard page starts.
				size := (set.DeltaBits-1)*stride + liftColumnBytes(set)
				columns := faesttest.Guarded(t, size)
				copy(columns, randBytes(rng, size))

				full := make([]byte, set.DeltaBits*stride)
				for col := range set.DeltaBits {
					copy(full[col*stride:], columns[col*stride:min(col*stride+liftColumnBytes(set), size)])
				}

				want := refLift(set, full, stride)

				scratch := faesttest.Guarded(t, ScratchSize(set))
				copy(scratch, bytes.Repeat([]byte{garbage}, len(scratch)))

				rows := faesttest.Guarded(t, set.Ell*set.LambdaBytes)
				copy(rows, randBytes(rng, len(rows)))

				LiftAVX512(set, columns, stride, rows, scratch)

				if !bytes.Equal(rows, want) {
					t.Errorf("LiftAVX512 differs from the reference at byte %d", firstDiff(rows, want))
				}

				for i, b := range scratch[ScratchAVX512:] {
					if b != garbage {
						t.Fatalf("LiftAVX512 wrote byte %d of the scratch, past ScratchAVX512", ScratchAVX512+i)
					}
				}
			})
		}
	}
}

// TestLiftAVX512Shape checks that LiftAVX512 refuses the shapes that its
// kernels don't take, which no parameter set has, before it reads a column.
func TestLiftAVX512Shape(t *testing.T) {
	t.Parallel()

	base := params.FAEST256f

	tests := []struct {
		name   string
		mutate func(*params.Params)
	}{
		{"ell is not a multiple of 32", func(p *params.Params) { p.Ell -= 8 }},
		{"too few columns", func(p *params.Params) { p.DeltaBits = minColsAVX512 - 1 }},
		{"too many columns", func(p *params.Params) { p.DeltaBits = maxColsAVX512 + 1 }},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			set := *base
			test.mutate(&set)

			stride := liftColumnBytes(&set)
			columns := make([]byte, set.DeltaBits*stride)
			rows := make([]byte, set.Ell*set.LambdaBytes)
			scratch := make([]byte, ScratchSize(&set))

			defer func() {
				if recover() == nil {
					t.Error("did not panic")
				}
			}()

			LiftAVX512(&set, columns, stride, rows, scratch)
		})
	}
}
