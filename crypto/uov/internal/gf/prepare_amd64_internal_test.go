//go:build amd64 && !purego

package gf

import (
	"bytes"
	"testing"

	"go.dw1.io/x/crypto/uov/internal/uovtest" //nolint:depguard // depguard has no allowlist without a config
)

// accelerated returns the fields of the accelerated tiers that this CPU runs.
func accelerated() []*Field {
	tiers := acceleratedTiers()
	fields := make([]*Field, 0, 2*len(tiers))

	for _, tier := range tiers {
		fields = append(fields, tier.GF16, tier.GF256)
	}

	return fields
}

// TestPrepare checks the multipliers of every accelerated tier against the
// generic ones, element value by element value. A multiplier has no layout in
// common with the generic one, so it multiplies the byte values 0 to 255, which
// hold every pair of GF(16) elements, with every element in turn, and compares
// the products. The elements shift by one in each round, so that every value
// takes every place of a batch. The buffers are guarded, so a kernel that reads
// or writes past a batch faults.
func TestPrepare(t *testing.T) {
	t.Parallel()

	const rowLen = 256

	values := make([]byte, rowLen)
	for i := range values {
		values[i] = byte(i)
	}

	for _, field := range accelerated() {
		ref := Generic256
		if field.Bits == bits16 {
			ref = Generic16
		}

		elements := values[:1<<field.Bits] // the elements of the field

		for _, batches := range []int{1, 2, 3, 7} {
			var (
				n       = batches * field.Batch
				elems   = uovtest.Guarded(t, n)
				mults   = uovtest.Guarded(t, n*field.MultiplierLen)
				refMult = make([]byte, n*ref.MultiplierLen)
				got     = make([]byte, n*rowLen)
				want    = make([]byte, n*rowLen)
			)

			for shift := range elements {
				for i := range elems {
					// i/len(elements) keeps the values at positions 16 apart
					// different, so that a kernel that swaps them fails.
					elems[i] = elements[(i+i/len(elements)+shift)%len(elements)]
				}

				clear(got)
				clear(want)

				field.Prepare(elems, mults)
				field.MulAdd(mults, field.MultiplierLen, values, got, rowLen)

				ref.Prepare(elems, refMult)
				ref.MulAdd(refMult, ref.MultiplierLen, values, want, rowLen)

				if !bytes.Equal(got, want) {
					t.Fatalf("GF(2^%d), %d batches, shift %d: the products differ from the generic ones",
						field.Bits, batches, shift)
				}
			}
		}
	}
}

// TestPrepareChecks checks that the Prepare of every accelerated tier refuses
// the arguments that would make it read or write out of bounds. With batches of
// one element, a short batch and an extra element are whole batches.
func TestPrepareChecks(t *testing.T) {
	t.Parallel()

	for _, field := range accelerated() {
		need := 2 * field.Batch * field.MultiplierLen

		for _, test := range []struct {
			name   string
			elems  int
			out    int
			panics bool
		}{
			{"exact", 2 * field.Batch, need, false},
			{"a longer out", 2 * field.Batch, need + 1, false},
			{"no elements", 0, 0, false},
			{"a short batch", 2*field.Batch - 1, need, field.Batch > 1},
			{"an extra element", 2*field.Batch + 1, need + field.MultiplierLen, field.Batch > 1},
			{"a short out", 2 * field.Batch, need - 1, true},
			{"no out", 2 * field.Batch, 0, true},
		} {
			func() {
				defer func() {
					if got := recover() != nil; got != test.panics {
						t.Errorf("GF(2^%d), %s: panicked: %v, want %v", field.Bits, test.name, got, test.panics)
					}
				}()

				field.Prepare(uovtest.Guarded(t, test.elems), uovtest.Guarded(t, test.out))
			}()
		}
	}
}
