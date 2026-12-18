//go:build amd64 && !purego

package gf

import (
	"bytes"
	"testing"

	"go.dw1.io/x/crypto/uov/internal/uovtest" //nolint:depguard // depguard has no allowlist without a config
)

// TestMulAddChecks checks that the avx2 kernels refuse the arguments that
// would make them read or write out of bounds, which the Go kernels refuse by
// slicing.
func TestMulAddChecks(t *testing.T) {
	t.Parallel()

	const rowLen, rows, inner = 40, 3, 2

	for _, field := range []*Field{avx2GF16, avx2GF256} {
		var (
			need = (rows-1)*2*field.MultiplierLen + inner*field.MultiplierLen
			src  = make([]byte, inner*rowLen)
			dst  = make([]byte, rows*rowLen)
		)

		for _, test := range []struct {
			name   string
			a      []byte
			stride int
			rowLen int
			panics bool
		}{
			{"exact", make([]byte, need), 2 * field.MultiplierLen, rowLen, false},
			{"a short row", make([]byte, need), 2 * field.MultiplierLen, vecLen - 1, true},
			{"short multipliers", make([]byte, need-1), 2 * field.MultiplierLen, rowLen, true},
			{"a stride too long", make([]byte, need), 2*field.MultiplierLen + 1, rowLen, true},
			{"a negative stride", make([]byte, need), -1, rowLen, true},
			{"a stride that overflows", make([]byte, need), 1 << 62, rowLen, true},
		} {
			func() {
				defer func() {
					if got := recover() != nil; got != test.panics {
						t.Errorf("GF(2^%d), %s: panicked: %v, want %v", field.Bits, test.name, got, test.panics)
					}
				}()

				field.MulAdd(uovtest.Guarded(t, len(test.a)), test.stride, src, dst, test.rowLen)
			}()
		}
	}
}

// TestPrepare checks the avx2 multipliers against the generic ones, element
// value by element value. A multiplier has no layout in common with the
// generic one, so it multiplies the byte values 0 to 255, which hold every
// pair of GF(16) elements, with every element in turn, and compares the
// products. The elements shift by one in each round, so that every value takes
// every place of a batch. The buffers are guarded, so a kernel that reads or
// writes past a batch faults.
func TestPrepare(t *testing.T) {
	t.Parallel()

	const rowLen = 256

	values := make([]byte, rowLen)
	for i := range values {
		values[i] = byte(i)
	}

	for _, field := range []*Field{avx2GF16, avx2GF256} {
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

// TestPrepareChecks checks that the avx2 Prepare refuses the arguments that
// would make it read or write out of bounds.
func TestPrepareChecks(t *testing.T) {
	t.Parallel()

	for _, field := range []*Field{avx2GF16, avx2GF256} {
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
			{"a short batch", 2*field.Batch - 1, need, true},
			{"an extra element", 2*field.Batch + 1, need + field.MultiplierLen, true},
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
