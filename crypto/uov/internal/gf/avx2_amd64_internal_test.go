//go:build amd64 && !purego

package gf

import (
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
