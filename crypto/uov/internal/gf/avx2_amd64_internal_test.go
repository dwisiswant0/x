//go:build amd64 && !purego

package gf

import (
	"testing"

	"go.dw1.io/x/crypto/uov/internal/uovtest" //nolint:depguard // depguard has no allowlist without a config
)

// TestColumns checks the chunks that the avx2 kernels are called for, whatever
// the length of the row. They cover it, and stay inside it. A chunk that isn't
// the last one has whole vectors, and every chunk has its last vector at or
// after its start: a vector that reached back into the chunk before would add
// to its bytes a second time.
func TestColumns(t *testing.T) {
	t.Parallel()

	for rowLen := vecLen; rowLen <= 40*vecLen+1; rowLen++ {
		for pos := 0; pos < rowLen; {
			pos = checkChunk(t, rowLen, pos)
		}
	}
}

// checkChunk checks the chunk of the row that starts at pos, and returns the
// start of the next.
func checkChunk(t *testing.T, rowLen, pos int) int {
	t.Helper()

	vectors, last := columns(rowLen, pos)
	next, end := pos+vectors*vecLen, pos+last+vecLen

	switch {
	case vectors < 1 || vectors > maxVecs:
		t.Fatalf("rowLen %d, pos %d: %d vectors", rowLen, pos, vectors)
	case last < 0 || last > (vectors-1)*vecLen || end > rowLen:
		t.Fatalf("rowLen %d, pos %d: the last of %d vectors is at %d", rowLen, pos, vectors, last)
	case next < rowLen && last != (vectors-1)*vecLen:
		t.Fatalf("rowLen %d, pos %d: a chunk before the last has a short vector at %d", rowLen, pos, last)
	case next >= rowLen && end != rowLen:
		t.Fatalf("rowLen %d, pos %d: the last chunk ends at %d", rowLen, pos, end)
	}

	return next
}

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
