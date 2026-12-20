//go:build !purego && (amd64 || arm64)

package gf

import (
	"testing"

	"go.dw1.io/x/crypto/uov/internal/uovtest" //nolint:depguard // depguard has no allowlist without a config
)

// TestColumns checks the chunks that the SIMD kernels are called for, with the
// vectors of neon, of avx2 and of avx512, whatever the length of the row. They
// cover it, and stay inside it. A chunk that isn't the last one has whole
// vectors, and every chunk has its last vector at or after its start: a vector
// that reached back into the chunk before would add to its bytes a second time.
// A row of two vectors or more never gets a chunk of one, which neon has no
// kernel for.
func TestColumns(t *testing.T) {
	t.Parallel()

	for _, width := range []int{16, 32, 64} {
		for rowLen := width; rowLen <= 40*width+1; rowLen++ {
			for pos := 0; pos < rowLen; {
				pos = checkChunk(t, rowLen, pos, width)
			}
		}
	}
}

// checkChunk checks the chunk of the row that starts at pos, and returns the
// start of the next.
func checkChunk(t *testing.T, rowLen, pos, width int) int {
	t.Helper()

	vectors, last := columns(rowLen, pos, width)
	next, end := pos+vectors*width, pos+last+width
	fewest := min(2, rowLen/width)

	switch {
	case vectors < fewest || vectors > maxVectors:
		t.Fatalf("width %d, rowLen %d, pos %d: %d vectors", width, rowLen, pos, vectors)
	case last < 0 || last > (vectors-1)*width || end > rowLen:
		t.Fatalf("width %d, rowLen %d, pos %d: the last of %d vectors is at %d", width, rowLen, pos, vectors, last)
	case next < rowLen && last != (vectors-1)*width:
		t.Fatalf("width %d, rowLen %d, pos %d: a chunk before the last has a short vector at %d", width, rowLen, pos, last)
	case next >= rowLen && end != rowLen:
		t.Fatalf("width %d, rowLen %d, pos %d: the last chunk ends at %d", width, rowLen, pos, end)
	}

	return next
}

// TestMulAddChecks checks that the kernels of every SIMD tier refuse the
// arguments that would make them read or write out of bounds, which the Go
// kernels refuse by slicing.
func TestMulAddChecks(t *testing.T) {
	t.Parallel()

	const rowLen, rows, inner = 40, 3, 2

	for _, tier := range acceleratedTiers() {
		for _, field := range []*Field{tier.GF16, tier.GF256} {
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
				{"a short row", make([]byte, need), 2 * field.MultiplierLen, minRowLen - 1, true},
				{"short multipliers", make([]byte, need-1), 2 * field.MultiplierLen, rowLen, true},
				{"a stride too long", make([]byte, need), 2*field.MultiplierLen + 1, rowLen, true},
				{"a negative stride", make([]byte, need), -1, rowLen, true},
				{"a stride that overflows", make([]byte, need), 1 << 62, rowLen, true},
			} {
				func() {
					defer func() {
						if got := recover() != nil; got != test.panics {
							t.Errorf("%s GF(2^%d), %s: panicked: %v, want %v", tier.Name, field.Bits, test.name, got, test.panics)
						}
					}()

					field.MulAdd(uovtest.Guarded(t, len(test.a)), test.stride, src, dst, test.rowLen)
				}()
			}
		}
	}
}
