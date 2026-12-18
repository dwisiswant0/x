//go:build arm64 && !purego

package gf

import "testing"

// TestTable16 checks that the table of each GF(16) element holds its
// products with 0 to 15, as the generic kernel's multiplier gives them.
func TestTable16(t *testing.T) {
	t.Parallel()

	for elem := range byte(1 << bits16) {
		low, high := table16(elem)
		mult := multiplier16(elem)
		products := mul16(&mult, nibbles)

		var table [16]byte

		store64(table[:], low)
		store64(table[wordLen:], high)

		for i, got := range table {
			if want := (products >> (bits16 * i)) & (1<<bits16 - 1); uint64(got) != want {
				t.Errorf("table16(%d)[%d] = %d, want %d", elem, i, got, want)
			}
		}
	}
}

// TestMulAddNEONPanics checks the conditions that the kernels trust: rows of
// at least 32 bytes and multipliers that cover the product.
func TestMulAddNEONPanics(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		field  *Field
		a      int
		stride int
		rowLen int
	}{
		{"short rows", neon256, 8, 1, 31},
		{"short multipliers", neon256, 8, 1, 32},
		{"short tables", neon16, 8 * multiplierLen16Neon, multiplierLen16Neon, 32},
		{"a stride that overflows", neon256, 8, 1 << 62, 32},
		{"a negative stride", neon256, 8, -1, 32},
	}

	for _, tcase := range tests {
		t.Run(tcase.name, func(t *testing.T) {
			t.Parallel()

			defer func() {
				if recover() == nil {
					t.Error("no panic")
				}
			}()

			a := make([]byte, tcase.a)
			b := make([]byte, 10*tcase.rowLen)
			c := make([]byte, 3*tcase.rowLen)

			tcase.field.MulAdd(a, tcase.stride, b, c, tcase.rowLen)
		})
	}
}
