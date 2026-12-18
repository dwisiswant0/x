//go:build arm64 && !purego

package gf

import (
	"bytes"
	"testing"
)

// tables16 returns the tables of elems that the neon tier must write: for
// each element, its products with 0 to 15, one in each byte, from the generic
// tier's multiplier.
func tables16(elems []byte) []byte {
	const nibbles = 0xfedc_ba98_7654_3210 // the elements 0 to 15, one in each nibble

	tables := make([]byte, 0, len(elems)*multiplierLen16Neon)

	for _, elem := range elems {
		mult := multiplier16(elem)
		products := mul16(&mult, nibbles)

		for i := range multiplierLen16Neon {
			tables = append(tables, byte(products>>(bits16*i)&(1<<bits16-1)))
		}
	}

	return tables
}

// TestPrepareNEON16 checks that the tables of the neon tier are the generic
// tier's products, for every element and for lengths that are not a multiple
// of anything, and that Prepare leaves the bytes after them alone.
func TestPrepareNEON16(t *testing.T) {
	t.Parallel()

	const guard = 0xa5

	for _, count := range []int{0, 1, 2, 3, 5, 7, 15, 16, 17, 31, 33, 100} {
		elems := make([]byte, count)
		for i := range elems {
			elems[i] = byte(i % (1 << bits16)) // count of 16 or more has every element
		}

		want := tables16(elems)

		got := bytes.Repeat([]byte{guard}, len(want)+vectorLen)
		neon16.Prepare(elems, got)

		if !bytes.Equal(got[:len(want)], want) {
			t.Errorf("count = %d: tables differ\n got %x\nwant %x", count, got[:len(want)], want)
		}

		for i, b := range got[len(want):] {
			if b != guard {
				t.Errorf("count = %d: wrote to byte %d after the tables", count, len(want)+i)
			}
		}
	}
}

// TestPrepareNEON16Elements checks each element value on its own.
func TestPrepareNEON16Elements(t *testing.T) {
	t.Parallel()

	for elem := range byte(1 << bits16) {
		got := make([]byte, multiplierLen16Neon)

		neon16.Prepare([]byte{elem}, got)

		if want := tables16([]byte{elem}); !bytes.Equal(got, want) {
			t.Errorf("element %d: got %x, want %x", elem, got, want)
		}
	}
}

// TestPrepareNEON16Panics checks that Prepare refuses an out that can't hold
// the tables, so that the kernel can't write past it.
func TestPrepareNEON16Panics(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		elems int
		out   int
	}{
		{"empty out", 1, 0},
		{"one byte short", 3, 3*multiplierLen16Neon - 1},
		{"one table short", 4, 3 * multiplierLen16Neon},
	}

	for _, tcase := range tests {
		t.Run(tcase.name, func(t *testing.T) {
			t.Parallel()

			defer func() {
				if recover() == nil {
					t.Error("no panic")
				}
			}()

			neon16.Prepare(make([]byte, tcase.elems), make([]byte, tcase.out))
		})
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
