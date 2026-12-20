package main

import (
	"math/bits"
	"testing"
)

// affine is the model of VGF2P8AFFINEQB with an immediate of 0 on one byte of
// the data, x, and one qword of the matrix, as the Intel SDM defines it: bit i
// of the result is the parity of the byte 7-i of the matrix ANDed with x.
func affine(matrix [matrixLen]byte, x byte) byte {
	var result byte

	for i := range matrixLen {
		result |= byte(bits.OnesCount8(matrix[matrixLen-1-i]&x)&1) << i
	}

	return result
}

// TestMatrices16 checks that the matrix of every element of GF(16) multiplies
// each nibble of every byte by the element, under the model of the instruction.
func TestMatrices16(t *testing.T) {
	t.Parallel()

	tables := matrices16()

	for elem := range elements16 {
		var matrix [matrixLen]byte

		for j := range matrix {
			matrix[j] = tables[j][elem]
		}

		for x := range 256 {
			want := mulField(x&0xf, elem, 4, poly16) | mulField(x>>4, elem, 4, poly16)<<4

			if got := affine(matrix, byte(x)); got != want {
				t.Fatalf("matrix of %#x applied to %#02x = %#02x, want %#02x", elem, x, got, want)
			}
		}
	}
}
