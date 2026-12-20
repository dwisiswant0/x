// Package gf is the arithmetic of UOV's two fields, GF(16) and GF(256), ported
// from rust-uov's src/gf.rs and src/gf/solve.rs.
//
// Elements are packed as in the UOV specification: a GF(256) element is a
// byte, and two GF(16) elements share a byte, the first in the low nibble. An
// m-vector, the m coefficients of one term of the public map, is m elements
// packed this way, and every heavy step works on rows of m-vectors.
//
// Elements can be secret: no code here branches on one or uses one as an
// index.
package gf

import (
	"encoding/binary"
	"math/bits"
)

const (
	bits16  = 4 // the size in bits of a GF(16) element
	bits256 = 8 // the size in bits of a GF(256) element

	byteBits = 8  // the size in bits of a byte
	wordLen  = 8  // the size in bytes of a word
	wordBits = 64 // the size in bits of a word
)

// Field holds the kernels that one tier uses for one field. A Field is
// immutable.
type Field struct {
	// Bits is the size of an element in bits: 4 for GF(16), 8 for GF(256).
	Bits int

	// MultiplierLen is the size in bytes of one prepared element.
	MultiplierLen int

	// Batch is the number of elements that Prepare handles at once: the
	// element count it takes is a multiple of Batch.
	Batch int

	// Prepare writes the multiplier of each element of elems, one per byte,
	// to out, MultiplierLen bytes each.
	Prepare func(elems, out []byte)

	// MulAdd computes C += A·B over the field. The rows of B and C hold rowLen
	// bytes each, at least 32: C has len(c)/rowLen rows and B len(b)/rowLen.
	// A[r][k] is the multiplier at byte r*stride + k*MultiplierLen of a, and k
	// runs over the rows of B.
	MulAdd func(a []byte, stride int, b, c []byte, rowLen int)

	// Inverse returns the inverse of the element that every byte of pivots
	// holds, in every element of the word, or 0 for the element 0. Its time
	// must not depend on the element, because the solver's pivots are secret.
	Inverse func(pivots uint64) uint64
}

// Elements returns the number of elements in n packed bytes.
func (f *Field) Elements(n int) int { return n * byteBits / f.Bits }

// Sizes returns the sizes in bytes of the scratch and of the multipliers that
// NewMultipliers needs for n packed bytes.
func (f *Field) Sizes(n int) (int, int) {
	elems := roundUp(f.Elements(n), f.Batch)

	return elems, elems * f.MultiplierLen
}

// Multipliers is a vector of field elements in the form a Field multiplies by.
type Multipliers struct {
	f     *Field
	bytes []byte
}

// NewMultipliers prepares the elements of packed in prepared, using elems as
// scratch for the unpacked elements. Sizes gives the sizes of both. Padding
// elements are zero.
func (f *Field) NewMultipliers(prepared, elems, packed []byte) Multipliers {
	n, size := f.Sizes(len(packed))
	elems = elems[:n]
	Unpack(f.Bits, elems, packed)
	clear(elems[f.Elements(len(packed)):])

	prepared = prepared[:size]
	f.Prepare(elems, prepared)

	return Multipliers{f: f, bytes: prepared}
}

// MulAdd computes C += A·B, where A[r][k] is element first + r*stride + k.
// The rows of B and C hold rowLen bytes, at least 32.
func (m Multipliers) MulAdd(first, stride int, b, c []byte, rowLen int) {
	n := m.f.MultiplierLen
	m.f.MulAdd(m.bytes[first*n:], stride*n, b, c, rowLen)
}

// Unpack writes the elements of packed to elems, one per byte, low nibble
// first for GF(16). elems holds at least len(packed)*8/bits bytes.
func Unpack(bits int, elems, packed []byte) {
	if bits == bits256 {
		copy(elems, packed)

		return
	}

	for i, b := range packed {
		elems[2*i] = b & (1<<bits16 - 1)
		elems[2*i+1] = b >> bits16
	}
}

// Pack writes the elements of elems, one per byte, to packed, low nibble first
// for GF(16).
func Pack(bits int, packed, elems []byte) {
	if bits == bits256 {
		copy(packed, elems)

		return
	}

	for i := range packed {
		packed[i] = elems[2*i] | elems[2*i+1]<<bits16
	}
}

func roundUp(n, m int) int { return (n + m - 1) / m * m }

// The word helpers work on a uint64 that holds 16 GF(16) or 8 GF(256)
// elements, as rust-uov's portable backend does. They take the element size,
// bits, as 4 or 8, and select their constants with bits>>3, so they stay free
// of branches when they don't inline.

//nolint:gochecknoglobals // constant tables, indexed by bits>>3
var (
	// topBits has the top bit of every element.
	topBits = [2]uint64{0x8888_8888_8888_8888, 0x8080_8080_8080_8080}

	// polys has, in every element, the low bits of the field's modulus:
	// x^4 + x + 1 for GF(16) and x^8 + x^4 + x^3 + x + 1 for GF(256).
	polys = [2]uint64{0x3333_3333_3333_3333, 0x1b1b_1b1b_1b1b_1b1b}
)

// mask copies bit i of every element of t to the whole element.
//
//uov:ct
func mask(t uint64, i, bits uint) uint64 {
	top := (t << (bits - 1 - i)) & topBits[bits>>3&1]

	return (top << 1) - (top >> (bits - 1))
}

// nonzero returns the top bit of every element of t that isn't 0.
//
//uov:ct
func nonzero(t uint64, bits uint) uint64 {
	top := topBits[bits>>3&1]

	return (((t &^ top) + ^top) | t) & top
}

// spread copies the only nonzero element of word to all the others. Each
// rotation doubles the copies.
//
//nolint:mnd // the rotations are by half an element or a byte, then by twice the last
//uov:ct
func spread(word uint64, bits uint) uint64 {
	word |= rotl(word, bits%8)
	word |= rotl(word, 8)
	word |= rotl(word, 16)

	return word | rotl(word, 32)
}

// rotl rotates x left by k bits. bits.RotateLeft64 takes a signed count,
// which a caller with an unsigned one would need to convert.
//
//uov:ct
func rotl(x uint64, k uint) uint64 { return bits.RotateLeft64(x, int(k&(wordBits-1))) }

// double multiplies every element of t by x.
//
//uov:ct
func double(t uint64, bits uint) uint64 {
	return ((t &^ topBits[bits>>3&1]) << 1) ^ (mask(t, bits-1, bits) & polys[bits>>3&1])
}

// multiply returns the products of the elements of x and y, element by
// element.
//
//uov:public bits
//uov:ct
func multiply(x, y uint64, bits uint) uint64 {
	var product uint64

	for i := range bits {
		product ^= x & mask(y, i, bits)
		x = double(x, bits)
	}

	return product
}

func load64(b []byte) uint64     { return binary.LittleEndian.Uint64(b) }
func store64(b []byte, v uint64) { binary.LittleEndian.PutUint64(b, v) }
