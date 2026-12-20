package gf

import "crypto/subtle"

// The generic kernels are rust-uov's Portable backend. A multiplier of a is
// the words a, a·x, a·x^2, ... with a in every element, so multiplying a word
// of elements by a takes one AND per bit of the elements and no table.

const (
	multiplierLen16  = bits16 * wordLen
	multiplierLen256 = bits256 * wordLen
)

// Generic16 and Generic256 are the generic kernels of GF(16) and GF(256).
//
//nolint:gochecknoglobals // immutable kernel tables, as the tiers that hold them
var (
	Generic16 = &Field{
		Bits: bits16, MultiplierLen: multiplierLen16, Batch: 1,
		Prepare: prepare16, MulAdd: mulAdd16, Inverse: inverse16,
	}
	Generic256 = &Field{
		Bits: bits256, MultiplierLen: multiplierLen256, Batch: 1,
		Prepare: prepare256, MulAdd: mulAdd256, Inverse: inverse256,
	}
)

func prepare16(elems, out []byte) {
	for i, a := range elems {
		mult := multiplier16(a)
		o := out[i*multiplierLen16 : (i+1)*multiplierLen16]

		for j, w := range mult {
			store64(o[wordLen*j:], w)
		}
	}
}

func prepare256(elems, out []byte) {
	for i, a := range elems {
		mult := multiplier256(a)
		o := out[i*multiplierLen256 : (i+1)*multiplierLen256]

		for j, w := range mult {
			store64(o[wordLen*j:], w)
		}
	}
}

// multiplier16 returns the multiplier of the GF(16) element a.
//
//uov:ct
func multiplier16(a byte) [bits16]uint64 {
	var mult [bits16]uint64

	t := spread(uint64(a), bits16)
	for j := range mult {
		mult[j] = t
		t = double(t, bits16)
	}

	return mult
}

// multiplier256 returns the multiplier of the GF(256) element a.
//
//uov:ct
func multiplier256(a byte) [bits256]uint64 {
	var mult [bits256]uint64

	t := spread(uint64(a), bits256)
	for j := range mult {
		mult[j] = t
		t = double(t, bits256)
	}

	return mult
}

// mul16 multiplies every GF(16) element of x by the element whose multiplier
// is t.
//
//nolint:mnd // the numbers are the bits of an element
//uov:ct
func mul16(t *[bits16]uint64, x uint64) uint64 {
	return t[0]&mask(x, 0, bits16) ^ t[1]&mask(x, 1, bits16) ^ t[2]&mask(x, 2, bits16) ^ t[3]&mask(x, 3, bits16)
}

// mul256 multiplies every GF(256) element of x by the element whose multiplier
// is t.
//
//nolint:mnd // the numbers are the bits of an element
//uov:ct
func mul256(t *[bits256]uint64, x uint64) uint64 {
	return t[0]&mask(x, 0, bits256) ^ t[1]&mask(x, 1, bits256) ^ t[2]&mask(x, 2, bits256) ^
		t[3]&mask(x, 3, bits256) ^ t[4]&mask(x, 4, bits256) ^ t[5]&mask(x, 5, bits256) ^
		t[6]&mask(x, 6, bits256) ^ t[7]&mask(x, 7, bits256)
}

//nolint:varnamelen // a, b and c are the matrices of C += A·B
func mulAdd16(a []byte, stride int, b, c []byte, rowLen int) {
	var mult [bits16]uint64

	for r := range len(c) / rowLen {
		cRow := c[r*rowLen : (r+1)*rowLen]
		aRow := a[r*stride:]

		for k := range len(b) / rowLen {
			for j := range mult {
				mult[j] = load64(aRow[k*multiplierLen16+wordLen*j:])
			}

			mulAddRow16(cRow, b[k*rowLen:(k+1)*rowLen], &mult)
		}
	}
}

//nolint:varnamelen // a, b and c are the matrices of C += A·B
func mulAdd256(a []byte, stride int, b, c []byte, rowLen int) {
	var mult [bits256]uint64

	for r := range len(c) / rowLen {
		cRow := c[r*rowLen : (r+1)*rowLen]
		aRow := a[r*stride:]

		for k := range len(b) / rowLen {
			for j := range mult {
				mult[j] = load64(aRow[k*multiplierLen256+wordLen*j:])
			}

			mulAddRow256(cRow, b[k*rowLen:(k+1)*rowLen], &mult)
		}
	}
}

// mulAddRow16 adds b times the GF(16) element whose multiplier is mult to c,
// a word at a time. The bytes past the last whole word go through mul16 as
// one short little-endian word.
//
//nolint:varnamelen // a, b and c are the matrices of C += A·B
func mulAddRow16(c, b []byte, mult *[bits16]uint64) {
	whole := len(c) &^ (wordLen - 1)
	for i := 0; i < whole; i += wordLen {
		store64(c[i:], load64(c[i:])^mul16(mult, load64(b[i:])))
	}

	if whole < len(c) {
		xorTail(c[whole:], mul16(mult, loadTail(b[whole:len(c)])))
	}
}

// mulAddRow256 is mulAddRow16 for GF(256).
//
//nolint:varnamelen // a, b and c are the matrices of C += A·B
func mulAddRow256(c, b []byte, mult *[bits256]uint64) {
	whole := len(c) &^ (wordLen - 1)
	for i := 0; i < whole; i += wordLen {
		store64(c[i:], load64(c[i:])^mul256(mult, load64(b[i:])))
	}

	if whole < len(c) {
		xorTail(c[whole:], mul256(mult, loadTail(b[whole:len(c)])))
	}
}

// loadTail returns the fewer than 8 bytes of tail as a little-endian word.
func loadTail(tail []byte) uint64 {
	var w [wordLen]byte

	copy(w[:], tail)

	return load64(w[:])
}

// xorTail adds the low len(c) bytes of the little-endian word r to c.
func xorTail(c []byte, r uint64) {
	var w [wordLen]byte

	store64(w[:], r)
	subtle.XORBytes(c, c, w[:len(c)])
}
