// Package gf is the GF(2^n) arithmetic FAEST needs: field multiplication in
// GF(2^128), GF(2^192) and GF(2^256), and the leaf hash, which multiplies in
// GF(2^384), GF(2^576) and GF(2^768).
//
// It ports src/faest/gf.h and the soft leaf_hash (src/faest/soft.c:139-153)
// from libfaest. Elements are bit strings: bit i of the byte string, counting
// from the least significant bit of byte 0, is the coefficient of x^i.
// Multiplication has no secret-dependent branches or table lookups; see
// bmul32 for the one hardware assumption.
package gf

import (
	"encoding/binary"
	"math"
)

const (
	// bytesPerLimb is the size of a limb in bytes.
	bytesPerLimb = 8

	// halfBits is the width of the halves clmul64 splits its operands into.
	halfBits = 32
)

// Elem is a field element in little-endian 64-bit limbs. A field of 64*n bits
// uses the first n limbs; the others are zero.
type Elem [4]uint64

// limbs returns the number of limbs of GF(2^lambda). It panics for any lambda
// other than 128, 192 and 256.
//
//nolint:mnd // The field sizes are the definition of the supported set.
func limbs(lambda int) int {
	switch lambda {
	case 128, 192, 256:
		return lambda / 64
	default:
		panic("gf: unsupported field size")
	}
}

// loadLimbs fills dst with little-endian limbs from src. It panics if src is
// shorter than 8*len(dst) bytes.
func loadLimbs(dst []uint64, src []byte) {
	for i := range dst {
		dst[i] = binary.LittleEndian.Uint64(src[bytesPerLimb*i:])
	}
}

// Load decodes the first lambda/8 bytes of b as a little-endian element. It
// panics if b is shorter or lambda is unsupported. It ports fe_load
// (src/faest/gf.h:172-182).
func Load(lambda int, b []byte) Elem {
	var elem Elem

	loadLimbs(elem[:limbs(lambda)], b)

	return elem
}

// Put writes e to the first lambda/8 bytes of b, little-endian. It panics if b
// is shorter or lambda is unsupported. It ports fe_store
// (src/faest/gf.h:184-192).
func (e Elem) Put(lambda int, b []byte) {
	for i := range limbs(lambda) {
		binary.LittleEndian.PutUint64(b[bytesPerLimb*i:], e[i])
	}
}

// modulus returns the low-order terms of the field polynomial of GF(2^bits),
// without the x^bits term. The polynomials are those of gf.h:58-74:
//
//	128, 192: x^7 + x^2 + x + 1
//	256:      x^10 + x^5 + x^2 + 1
//	384:      x^12 + x^3 + x^2 + 1
//	576:      x^13 + x^4 + x^3 + 1
//	768:      x^19 + x^17 + x^4 + 1
//
// bits is public, so the switch does not leak a secret.
//
//nolint:mnd // The field sizes and polynomial exponents are the definition.
func modulus(bits int) uint64 {
	switch bits {
	case 128, 192:
		return 1<<7 | 1<<2 | 1<<1 | 1
	case 256:
		return 1<<10 | 1<<5 | 1<<2 | 1
	case 384:
		return 1<<12 | 1<<3 | 1<<2 | 1
	case 576:
		return 1<<13 | 1<<4 | 1<<3 | 1
	default:
		return 1<<19 | 1<<17 | 1<<4 | 1
	}
}

// clmul64 returns the 128-bit carry-less product of x and y as (lo, hi). It
// ports gf_clmul64_soft (src/faest/gf.h:45-55): one Karatsuba step over three
// bmul32 calls. Each compiles to a direct static call to the selected variant.
//
//faest:ct
func clmul64(x, y uint64) (uint64, uint64) {
	x0, x1 := uint32(x&math.MaxUint32), uint32(x>>halfBits)
	y0, y1 := uint32(y&math.MaxUint32), uint32(y>>halfBits)
	a := bmul32(x0, y0)
	b := bmul32(x1, y1)
	c := bmul32(x0^x1, y0^y1) ^ a ^ b

	return a ^ c<<halfBits, b ^ c>>halfBits
}

// mulPoly sets out to the carry-less product of a and b, so len(out) must be
// len(a)+len(b). It ports gf_mul_poly (src/faest/gf.h:76-93), which is
// schoolbook multiplication over limbs.
func mulPoly(out, a, b []uint64) {
	clear(out)

	for i, ai := range a {
		for j, bj := range b {
			lo, hi := clmul64(ai, bj)
			out[i+j] ^= lo
			out[i+j+1] ^= hi
		}
	}
}

// reduce folds the top m limbs of p into the low n limbs modulo x^(64n) plus
// poly, working from the highest limb down so that the carry of one step is
// folded by a later one. It needs m <= n and ports gf_reduce_limbs
// (src/faest/gf.h:95-109); the result is in p[:n].
func reduce(p []uint64, n, m int, poly uint64) {
	for i := n + m - 1; i >= n; i-- {
		lo, hi := clmul64(p[i], poly)
		p[i-n] ^= lo
		p[i-n+1] ^= hi
	}
}

// Mul returns a*b in GF(2^lambda) for lambda 128, 192 or 256, and panics for
// any other lambda. The limbs above lambda/64 of a and b are ignored and those
// of the result are zero. It ports fe_mul (src/faest/gf.h:150-164).
func Mul(lambda int, a, b Elem) Elem {
	size := limbs(lambda)

	var prod [8]uint64

	mulPoly(prod[:2*size], a[:size], b[:size])
	reduce(prod[:2*size], size, size, modulus(lambda))

	var res Elem

	copy(res[:size], prod[:size])

	return res
}

// Sqrt returns the square root of elem in GF(2^lambda), which is
// elem^(2^(lambda-1)). Squaring is a bijection of order lambda, so lambda-1
// squarings invert it. The loop count depends only on the public lambda.
func Sqrt(lambda int, elem Elem) Elem {
	limbs(lambda) // The loop runs zero times for lambda <= 1, so Mul would not catch it.

	for range lambda - 1 {
		elem = Mul(lambda, elem, elem)
	}

	return elem
}
