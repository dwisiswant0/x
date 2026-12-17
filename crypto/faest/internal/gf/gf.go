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

// The low-order terms of the field polynomials, without the x^bits term. The
// polynomials are those of src/faest/gf.h:58-74:
//
//	128, 192: x^7 + x^2 + x + 1
//	256:      x^10 + x^5 + x^2 + 1
//	384:      x^12 + x^3 + x^2 + 1
//	576:      x^13 + x^4 + x^3 + 1
//	768:      x^19 + x^17 + x^4 + 1
const (
	poly128 = 1<<7 | 1<<2 | 1<<1 | 1
	poly256 = 1<<10 | 1<<5 | 1<<2 | 1
	poly384 = 1<<12 | 1<<3 | 1<<2 | 1
	poly576 = 1<<13 | 1<<4 | 1<<3 | 1
	poly768 = 1<<19 | 1<<17 | 1<<4 | 1
)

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

// mulPoly2 sets out to the carry-less product of the 2-limb polynomials lhs
// and rhs. It ports gf_mul_poly (src/faest/gf.h:76-93), which is schoolbook
// multiplication over limbs. The loop runs over the limbs of rhs and those of
// lhs are unrolled: the compiler puts the exit test of a loop nest at the
// top, and ctcheck rejects that forward branch. XOR commutes, so the product
// is the same.
//
//faest:ct
func mulPoly2(out *[4]uint64, lhs, rhs *[2]uint64) {
	*out = [4]uint64{}

	for col := range 2 {
		low, high := clmul64(lhs[0], rhs[col])
		out[col] ^= low
		out[col+1] ^= high
		low, high = clmul64(lhs[1], rhs[col])
		out[col+1] ^= low
		out[col+2] ^= high
	}
}

// mulPoly3 sets out to the carry-less product of the 3-limb polynomials lhs
// and rhs, as mulPoly2 does.
//
//faest:ct
func mulPoly3(out *[6]uint64, lhs, rhs *[3]uint64) {
	*out = [6]uint64{}

	for col := range 3 {
		low, high := clmul64(lhs[0], rhs[col])
		out[col] ^= low
		out[col+1] ^= high
		low, high = clmul64(lhs[1], rhs[col])
		out[col+1] ^= low
		out[col+2] ^= high
		low, high = clmul64(lhs[2], rhs[col])
		out[col+2] ^= low
		out[col+3] ^= high
	}
}

// mulPoly4 sets out to the carry-less product of the 4-limb polynomials lhs
// and rhs, as mulPoly2 does.
//
//faest:ct
func mulPoly4(out *[8]uint64, lhs, rhs *[4]uint64) {
	*out = [8]uint64{}

	for col := range 4 {
		low, high := clmul64(lhs[0], rhs[col])
		out[col] ^= low
		out[col+1] ^= high
		low, high = clmul64(lhs[1], rhs[col])
		out[col+1] ^= low
		out[col+2] ^= high
		low, high = clmul64(lhs[2], rhs[col])
		out[col+2] ^= low
		out[col+3] ^= high
		low, high = clmul64(lhs[3], rhs[col])
		out[col+3] ^= low
		out[col+4] ^= high
	}
}

// mulPoly2x6 sets out to the carry-less product of the 2-limb polynomial lhs
// and the 6-limb polynomial rhs, as mulPoly2 does for equal sizes.
//
//faest:ct
func mulPoly2x6(out *[8]uint64, lhs *[2]uint64, rhs *[6]uint64) {
	*out = [8]uint64{}

	for col := range 6 {
		low, high := clmul64(lhs[0], rhs[col])
		out[col] ^= low
		out[col+1] ^= high
		low, high = clmul64(lhs[1], rhs[col])
		out[col+1] ^= low
		out[col+2] ^= high
	}
}

// mulPoly3x9 sets out to the carry-less product of the 3-limb polynomial lhs
// and the 9-limb polynomial rhs, as mulPoly3 does for equal sizes.
//
//faest:ct
func mulPoly3x9(out *[12]uint64, lhs *[3]uint64, rhs *[9]uint64) {
	*out = [12]uint64{}

	for col := range 9 {
		low, high := clmul64(lhs[0], rhs[col])
		out[col] ^= low
		out[col+1] ^= high
		low, high = clmul64(lhs[1], rhs[col])
		out[col+1] ^= low
		out[col+2] ^= high
		low, high = clmul64(lhs[2], rhs[col])
		out[col+2] ^= low
		out[col+3] ^= high
	}
}

// mulPoly4x12 sets out to the carry-less product of the 4-limb polynomial lhs
// and the 12-limb polynomial rhs, as mulPoly4 does for equal sizes.
//
//faest:ct
func mulPoly4x12(out *[16]uint64, lhs *[4]uint64, rhs *[12]uint64) {
	*out = [16]uint64{}

	for col := range 12 {
		low, high := clmul64(lhs[0], rhs[col])
		out[col] ^= low
		out[col+1] ^= high
		low, high = clmul64(lhs[1], rhs[col])
		out[col+1] ^= low
		out[col+2] ^= high
		low, high = clmul64(lhs[2], rhs[col])
		out[col+2] ^= low
		out[col+3] ^= high
		low, high = clmul64(lhs[3], rhs[col])
		out[col+3] ^= low
		out[col+4] ^= high
	}
}

// reduce128 folds the top 2 limbs of prod into the low 2, modulo x^128 plus
// poly128. It works from the highest limb down so that the carry of one
// step is folded by a later one, and ports gf_reduce_limbs
// (src/faest/gf.h:95-109). The result is in prod[:2].
//
//faest:ct
func reduce128(prod *[4]uint64) {
	const n, m = 2, 2

	for i := n + m - 1; i >= n; i-- {
		low, high := clmul64(prod[i], poly128)
		prod[i-n] ^= low
		prod[i-n+1] ^= high
	}
}

// reduce192 folds the top 3 limbs of prod into the low 3, modulo x^192 plus
// poly128. It works from the highest limb down so that the carry of one
// step is folded by a later one, and ports gf_reduce_limbs
// (src/faest/gf.h:95-109). The result is in prod[:3].
//
//faest:ct
func reduce192(prod *[6]uint64) {
	const n, m = 3, 3

	for i := n + m - 1; i >= n; i-- {
		low, high := clmul64(prod[i], poly128)
		prod[i-n] ^= low
		prod[i-n+1] ^= high
	}
}

// reduce256 folds the top 4 limbs of prod into the low 4, modulo x^256 plus
// poly256. It works from the highest limb down so that the carry of one
// step is folded by a later one, and ports gf_reduce_limbs
// (src/faest/gf.h:95-109). The result is in prod[:4].
//
//faest:ct
func reduce256(prod *[8]uint64) {
	const n, m = 4, 4

	for i := n + m - 1; i >= n; i-- {
		low, high := clmul64(prod[i], poly256)
		prod[i-n] ^= low
		prod[i-n+1] ^= high
	}
}

// reduce384 folds the top 2 limbs of prod into the low 6, modulo x^384 plus
// poly384. It works from the highest limb down so that the carry of one
// step is folded by a later one, and ports gf_reduce_limbs
// (src/faest/gf.h:95-109). The result is in prod[:6].
//
//faest:ct
func reduce384(prod *[8]uint64) {
	const n, m = 6, 2

	for i := n + m - 1; i >= n; i-- {
		low, high := clmul64(prod[i], poly384)
		prod[i-n] ^= low
		prod[i-n+1] ^= high
	}
}

// reduce576 folds the top 3 limbs of prod into the low 9, modulo x^576 plus
// poly576. It works from the highest limb down so that the carry of one
// step is folded by a later one, and ports gf_reduce_limbs
// (src/faest/gf.h:95-109). The result is in prod[:9].
//
//faest:ct
func reduce576(prod *[12]uint64) {
	const n, m = 9, 3

	for i := n + m - 1; i >= n; i-- {
		low, high := clmul64(prod[i], poly576)
		prod[i-n] ^= low
		prod[i-n+1] ^= high
	}
}

// reduce768 folds the top 4 limbs of prod into the low 12, modulo x^768 plus
// poly768. It works from the highest limb down so that the carry of one
// step is folded by a later one, and ports gf_reduce_limbs
// (src/faest/gf.h:95-109). The result is in prod[:12].
//
//faest:ct
func reduce768(prod *[16]uint64) {
	const n, m = 12, 4

	for i := n + m - 1; i >= n; i-- {
		low, high := clmul64(prod[i], poly768)
		prod[i-n] ^= low
		prod[i-n+1] ^= high
	}
}

// Mul returns lhs*rhs in GF(2^lambda) for lambda 128, 192 or 256, and panics
// for any other lambda. The limbs above lambda/64 of lhs and rhs are ignored
// and those of the result are zero. It ports fe_mul (src/faest/gf.h:150-164).
//
//nolint:mnd // The field sizes are the definition of the supported set.
func Mul(lambda int, lhs, rhs Elem) Elem {
	var res Elem

	switch lambda {
	case 128:
		var prod [4]uint64

		mulPoly2(&prod, (*[2]uint64)(lhs[:2]), (*[2]uint64)(rhs[:2]))
		reduce128(&prod)
		copy(res[:], prod[:2])
	case 192:
		var prod [6]uint64

		mulPoly3(&prod, (*[3]uint64)(lhs[:3]), (*[3]uint64)(rhs[:3]))
		reduce192(&prod)
		copy(res[:], prod[:3])
	case 256:
		var prod [8]uint64

		mulPoly4(&prod, (*[4]uint64)(lhs[:4]), (*[4]uint64)(rhs[:4]))
		reduce256(&prod)
		copy(res[:], prod[:4])
	default:
		panic("gf: unsupported field size")
	}

	return res
}

// evenBits gathers the bits of word at even positions into the low 32 bits:
// bit 2i of word becomes bit i of the result, and the bits at odd positions
// are dropped. It ports even_bits64 (src/faest/bits.h:109).
//
//nolint:mnd // The masks and shifts of the bit gather are the algorithm.
//faest:ct
func evenBits(word uint64) uint64 {
	word &= 0x5555555555555555
	word = (word | word>>1) & 0x3333333333333333
	word = (word | word>>2) & 0x0f0f0f0f0f0f0f0f
	word = (word | word>>4) & 0x00ff00ff00ff00ff
	word = (word | word>>8) & 0x0000ffff0000ffff

	return (word | word>>16) & math.MaxUint32
}

// sqrtX returns the square root of x in GF(2^lambda), which is
// x^(2^(lambda-1)), for lambda 128, 192 or 256, and panics for any other
// lambda. It is the QS_SQRTZ row of qs_constants.h, kept as literals so that
// gf doesn't depend on the tables in package params; TestSqrtX pins them to
// that row.
//
//nolint:mnd // The field sizes are the definition of the supported set.
func sqrtX(lambda int) Elem {
	switch lambda {
	case 128:
		return Elem{0x6db6db6db6db6da4, 0x2492492492492492}
	case 192:
		return Elem{0xdb6db6db6db6db27, 0x24924924b6db6db6, 0x9249249249249249}
	case 256:
		return Elem{0x0000000000000313, 0x4000000000000000, 0, 0xc000000000000000}
	default:
		panic("gf: unsupported field size")
	}
}

// Sqrt returns the square root of elem in GF(2^lambda), for lambda 128, 192
// or 256. Squaring maps x^i to x^(2i) and is linear, so the root of
// sum(a_i x^i) is sum(a_(2i) x^i) + sqrt(x) * sum(a_(2i+1) x^i). Sqrt packs
// the even and the odd coefficients into one half-width element each and
// does that sum with one Mul. The limbs above lambda/64 of elem are ignored
// and those of the result are zero. It ports fe_sqrt_bytes
// (src/faest/fast/qs.h:495-510).
func Sqrt(lambda int, elem Elem) Elem {
	var even, odd Elem

	for i := range limbs(lambda) {
		shift := uint(i&1) * halfBits // Two limbs fill one packed limb.
		even[i/2] |= evenBits(elem[i]) << shift
		odd[i/2] |= evenBits(elem[i]>>1) << shift
	}

	res := Mul(lambda, odd, sqrtX(lambda))
	for i := range res {
		res[i] ^= even[i]
	}

	return res
}
