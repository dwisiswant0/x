package core

import (
	"encoding/binary"
	"math/bits"
)

const (
	wordBits   = 64
	blockBytes = 16 // bytes in an AES block
)

// words returns the number of 64-bit words of n bits (WORDS, bits.h:7).
func words(n int) int {
	return (n + wordBits - 1) / wordBits
}

// getBit returns bit i of b, counting from the low bit of b[0] (bits.h:27-30).
//
//nolint:mnd // a port of the cited C, whose names and numbers are kept
func getBit(b []byte, i int) uint {
	return uint(b[i/8]>>(i%8)) & 1
}

// log2u32 returns the floor of the base-2 logarithm of x, and 0 for x = 0
// (bits.h:32-43).
func log2u32(x uint32) int {
	return max(bits.Len32(x)-1, 0)
}

// extractBits returns count bits of b, the first at bit offset (bits.h:57-67).
// count is at most 16. Only the offset and count, which are public, pick the
// bytes it reads; the bits themselves may be secret.
//
//nolint:mnd,varnamelen // a port of the cited C, whose names and numbers are kept
func extractBits(b []byte, offset, count int) uint {
	first, last := offset/8, (offset+count-1)/8

	var value uint32

	for i := first; i <= last; i++ {
		value |= uint32(b[i]) << (8 * (i - first))
	}

	return uint(value>>(offset%8)) & (1<<count - 1)
}

// insertWordBits XORs the low count bits of value into limbs at bit offset,
// spilling into the next limb if there is one (bits.h:70-79). It XORs the
// bits in and doesn't set them.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func insertWordBits(limbs []uint64, offset int, value uint, count int) {
	v := uint64(value & (1<<count - 1))
	shift := offset % wordBits

	limbs[offset/wordBits] ^= v << shift

	if shift != 0 && offset/wordBits+1 < len(limbs) {
		limbs[offset/wordBits+1] ^= v >> (wordBits - shift)
	}
}

// bytesToWords loads the low bits of bytes as little-endian words, with the
// bits above bits cleared (bits.h:101-113). out must hold at least words(bits)
// words, and the words above that are left alone.
//
//nolint:mnd // a port of the cited C, whose names and numbers are kept
func bytesToWords(out []uint64, nbits int, b []byte) {
	var padded [8 * 8]byte

	copy(padded[:], b[:(nbits+7)/8])

	for i := range words(nbits) {
		out[i] = binary.LittleEndian.Uint64(padded[8*i:])
	}

	if nbits%wordBits != 0 {
		out[words(nbits)-1] &= 1<<(nbits%wordBits) - 1
	}
}

// reducePoly reduces the polynomial v of degree below 2*deg modulo the
// polynomial x^deg + modulus (vole_common.c:6-16). Every step is a mask, so v
// may be secret. The degree is public. It is unsigned so that the shifts
// can't panic on a negative count.
//
//nolint:mnd,varnamelen // a port of the cited C, whose names and numbers are kept
//faest:public deg
//faest:ct
func reducePoly(v uint32, modulus uint32, deg uint) uint32 {
	for bit := 2 * deg; bit > deg; bit-- {
		mask := -(v >> (bit - 1) & 1)
		v ^= (modulus << (bit - deg - 1)) & mask
	}

	return v
}
