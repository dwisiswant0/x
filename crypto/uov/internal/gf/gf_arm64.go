//go:build !purego

package gf

// The neon tier is rust-uov's neon backend: kernels on Advanced SIMD, which
// every arm64 CPU has, including the 8-bit form of PMULL. Only its 64-bit form
// needs the cryptographic extension, and the generator refuses it.

const (
	vectorLen  = 16 // the size in bytes of a vector register
	minRowLen  = 2 * vectorLen
	maxVectors = 6 // the most vectors that one call of a kernel updates in each row

	// splitVectors is the number of vectors left that goes in two calls, of
	// firstSplit and the rest, because a call of one would overlap the previous.
	splitVectors = maxVectors + 1
	firstSplit   = 4

	multiplierLen16Neon  = 16 // a table of the products of a and the 16 elements
	multiplierLen256Neon = 1  // the element
)

// nibbles holds the elements 0 to 15, one in each nibble of a word.
const nibbles = 0xfedc_ba98_7654_3210

const halfWord = wordBits / 2 // the size in bits of the 8 nibbles that widen takes

// neon16 and neon256 are the neon kernels of GF(16) and GF(256).
//
//nolint:gochecknoglobals // immutable kernel tables, as the tiers that hold them
var (
	neon16 = &Field{
		Bits: bits16, MultiplierLen: multiplierLen16Neon, Batch: 1, Prepare: prepareNEON16, MulAdd: mulAddNEON16,
	}
	neon256 = &Field{
		Bits: bits256, MultiplierLen: multiplierLen256Neon, Batch: 1, Prepare: prepareNEON256, MulAdd: mulAddNEON256,
	}
)

// A kernel adds the products of the multipliers of a and the rows of b to the
// rows of c, for the vectors of each row that start at b and c. The
// multipliers of row r of the block are at a + r*stride, and the rows of b and
// c are rowLen bytes apart. The kernel updates a fixed number of vectors of 16
// bytes in each row, the last at lastOff from the first and the others
// adjacent, so the last can overlap the one before. It reads inner rows of b
// and updates the first rows of c, as many as its rows argument says. The
// caller makes sure that all of it is in bounds.
type kernel func(a *byte, stride int, b *byte, rowLen, inner int, c *byte, rows, lastOff int)

// kernels16 and kernels256 are the kernels of each field, by the number of
// vectors that they update in each row. A row of at least minRowLen bytes
// never needs fewer than 2.
//
//nolint:gochecknoglobals // read-only tables
var (
	kernels16  = [maxVectors + 1]kernel{2: mulAdd16x2, 3: mulAdd16x3, 4: mulAdd16x4, 5: mulAdd16x5, 6: mulAdd16x6}
	kernels256 = [maxVectors + 1]kernel{2: mulAdd256x2, 3: mulAdd256x3, 4: mulAdd256x4, 5: mulAdd256x5, 6: mulAdd256x6}
)

// prepareNEON16 writes, for each element of elems, the table of its products
// with 0 to 15, one in each byte.
func prepareNEON16(elems, out []byte) {
	for i, a := range elems {
		lo, hi := table16(a)

		store64(out[i*multiplierLen16Neon:], lo)
		store64(out[i*multiplierLen16Neon+wordLen:], hi)
	}
}

// prepareNEON256 copies the elements: the multiplier of a GF(256) element is
// the element.
func prepareNEON256(elems, out []byte) { copy(out, elems) }

// table16 returns the products of the GF(16) element a and the elements 0 to
// 15 as 16 bytes, in two little-endian words.
//
//uov:ct
func table16(a byte) (uint64, uint64) {
	products := multiply(nibbles, spread(uint64(a), bits16), bits16)

	return widen(products), widen(products >> halfWord)
}

// widen moves each of the 8 low nibbles of x to its own byte.
//
//nolint:mnd // the masks and shifts of a perfect shuffle
//uov:ct
func widen(x uint64) uint64 {
	x &= 0xffff_ffff
	x = (x | x<<16) & 0x0000_ffff_0000_ffff
	x = (x | x<<8) & 0x00ff_00ff_00ff_00ff

	return (x | x<<4) & 0x0f0f_0f0f_0f0f_0f0f
}

func mulAddNEON16(a []byte, stride int, b, c []byte, rowLen int) {
	mulAddNEON(&kernels16, multiplierLen16Neon, a, stride, b, c, rowLen)
}

func mulAddNEON256(a []byte, stride int, b, c []byte, rowLen int) {
	mulAddNEON(&kernels256, multiplierLen256Neon, a, stride, b, c, rowLen)
}

// mulAddNEON computes C += A·B in chunks of columns, as rust-uov's
// simd.rs does: each call of a kernel updates the same vectors of every row of
// c. The last vector of a chunk can overlap the one before, which is
// harmless within a call, because the kernel reads every vector of a row of c
// before it writes any, so no chunk overlaps another.
//
//nolint:varnamelen // a, b and c are the matrices of C += A·B
func mulAddNEON(kernels *[maxVectors + 1]kernel, multiplierLen int, a []byte, stride int, b, c []byte, rowLen int) {
	if rowLen < minRowLen {
		panic("gf: rows of fewer than 32 bytes")
	}

	inner, rows := len(b)/rowLen, len(c)/rowLen
	if inner == 0 || rows == 0 {
		return
	}

	// The kernels read the multipliers of row r at r*stride, inner of them, and
	// trust that they are all in a. A stride that makes the product overflow is
	// too long for a anyway.
	if stride < 0 || rows > 1 && stride > len(a)/(rows-1) || len(a) < (rows-1)*stride+inner*multiplierLen {
		panic("gf: the multipliers are too short")
	}

	for pos := 0; pos < rowLen; {
		// The last two vectors of a row can overlap, so they go in the same
		// call: 7 vectors left are 4 and 3, and not 6 and 1.
		vectors := (rowLen - pos + vectorLen - 1) / vectorLen
		if vectors == splitVectors {
			vectors = firstSplit
		}

		vectors = min(vectors, maxVectors)
		last := min(pos+(vectors-1)*vectorLen, rowLen-vectorLen)

		kernels[vectors](&a[0], stride, &b[pos], rowLen, inner, &c[pos], rows, last-pos)

		pos += vectors * vectorLen
	}
}

// The kernels below are generated by _asm/arm64 into gf_arm64.s. Each updates
// the number of vectors in its name, and reads and writes nothing else.

//go:noescape
//uov:ct
func mulAdd16x2(a *byte, stride int, b *byte, rowLen, inner int, c *byte, rows, lastOff int)

//go:noescape
//uov:ct
func mulAdd16x3(a *byte, stride int, b *byte, rowLen, inner int, c *byte, rows, lastOff int)

//go:noescape
//uov:ct
func mulAdd16x4(a *byte, stride int, b *byte, rowLen, inner int, c *byte, rows, lastOff int)

//go:noescape
//uov:ct
func mulAdd16x5(a *byte, stride int, b *byte, rowLen, inner int, c *byte, rows, lastOff int)

//go:noescape
//uov:ct
func mulAdd16x6(a *byte, stride int, b *byte, rowLen, inner int, c *byte, rows, lastOff int)

//go:noescape
//uov:ct
func mulAdd256x2(a *byte, stride int, b *byte, rowLen, inner int, c *byte, rows, lastOff int)

//go:noescape
//uov:ct
func mulAdd256x3(a *byte, stride int, b *byte, rowLen, inner int, c *byte, rows, lastOff int)

//go:noescape
//uov:ct
func mulAdd256x4(a *byte, stride int, b *byte, rowLen, inner int, c *byte, rows, lastOff int)

//go:noescape
//uov:ct
func mulAdd256x5(a *byte, stride int, b *byte, rowLen, inner int, c *byte, rows, lastOff int)

//go:noescape
//uov:ct
func mulAdd256x6(a *byte, stride int, b *byte, rowLen, inner int, c *byte, rows, lastOff int)
