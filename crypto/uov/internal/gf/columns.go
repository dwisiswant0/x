//go:build !purego && (amd64 || arm64)

package gf

// The SIMD tiers update C in chunks of columns, as rust-uov's simd.rs does: a
// kernel call updates the same vectors of every row of C.
const (
	maxVectors = 6 // the most vectors that a kernel call updates in each row

	// firstSplit is the size of the first chunk of a row of maxVectors+1
	// vectors. The 3 that follow make a chunk of their own: see [columns].
	firstSplit = 4

	// minRowLen is the shortest row that [Field.MulAdd] takes: one avx2 vector,
	// or two neon vectors, which have no kernel of one.
	minRowLen = 32
)

// columns returns the number of vectors of width bytes that a kernel call
// updates for the chunk of a row of rowLen bytes that starts at pos, and the
// offset from pos of the last of them.
//
// A chunk takes up to maxVectors vectors. Its last vector is the one that ends
// at the end of the row if the row doesn't have room for as many whole
// vectors, so it may overlap the one before it. The rest of the row after a
// chunk must therefore hold two vectors or more: with less, the next chunk's
// last vector would reach back into this chunk and add to its bytes again. A
// row of maxVectors+1 vectors is split in 4 and 3 for this reason, as simd.rs
// does, and the other lengths already leave at least 2.
func columns(rowLen, pos, width int) (int, int) {
	vectors := (rowLen - pos + width - 1) / width

	switch {
	case vectors == maxVectors+1:
		vectors = firstSplit
	case vectors > maxVectors:
		vectors = maxVectors
	}

	return vectors, min(pos+(vectors-1)*width, rowLen-width) - pos
}

// oneChunk returns the number of vectors of width bytes, and the offset of the
// last, of the chunk that a row of rowLen bytes starts with, and whether that
// chunk covers the whole row.
func oneChunk(rowLen, width int) (int, int, bool) {
	vectors, last := columns(rowLen, 0, width)

	return vectors, last, vectors*width >= rowLen
}

// colsKernel is a kernel that updates vectors of the columns that start at c,
// in every row of C, which are rows. It adds the products of the same columns
// of the first inner rows of B, which start at b, with the multipliers in a, as
// MulAdd takes them. The rows of B and C are rowLen bytes apart. The vectors
// are adjacent, except that the last is last bytes from the start, and may
// overlap the one before it. The kernel reads and writes only the bytes of
// those vectors, and checks nothing: the caller makes sure that all of it is in
// bounds.
type colsKernel func(vectors int, a *byte, stride int, b *byte, inner int, c *byte, rows, rowLen, last int)

// checkMulAdd checks the arguments of a MulAdd with multipliers of
// multiplierLen bytes, and returns the number of rows of C and of B. The
// kernels read a up to the last multiplier that the rows use, and the rows of b
// and c as they are laid out, and nothing else.
//
//nolint:varnamelen // a, b and c are the matrices of C += A·B
func checkMulAdd(a []byte, stride int, b, c []byte, rowLen, multiplierLen int) (int, int) {
	if rowLen < minRowLen {
		panic("gf: a row is shorter than 32 bytes")
	}

	rows, inner := len(c)/rowLen, len(b)/rowLen
	if rows == 0 || inner == 0 {
		return 0, 0
	}

	// The division is exact: stride is in range if the multipliers of the last
	// row end inside a, and the product that it replaces could overflow.
	span := inner * multiplierLen
	if len(a) < span || rows > 1 && (stride < 0 || stride > (len(a)-span)/(rows-1)) {
		panic("gf: the multipliers are shorter than the rows use")
	}

	return rows, inner
}

// mulAddChunks calls k for each chunk of the columns of a row of rowLen bytes
// that [columns] picks, with vectors of width bytes. The last vector of a chunk
// can overlap the one before, which is harmless because a kernel reads every
// vector of a row of C before it writes any.
//
// The per-field MulAdd functions call their kernels themselves when the row
// takes one chunk, so that this loop isn't around the call: Go spills every
// value that is live across a call in a loop, and k, a func value, goes through
// an ABI wrapper. Every m-vector fits in one chunk, so only longer rows take
// this path: the rows of S that signing multiplies, and on neon the vinegar
// vectors of UOV-III and UOV-V.
func mulAddChunks(k colsKernel, width int, a *byte, stride int, b []byte, inner int, c []byte, rows, rowLen int) {
	for pos := 0; pos < rowLen; {
		vectors, last := columns(rowLen, pos, width)

		k(vectors, a, stride, &b[pos], inner, &c[pos], rows, rowLen, last)

		pos += vectors * width
	}
}
