//go:build !purego && (amd64 || arm64)

package gf

// The SIMD tiers update C in chunks of columns, as rust-uov's simd.rs does: a
// kernel call updates the same vectors of every row of C.
const (
	maxVectors = 6 // the most vectors that a kernel call updates in each row

	// firstSplit is the size of the first chunk of a row of maxVectors+1
	// vectors. The 3 that follow make a chunk of their own: see [columns].
	firstSplit = 4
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
