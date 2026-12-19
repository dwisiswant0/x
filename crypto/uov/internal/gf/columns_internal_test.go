//go:build !purego && (amd64 || arm64)

package gf

import "testing"

// TestColumns checks the chunks that the SIMD kernels are called for, with
// the vectors of neon and of avx2, whatever the length of the row. They cover
// it, and stay inside it. A chunk that isn't the last one has whole vectors,
// and every chunk has its last vector at or after its start: a vector that
// reached back into the chunk before would add to its bytes a second time. A
// row of two vectors or more never gets a chunk of one, which neon has no
// kernel for.
func TestColumns(t *testing.T) {
	t.Parallel()

	for _, width := range []int{16, 32} {
		for rowLen := width; rowLen <= 40*width+1; rowLen++ {
			for pos := 0; pos < rowLen; {
				pos = checkChunk(t, rowLen, pos, width)
			}
		}
	}
}

// checkChunk checks the chunk of the row that starts at pos, and returns the
// start of the next.
func checkChunk(t *testing.T, rowLen, pos, width int) int {
	t.Helper()

	vectors, last := columns(rowLen, pos, width)
	next, end := pos+vectors*width, pos+last+width
	fewest := min(2, rowLen/width)

	switch {
	case vectors < fewest || vectors > maxVectors:
		t.Fatalf("width %d, rowLen %d, pos %d: %d vectors", width, rowLen, pos, vectors)
	case last < 0 || last > (vectors-1)*width || end > rowLen:
		t.Fatalf("width %d, rowLen %d, pos %d: the last of %d vectors is at %d", width, rowLen, pos, vectors, last)
	case next < rowLen && last != (vectors-1)*width:
		t.Fatalf("width %d, rowLen %d, pos %d: a chunk before the last has a short vector at %d", width, rowLen, pos, last)
	case next >= rowLen && end != rowLen:
		t.Fatalf("width %d, rowLen %d, pos %d: the last chunk ends at %d", width, rowLen, pos, end)
	}

	return next
}
