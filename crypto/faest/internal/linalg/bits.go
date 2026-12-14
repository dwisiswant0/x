package linalg

// matrixBits is the width of the square bit matrix that transpose64 handles,
// and matrixMask keeps a row or distance index inside it.
const (
	matrixBits = 64
	matrixMask = matrixBits - 1

	// matrixPairs is the number of row pairs that one transposeStage swaps.
	matrixPairs = matrixBits / 2
)

// parity64 returns the XOR of the bits of word. It ports parity64
// (src/faest/bits.h:13-26) with the portable fold, not bits.OnesCount64, which
// on amd64 branches on the CPU's POPCNT flag.
//
//nolint:mnd // Each step folds the upper half of the word onto the lower half.
//faest:ct
func parity64(word uint64) uint64 {
	word ^= word >> 32
	word ^= word >> 16
	word ^= word >> 8
	word ^= word >> 4
	word ^= word >> 2
	word ^= word >> 1

	return word & 1
}

// transposeStage is one pass of transpose64 (src/faest/bits.h:120-136): for
// every pair of rows k and k+dist with bit dist of k clear, it swaps the
// columns that mask selects in row k, shifted down by dist, with the same
// columns of row k+dist. dist is a power of two below 64. The C loop steps k
// over the rows with bit dist clear; this one counts the 32 pairs and inserts
// the zero bit into the pair number, so its bound is the constant 32. The
// index masks keep both rows inside the array without a bounds check.
//
//faest:ct
func transposeStage(block *[matrixBits]uint64, dist uint, mask uint64) {
	for pair := range uint(matrixPairs) {
		low := pair & (dist - 1)
		row := (pair-low)<<1 | low
		swap := ((block[row&matrixMask] >> (dist & matrixMask)) ^ block[(row+dist)&matrixMask]) & mask
		block[row&matrixMask] ^= swap << (dist & matrixMask)
		block[(row+dist)&matrixMask] ^= swap
	}
}

// transpose64 transposes block as a 64 by 64 bit matrix in place: bit c of
// block[r] moves to bit r of block[c]. It ports transpose64
// (src/faest/bits.h:120-136), which makes one pass for each distance 32, 16, 8,
// 4, 2 and 1.
//
//nolint:mnd // The distances and masks are the definition of the transpose.
//faest:ct
func transpose64(block *[matrixBits]uint64) {
	transposeStage(block, 32, 0x00000000ffffffff)
	transposeStage(block, 16, 0x0000ffff0000ffff)
	transposeStage(block, 8, 0x00ff00ff00ff00ff)
	transposeStage(block, 4, 0x0f0f0f0f0f0f0f0f)
	transposeStage(block, 2, 0x3333333333333333)
	transposeStage(block, 1, 0x5555555555555555)
}

// buildGroup fills table with the 16 XOR combinations of the four words cols:
// table[i] is the XOR of cols[b] over the bits b set in i. It is the
// table-building loop of m4r_product (src/faest/fast/linalg_generic.h:70-81),
// unrolled: entry i is entry i without its lowest set bit, XOR the word of that
// bit. The words are secret and no loop or index depends on them.
//
//faest:ct
func buildGroup(table *[16]uint64, cols *[4]uint64) {
	table[0] = 0
	table[1] = cols[0]
	table[2] = cols[1]
	table[3] = table[2] ^ cols[0]
	table[4] = cols[2]
	table[5] = table[4] ^ cols[0]
	table[6] = table[4] ^ cols[1]
	table[7] = table[6] ^ cols[0]
	table[8] = cols[3]
	table[9] = table[8] ^ cols[0]
	table[10] = table[8] ^ cols[1]
	table[11] = table[10] ^ cols[0]
	table[12] = table[8] ^ cols[2]
	table[13] = table[12] ^ cols[0]
	table[14] = table[12] ^ cols[1]
	table[15] = table[14] ^ cols[0]
}
