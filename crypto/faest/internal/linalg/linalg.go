// Package linalg is the GF(2) linear algebra of FAEST: a matrix times a
// vector, and the two products of the VOLE columns with the constant matrices
// of a parameter set, lift and gate labels.
//
// It ports libfaest's mul_vec (src/faest/bits.h:70-83) and the generic
// Method-of-Four-Russians products (src/faest/fast/linalg_generic.h). Every
// matrix here is a constant table of a parameter set, so its bits are public and
// may pick table entries and loop bounds. The vectors and columns are secret on
// the signing side: they are only ever XORed, ANDed and moved, never used as an
// index, a shift count or a branch condition.
package linalg

import (
	"encoding/binary"

	"go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config
)

const (
	wordBits  = 64
	wordBytes = wordBits / 8

	// groupBits is the number of matrix columns that one m4r table covers, and
	// groupSize is that table's number of entries (M4R_GROUPS in
	// linalg_generic.h:5).
	groupBits = 4
	groupSize = 1 << groupBits

	// groupsPerWord is the number of 4-bit groups in a matrix word.
	groupsPerWord = wordBits / groupBits

	// labelWords is the number of 64-bit words in a gate label, which is 32
	// bytes wide whatever lambda is.
	labelWords = 32 / wordBytes
)

// words returns the number of 64-bit words of n bits (WORDS, bits.h:7).
func words(n int) int {
	return (n + wordBits - 1) / wordBits
}

// groups returns the number of 4-bit groups of n matrix columns.
func groups(n int) int {
	return (n + groupBits - 1) / groupBits
}

// MulVec sets out to the product of the matrix with the vector vec over GF(2).
// The matrix has nrows rows and ncols columns, stored row by row in
// words(ncols) little-endian words each, with bit c of a row at bit c%64 of word
// c/64. The vector has words(ncols) words and out has words(nrows); bit i of
// out is the parity of row i ANDed with vec. MulVec does not mask vec, so the
// bits of the matrix above ncols must be zero, as they are in the tables of a
// parameter set. It panics if a slice is too short. MulVec ports mul_vec
// (src/faest/bits.h:70-83).
//
// The matrix is public and vec is secret. The only operations on vec are AND
// and XOR, so the running time does not depend on its value.
func MulVec(out []uint64, nrows, ncols int, matrix, vec []uint64) {
	rowWords := words(ncols)

	if nrows < 0 || ncols < 0 || len(out) < words(nrows) || len(matrix) < nrows*rowWords || len(vec) < rowWords {
		panic("linalg: matrix-vector size mismatch")
	}

	clear(out[:words(nrows)])

	for row := range nrows {
		var acc uint64

		for col, word := range matrix[row*rowWords : (row+1)*rowWords] {
			acc ^= word & vec[col]
		}

		out[row/wordBits] |= parity64(acc) << (row % wordBits)
	}
}

// liftChunks returns the number of 64-bit words of one column that Lift
// reads, which cover the ell bits of a lifted row.
func liftChunks(set *params.Params) int {
	return words(set.Ell)
}

// tablesSize returns the bytes of the m4r tables for ncols columns: one
// 16-entry table of words per group.
func tablesSize(ncols int) int {
	return groups(ncols) * groupSize * wordBytes
}

// ScratchSize returns the size in bytes of the scratch that Lift and GateLabels
// need for the parameter set. Lift uses all of it and GateLabels the start, but
// both take a buffer of this size. They leave XORs of secret columns in it, so a
// signer should wipe it.
func ScratchSize(set *params.Params) int {
	return tablesSize(set.DeltaBits) + set.DeltaBits*liftChunks(set)*wordBytes
}

// m4rProduct computes the product of a public nrows by ncols matrix with the
// secret columns, one 64-bit chunk of the columns at a time, with the Method of
// the Four Russians: for every chunk it tabulates, for each group of four
// columns, the 16 XORs of their words, and then adds up, for each row, the
// table entry that the row's 4 bits of the group select. For every row and
// chunk it computes
//
//	out[row*outStride+chunk] = XOR over the columns c with bit c of the row set
//	                           of word chunk of column c
//
// where column c is at columns[c*stride:], word chunk of it is the
// little-endian word at byte 8*chunk, and the words of out are little-endian
// too. matrix holds words(ncols) words per row, and its bits above ncols must be
// zero. tables is scratch of tablesSize(ncols) bytes. The C source is
// m4r_product (src/faest/fast/linalg_generic.h:32-83), without its precomputed
// offsets: the entries come from the matrix on the fly (m4r_entry,
// linalg_generic.h:32-35).
//
// The matrix is public ("The matrices are public, so their bits can index
// tables", linalg_generic.h:1), so the table entry a row selects is a public
// index. The columns are secret and only reach the tables through XOR. The
// caller must have checked every length.
func m4rProduct(
	matrix []uint64, nrows, ncols int, columns []byte, stride, nchunks int, out []byte, outStride int, tables []byte,
) {
	groupCount := groups(ncols)
	rowWords := words(ncols)

	for chunk := range nchunks {
		for group := range groupCount {
			var cols [groupBits]uint64

			for idx := range cols {
				if col := groupBits*group + idx; col < ncols {
					cols[idx] = binary.LittleEndian.Uint64(columns[col*stride+wordBytes*chunk:])
				}
			}

			var table [groupSize]uint64

			buildGroup(&table, &cols)

			for idx, entry := range table {
				binary.LittleEndian.PutUint64(tables[wordBytes*(groupSize*group+idx):], entry)
			}
		}

		for row := range nrows {
			rowBits := matrix[row*rowWords : (row+1)*rowWords]

			var acc uint64

			for group := range groupCount {
				word := rowBits[group/groupsPerWord] >> (groupBits * (group % groupsPerWord))
				nibble := int(word & (groupSize - 1))
				acc ^= binary.LittleEndian.Uint64(tables[wordBytes*(groupSize*group+nibble):])
			}

			binary.LittleEndian.PutUint64(out[wordBytes*(row*outStride+chunk):], acc)
		}
	}
}

// Lift computes the lifted rows of the VOLE columns. The columns are
// set.DeltaBits columns, each at columns[c*stride:], with at least
// 8*ceil(set.Ell/64) readable bytes. Let w be the set.DeltaBits by
// set.DeltaBits matrix of the CRT table, w_crt, of the set. Row r of rows, for
// r < set.Ell, is set.LambdaBytes bytes, in which bit b, for b < set.DeltaBits,
// is bit r of the XOR of the columns c with bit c of row b of w set, and the
// bits from set.DeltaBits up are zero. In other words, rows is the transpose of
// the product of w with the columns. It panics if columns, rows or scratch is
// too short, or if stride is below 8*ceil(set.Ell/64); scratch needs
// ScratchSize(set) bytes, and its content on entry is ignored.
//
// It replaces the soft lift_rows (src/faest/soft.c:408-432) and fast_lift
// (src/faest/fast/linalg_generic.h:85-135): the product is m4rProduct with
// on-the-fly entries, and the transpose is done 64 by 64 bits at a time.
func Lift(set *params.Params, columns []byte, stride int, rows, scratch []byte) {
	delta, lambdaBytes, nchunks := set.DeltaBits, set.LambdaBytes, liftChunks(set)

	if stride < wordBytes*nchunks || len(columns) < (delta-1)*stride+wordBytes*nchunks ||
		len(rows) < set.Ell*lambdaBytes || len(scratch) < ScratchSize(set) {
		panic("linalg: lift size mismatch")
	}

	tables := scratch[:tablesSize(delta)]
	lifted := scratch[len(tables) : len(tables)+delta*nchunks*wordBytes]

	m4rProduct(set.Tables().WCRT, delta, delta, columns, stride, nchunks, lifted, nchunks, tables)

	// Word w of lifted row b holds the lifted bit b of rows 64w to 64w+63.
	// Transposing 64 of those words gives, for each of 64 rows, 64 consecutive
	// bits of that row (soft.c:424-431).
	for chunk := range nchunks {
		nrows := min(set.Ell-wordBits*chunk, wordBits)

		for part := range lambdaBytes / wordBytes {
			var block [wordBits]uint64

			for idx := range block {
				if bit := wordBits*part + idx; bit < delta {
					block[idx] = binary.LittleEndian.Uint64(lifted[wordBytes*(bit*nchunks+chunk):])
				}
			}

			transpose64(&block)

			for idx, word := range block[:nrows] {
				binary.LittleEndian.PutUint64(rows[(wordBits*chunk+idx)*lambdaBytes+wordBytes*part:], word)
			}
		}
	}
}

// GateLabels computes the label of each multiplication gate from the VOLE
// columns. The columns are set.DeltaBits columns, each at columns[c*stride:],
// with at least set.LambdaBytes readable bytes. Label e, for e < set.NMult, is
// at labels[32*e:] and is the XOR of the columns c with bit c of row e of the
// gate table g of the set set. Only its first set.LambdaBytes bytes are written.
// It panics if columns, labels or scratch is too short, or if stride is below
// set.LambdaBytes; scratch needs ScratchSize(set) bytes, and its content on
// entry is ignored.
//
// It replaces the XOR loop of the soft gate_hashes (src/faest/soft.c:387-393)
// and fast_gate_labels (src/faest/fast/linalg_generic.h:137-144).
func GateLabels(set *params.Params, columns []byte, stride int, labels, scratch []byte) {
	delta, lambdaBytes := set.DeltaBits, set.LambdaBytes

	if stride < lambdaBytes || len(columns) < (delta-1)*stride+lambdaBytes ||
		len(labels) < set.NMult*labelWords*wordBytes || len(scratch) < ScratchSize(set) {
		panic("linalg: gate labels size mismatch")
	}

	m4rProduct(set.Tables().G, set.NMult, delta, columns, stride, lambdaBytes/wordBytes,
		labels, labelWords, scratch[:tablesSize(delta)])
}
