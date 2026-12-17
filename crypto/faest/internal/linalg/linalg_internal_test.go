package linalg

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math/bits"
	"math/rand/v2"
	"slices"
	"testing"

	"go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config
)

// newRNG returns a generator whose stream depends only on the test's name.
func newRNG(tb testing.TB) *rand.ChaCha8 {
	tb.Helper()

	return rand.NewChaCha8(sha256.Sum256([]byte(tb.Name())))
}

func randBytes(rng *rand.ChaCha8, size int) []byte {
	out := make([]byte, size)
	_, _ = rng.Read(out) // ChaCha8.Read never fails.

	return out
}

// randWords returns n random words with the bits from nbits up cleared, the
// shape of a vector of nbits bits.
func randWords(rng *rand.ChaCha8, count, nbits int) []uint64 {
	out := make([]uint64, count)

	for i := range out {
		out[i] = rng.Uint64()
	}

	if nbits%64 != 0 {
		out[count-1] &= 1<<(nbits%64) - 1
	}

	return out
}

// rowStride is the row stride of the VOLE columns in the design: 64 bytes for
// every 4 blocks of 16, rounded up, of EllHat bits.
func rowStride(set *params.Params) int {
	nb := (set.EllHatBytes + 15) / 16

	return (nb + 3) / 4 * 64
}

// bit returns bit i of the little-endian bit string b.
func bit(b []byte, i int) byte {
	return b[i/8] >> (i % 8) & 1
}

// wbit returns bit i of the little-endian word vector w.
func wbit(w []uint64, i int) uint64 {
	return w[i/64] >> (i % 64) & 1
}

func TestMulVec(t *testing.T) {
	t.Parallel()

	// The last four have the widths 6 and 7 of out, which only the wide kernel
	// handles, and the empty products.
	shapes := [][2]int{
		{1, 1}, {1, 64}, {64, 1}, {63, 65}, {64, 64}, {65, 129}, {130, 250}, {3, 704},
		{384, 192}, {448, 64}, {0, 5}, {5, 0},
	}

	for _, shape := range shapes {
		t.Run(fmt.Sprintf("%dx%d", shape[0], shape[1]), func(t *testing.T) {
			t.Parallel()

			rng := newRNG(t)
			nrows, ncols := shape[0], shape[1]

			checkMulVec(t, nrows, ncols, randWords(rng, nrows*words(ncols), 64), nil, rng)
		})
	}

	for _, set := range params.All {
		t.Run(set.KeygenName, func(t *testing.T) {
			t.Parallel()

			tbl, cols := set.Tables(), set.Tables().Transposed()
			rng := newRNG(t)

			// The four products the protocol uses: f, w_tree, w_gate, w_crt,
			// with the column-major tables of the parameter set.
			checkMulVec(t, set.NMult, set.Lambda, tbl.F, cols.F, rng)
			checkMulVec(t, set.Lambda, set.DeltaBits, tbl.WTree, cols.WTree, rng)
			checkMulVec(t, set.Lambda, set.NMult, tbl.WGate, cols.WGate, rng)
			checkMulVec(t, set.Lambda, set.DeltaBits, tbl.WCRT, cols.WCRT, rng)
		})
	}
}

// refMulVec is the product of the matrix with vec, one bit at a time.
func refMulVec(matrix, vec []uint64, nrows, ncols int) []uint64 {
	rowWords := words(ncols)
	out := make([]uint64, words(nrows))

	for row := range nrows {
		var parity uint64

		for col := range ncols {
			parity ^= wbit(matrix[row*rowWords:], col) & wbit(vec, col)
		}

		out[row/64] |= parity << (row % 64)
	}

	return out
}

// rowMulVec is the product of the row-major matrix with vec that MulVec
// replaced, mul_vec of libfaest (bits.h:70-83): the parity of the AND of each
// row with vec.
func rowMulVec(matrix, vec []uint64, nrows, ncols int) []uint64 {
	rowWords := words(ncols)
	out := make([]uint64, words(nrows))

	for row := range nrows {
		var acc uint64

		for col, word := range matrix[row*rowWords : (row+1)*rowWords] {
			acc ^= word & vec[col]
		}

		out[row/64] |= uint64(bits.OnesCount64(acc)&1) << (row % 64)
	}

	return out
}

// transposeRef returns the columns of the row-major matrix, bit by bit.
func transposeRef(matrix []uint64, nrows, ncols int) []uint64 {
	rowWords, colWords := words(ncols), words(nrows)
	cols := make([]uint64, ncols*colWords)

	for row := range nrows {
		for col := range ncols {
			cols[col*colWords+row/64] |= wbit(matrix[row*rowWords:], col) << (row % 64)
		}
	}

	return cols
}

// clearHighBits returns a copy of the row-major matrix with the bits of each row
// above ncols cleared.
func clearHighBits(matrix []uint64, nrows, ncols int) []uint64 {
	rowWords := words(ncols)
	matrix = slices.Clone(matrix)

	if ncols%64 != 0 {
		for row := range nrows {
			matrix[row*rowWords+rowWords-1] &= 1<<(ncols%64) - 1
		}
	}

	return matrix
}

// checkMulVec compares MulVec on the matrix, with a random, an all-ones and a
// zero vector, with the bit-by-bit product and with the row-major product of
// libfaest. cols is the column-major form of the matrix, which a nil cols
// derives from it, so that the test can also check the tables of the parameter
// sets, whose derivation is under test. The bits of the matrix above ncols are
// cleared first, because test shapes are random.
func checkMulVec(tb testing.TB, nrows, ncols int, matrix, cols []uint64, rng *rand.ChaCha8) {
	tb.Helper()

	rowWords := words(ncols)
	matrix = clearHighBits(matrix, nrows, ncols)

	if cols == nil {
		cols = transposeRef(matrix, nrows, ncols)
	} else if want := transposeRef(matrix, nrows, ncols); !slices.Equal(cols, want) {
		tb.Fatalf("columns of the %dx%d matrix differ from its transpose", nrows, ncols)
	}

	ones := slices.Repeat([]uint64{^uint64(0)}, rowWords)
	vecs := map[string][]uint64{"random": randWords(rng, rowWords, ncols), "ones": ones, "zero": make([]uint64, rowWords)}

	for name, vec := range vecs {
		if ncols%64 != 0 {
			vec[rowWords-1] &= 1<<(ncols%64) - 1
		}

		// The word after out is a guard, and out starts dirty.
		out := make([]uint64, words(nrows)+1)
		out[0] = ^uint64(0)
		out[len(out)-1] = 0xdeadbeef

		MulVec(out, nrows, ncols, cols, vec)

		if got, want := out[:words(nrows)], refMulVec(matrix, vec, nrows, ncols); !slices.Equal(got, want) {
			tb.Fatalf("%s vector: product of %dx%d = %x, want %x", name, nrows, ncols, got, want)
		}

		if got, want := out[:words(nrows)], rowMulVec(matrix, vec, nrows, ncols); !slices.Equal(got, want) {
			tb.Fatalf("%s vector: product of %dx%d = %x, row-major product %x", name, nrows, ncols, got, want)
		}

		if out[len(out)-1] != 0xdeadbeef {
			tb.Errorf("%s vector: MulVec wrote past words(nrows)", name)
		}

		if !ignoresHighBits(nrows, ncols, cols, vec, out[:words(nrows)]) {
			tb.Errorf("%s vector: MulVec read the bits of vec above ncols", name)
		}
	}
}

// ignoresHighBits reports whether MulVec gives the same product, want, when the
// bits of vec above ncols are set. It reads only the first ncols bits.
func ignoresHighBits(nrows, ncols int, cols, vec, want []uint64) bool {
	if ncols%64 == 0 {
		return true
	}

	dirty := slices.Clone(vec)
	dirty[len(dirty)-1] |= ^uint64(0) << (ncols % 64)

	got := make([]uint64, words(nrows))
	MulVec(got, nrows, ncols, cols, dirty)

	return slices.Equal(got, want)
}

func TestMulVecPanics(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		out  []uint64
		a, x []uint64
	}{
		{"short out", make([]uint64, 0), make([]uint64, 64), make([]uint64, 1)},
		{"short a", make([]uint64, 1), make([]uint64, 63), make([]uint64, 1)},
		{"short x", make([]uint64, 1), make([]uint64, 64), make([]uint64, 0)},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			defer func() {
				if recover() == nil {
					t.Error("MulVec did not panic")
				}
			}()

			MulVec(test.out, 2, 64, test.a, test.x)
		})
	}
}

func TestTranspose64(t *testing.T) {
	t.Parallel()

	rng := newRNG(t)

	var block [64]uint64

	for row := range block {
		block[row] = rng.Uint64()
	}

	orig := block
	transpose64(&block)

	for row := range 64 {
		for col := range 64 {
			if got, want := block[col]>>row&1, orig[row]>>col&1; got != want {
				t.Fatalf("bit %d of row %d = %d, want %d", row, col, got, want)
			}
		}
	}

	transpose64(&block)

	if block != orig {
		t.Error("transposing twice does not give the matrix back")
	}
}

func TestBuildGroup(t *testing.T) {
	t.Parallel()

	rng := newRNG(t)
	cols := [4]uint64{rng.Uint64(), rng.Uint64(), rng.Uint64(), rng.Uint64()}

	var table [16]uint64

	buildGroup(&table, &cols)

	for entry := range table {
		var want uint64

		for col := range cols {
			if entry>>col&1 == 1 {
				want ^= cols[col]
			}
		}

		if table[entry] != want {
			t.Errorf("entry %d = %#x, want %#x", entry, table[entry], want)
		}
	}
}

// refLift is lift_rows of src/faest/soft.c:408-432: a GF(2) product of w_crt
// with the columns, then a transpose, both one bit at a time.
func refLift(set *params.Params, columns []byte, stride int) []byte {
	rowWords := words(set.DeltaBits)
	ellBytes := (set.Ell + 7) / 8
	wcrt := set.Tables().WCRT
	lifted := make([][]byte, set.DeltaBits)

	for row := range lifted {
		lifted[row] = make([]byte, ellBytes)

		for col := range set.DeltaBits {
			if wcrt[row*rowWords+col/64]>>(col%64)&1 == 1 {
				for pos := range ellBytes {
					lifted[row][pos] ^= columns[col*stride+pos]
				}
			}
		}
	}

	rows := make([]byte, set.Ell*set.LambdaBytes)

	for r := range set.Ell {
		out := rows[r*set.LambdaBytes:]

		for row := range set.DeltaBits {
			out[row/8] |= bit(lifted[row], r) << (row % 8)
		}
	}

	return rows
}

// refGateLabels is the XOR loop of gate_hashes, soft.c:387-393.
func refGateLabels(set *params.Params, columns []byte, stride int) []byte {
	rowWords := words(set.DeltaBits)
	gates := set.Tables().G
	labels := make([]byte, set.NMult*32)

	for gate := range set.NMult {
		for col := range set.DeltaBits {
			if gates[gate*rowWords+col/64]>>(col%64)&1 == 1 {
				for pos := range set.LambdaBytes {
					labels[gate*32+pos] ^= columns[col*stride+pos]
				}
			}
		}
	}

	return labels
}

func TestLift(t *testing.T) {
	t.Parallel()

	for _, set := range params.All {
		t.Run(set.KeygenName, func(t *testing.T) {
			t.Parallel()

			rng := newRNG(t)

			// The stride of the design, and the smallest one Lift accepts.
			for _, stride := range []int{rowStride(set), liftColumnBytes(set)} {
				columns := randBytes(rng, set.DeltaBits*stride)
				want := refLift(set, columns, stride)

				// Exact scratch, filled with garbage, and rows that start dirty.
				size := ScratchSize(set)
				scratch := bytes.Repeat([]byte{0xa5}, size)[:size:size]
				rows := randBytes(rng, set.Ell*set.LambdaBytes)

				Lift(set, columns, stride, rows, scratch)

				if !bytes.Equal(rows, want) {
					t.Errorf("stride %d: Lift differs from the reference at byte %d", stride, firstDiff(rows, want))
				}
			}
		})
	}
}

func TestGateLabels(t *testing.T) {
	t.Parallel()

	for _, set := range params.All {
		t.Run(set.KeygenName, func(t *testing.T) {
			t.Parallel()

			rng := newRNG(t)

			for _, stride := range []int{rowStride(set), chunkBytes} {
				columns := randBytes(rng, set.DeltaBits*stride)
				want := refGateLabels(set, columns, stride)

				size := ScratchSize(set)
				scratch := bytes.Repeat([]byte{0x5a}, size)[:size:size]

				// The bytes of a label above lambda/8 are not written.
				labels := bytes.Repeat([]byte{0xcc}, set.NMult*32)

				GateLabels(set, columns, stride, labels, scratch)

				for gate := range set.NMult {
					got, wantLabel := labels[gate*32:gate*32+32], want[gate*32:gate*32+set.LambdaBytes]
					if !bytes.Equal(got[:set.LambdaBytes], wantLabel) {
						t.Fatalf("stride %d: label %d = %x, want %x", stride, gate, got[:set.LambdaBytes], wantLabel)
					}

					if !bytes.Equal(got[set.LambdaBytes:], bytes.Repeat([]byte{0xcc}, 32-set.LambdaBytes)) {
						t.Fatalf("stride %d: label %d wrote past lambda/8: %x", stride, gate, got)
					}
				}
			}
		})
	}
}

// TestScratchSize runs both kernels with exactly ScratchSize bytes, which the
// bounds checks of their sub-slices would not survive if either used more, and
// checks that the scratch content on entry does not change the result.
func TestScratchSize(t *testing.T) {
	t.Parallel()

	for _, set := range params.All {
		t.Run(set.KeygenName, func(t *testing.T) {
			t.Parallel()

			rng := newRNG(t)
			stride := rowStride(set)
			columns := randBytes(rng, set.DeltaBits*stride)
			size := ScratchSize(set)

			var liftOut, labelsOut [2][]byte

			for run, fill := range []byte{0x00, 0xff} {
				scratch := bytes.Repeat([]byte{fill}, size)[:size:size]
				liftOut[run] = make([]byte, set.Ell*set.LambdaBytes)
				labelsOut[run] = make([]byte, set.NMult*32)

				Lift(set, columns, stride, liftOut[run], scratch)
				GateLabels(set, columns, stride, labelsOut[run], scratch)
			}

			if !bytes.Equal(liftOut[0], liftOut[1]) || !bytes.Equal(labelsOut[0], labelsOut[1]) {
				t.Error("the result depends on the scratch content")
			}
		})
	}
}

// TestScratchSizeLayout pins ScratchSize to the m4r tables of 32-byte entries
// and the lifted rows of whole 32-byte chunks.
func TestScratchSizeLayout(t *testing.T) {
	t.Parallel()

	for _, set := range params.All {
		tables := (set.DeltaBits + 3) / 4 * 16 * 32
		lifted := set.DeltaBits * ((set.Ell + 255) / 256 * 32)

		if got := ScratchSize(set); got != tables+lifted {
			t.Errorf("%s: ScratchSize = %d, want %d", set.KeygenName, got, tables+lifted)
		}
	}
}

// TestTransposeLifted feeds the helper the lifted layouts of the tiers: rows of
// 8, 16 and 32-byte chunks, with garbage past the last word.
func TestTransposeLifted(t *testing.T) {
	t.Parallel()

	for _, set := range params.All {
		t.Run(set.KeygenName, func(t *testing.T) {
			t.Parallel()

			rng := newRNG(t)
			want := randBytes(rng, set.Ell*set.LambdaBytes)

			// The bits above DeltaBits are zero in every row of a lifted value.
			for r := range set.Ell {
				for b := set.DeltaBits; b < 8*set.LambdaBytes; b++ {
					want[r*set.LambdaBytes+b/8] &^= 1 << (b % 8)
				}
			}

			for _, chunk := range []int{8, 16, chunkBytes} {
				rowBytes := (set.Ell + 8*chunk - 1) / (8 * chunk) * chunk
				lifted := randBytes(rng, set.DeltaBits*rowBytes)

				for b := range set.DeltaBits {
					row := lifted[b*rowBytes : (b+1)*rowBytes]
					clear(row[:(set.Ell+7)/8])

					for r := range set.Ell {
						row[r/8] |= bit(want[r*set.LambdaBytes:], b) << (r % 8)
					}
				}

				got := bytes.Repeat([]byte{0xee}, len(want))

				transposeLifted(set, lifted, rowBytes, got)

				if !bytes.Equal(got, want) {
					t.Errorf("chunk %d: rows differ at byte %d", chunk, firstDiff(got, want))
				}
			}
		})
	}
}

func TestPanics(t *testing.T) {
	t.Parallel()

	set := params.FAEST128f
	stride := rowStride(set)
	columns := make([]byte, set.DeltaBits*stride)
	rows := make([]byte, set.Ell*set.LambdaBytes)
	labels := make([]byte, set.NMult*32)
	scratch := make([]byte, ScratchSize(set))

	tests := []struct {
		name string
		fn   func()
	}{
		{"lift short columns", func() { Lift(set, columns[:len(columns)-stride], stride, rows, scratch) }},
		{"lift stride", func() { Lift(set, columns, liftColumnBytes(set)-1, rows, scratch) }},
		{"lift tail", func() {
			// A column that ends before its 32-byte chunk does.
			size := (set.DeltaBits-1)*liftColumnBytes(set) + liftColumnBytes(set) - 1
			Lift(set, columns[:size], liftColumnBytes(set), rows, scratch)
		}},
		{"lift short rows", func() { Lift(set, columns, stride, rows[1:], scratch) }},
		{"lift short scratch", func() { Lift(set, columns, stride, rows, scratch[1:]) }},
		{"labels short columns", func() { GateLabels(set, columns[:len(columns)-stride], stride, labels, scratch) }},
		{"labels stride", func() { GateLabels(set, columns, chunkBytes-1, labels, scratch) }},
		{"labels tail", func() {
			// A column that ends before its 32-byte chunk does.
			GateLabels(set, columns[:(set.DeltaBits-1)*chunkBytes+chunkBytes-1], chunkBytes, labels, scratch)
		}},
		{"labels short labels", func() { GateLabels(set, columns, stride, labels[1:], scratch) }},
		{"labels short scratch", func() { GateLabels(set, columns, stride, labels, scratch[1:]) }},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			defer func() {
				if recover() == nil {
					t.Error("did not panic")
				}
			}()

			test.fn()
		})
	}
}

func firstDiff(lhs, rhs []byte) int {
	for pos := range min(len(lhs), len(rhs)) {
		if lhs[pos] != rhs[pos] {
			return pos
		}
	}

	return min(len(lhs), len(rhs))
}

func BenchmarkLift(b *testing.B) {
	for _, set := range []*params.Params{params.FAEST128f, params.FAEST256s} {
		b.Run(set.KeygenName, func(b *testing.B) {
			rng := newRNG(b)
			stride := rowStride(set)
			columns := randBytes(rng, set.DeltaBits*stride)
			rows := make([]byte, set.Ell*set.LambdaBytes)
			scratch := make([]byte, ScratchSize(set))

			for b.Loop() {
				Lift(set, columns, stride, rows, scratch)
			}
		})
	}
}

func BenchmarkGateLabels(b *testing.B) {
	for _, set := range []*params.Params{params.FAEST128f, params.FAEST256s} {
		b.Run(set.KeygenName, func(b *testing.B) {
			rng := newRNG(b)
			stride := rowStride(set)
			columns := randBytes(rng, set.DeltaBits*stride)
			labels := make([]byte, set.NMult*32)
			scratch := make([]byte, ScratchSize(set))

			for b.Loop() {
				GateLabels(set, columns, stride, labels, scratch)
			}
		})
	}
}
