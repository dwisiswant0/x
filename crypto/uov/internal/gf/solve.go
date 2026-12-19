package gf

import "crypto/subtle"

const (
	lanes    = 0x0706_0504_0302_0100 // byte i holds i
	laneStep = 0x0808_0808_0808_0808 // 8 in every byte, from one word of lanes to the next
	ones     = 0x0101_0101_0101_0101 // 1 in every byte
)

//nolint:gochecknoglobals // constant tables, computed once from the field arithmetic
var (
	inverses16  = inverseTable(bits16)
	inverses256 = inverseTable(bits256)
)

// inverseTable returns a^(q-2), the inverse of a or 0 for a = 0, for every
// element a, one per byte: word j holds the inverses of 8j to 8j+7.
func inverseTable(bits uint) []uint64 {
	table := make([]uint64, 1<<bits/wordLen)

	for word := range uint64(len(table)) {
		square := lanes + word*laneStep
		inverse := uint64(ones)

		for range bits - 1 {
			square = multiply(square, square, bits)
			inverse = multiply(inverse, square, bits)
		}

		table[word] = inverse
	}

	return table
}

// Solver solves the linear systems of signing by Gauss–Jordan elimination,
// as rust-uov's solve::solve does. A Solver holds its scratch, which the
// systems make secret: call Wipe when done.
type Solver struct {
	f                 *Field
	unknowns, rowLen  int
	picks             []uint64
	buf               []byte // holds the slices below
	row, factors      []byte
	rowMultipliers    []byte
	factorMultipliers []byte
	scaled, elems     []byte
}

// NewSolver returns a Solver for systems of field with the given number of
// unknowns and rowLen bytes per column, so field.Elements(rowLen) equations.
func NewSolver(field *Field, unknowns, rowLen int) *Solver {
	// The pivot window reads wordBits/field.Bits entries of the row.
	row := max(roundUp(unknowns+1, field.Batch), wordBits/field.Bits)
	factors := roundUp(wordBits/field.Bits, field.Batch)

	buf := make([]byte, row+factors+(row+factors)*field.MultiplierLen+rowLen+field.Elements(rowLen))
	rest := buf
	take := func(n int) []byte {
		b := rest[:n:n]
		rest = rest[n:]

		return b
	}

	return &Solver{
		f:                 field,
		unknowns:          unknowns,
		rowLen:            rowLen,
		picks:             make([]uint64, unknowns),
		buf:               buf,
		row:               take(row),
		factors:           take(factors),
		rowMultipliers:    take(row * field.MultiplierLen),
		factorMultipliers: take(factors * field.MultiplierLen),
		scaled:            take(rowLen),
		elems:             take(field.Elements(rowLen)),
	}
}

// Wipe clears the scratch of s.
func (s *Solver) Wipe() {
	clear(s.picks)
	clear(s.buf)
}

// Solve solves the system in l and writes its solution, packed, to the first
// rowLen bytes of x. l holds unknowns+1 rows of rowLen bytes: the columns of
// the matrix, then the right-hand side. Solve overwrites l. It reports false
// if it finds no pivot for some column. That happens if the matrix is
// singular, and also, about once in 2^64 pivots, if the 64 bits of a row from
// the diagonal on are all 0 while a later entry isn't.
//
// If a diagonal entry is 0, Solve adds a later column to fix it. It looks for
// one in those 64 bits only, and finds the inverse with Field.Inverse, whose
// time doesn't depend on the element, so that neither the column it adds nor
// the pivot shows in the timing.
//
//nolint:varnamelen // l and x are L and x of the specification
func (s *Solver) Solve(l, x []byte) bool {
	solvable := ^uint64(0)

	for col := range s.unknowns {
		s.eliminate(l, col, &solvable)
	}

	if solvable>>63 == 0 {
		return false
	}

	// Undo the column additions, last first.
	bits, perWord := uint(s.f.Bits), wordBits/s.f.Bits
	elems := s.elems
	Unpack(s.f.Bits, elems, l[s.unknowns*s.rowLen:(s.unknowns+1)*s.rowLen])

	for i := s.unknowns - 1; i >= 0; i-- {
		unpackWord(s.factors, spread(uint64(elems[i]), bits)&mask(s.picks[i], 0, bits), bits)
		subtle.XORBytes(elems[i:], elems[i:], s.factors[:perWord])
	}

	Pack(s.f.Bits, x[:s.rowLen], elems)

	return true
}

// eliminate turns column col of the system l into a unit column. It reads row
// col from column col on, picks a pivot among its next entries, and records
// in s.picks which column it adds to column col to get that pivot. Then it
// eliminates row col from the later columns with the scaled sum. It clears
// the top bit of solvable if it finds no pivot.
func (s *Solver) eliminate(l []byte, col int, solvable *uint64) {
	field, rowLen, unknowns := s.f, s.rowLen, s.unknowns
	bits, perWord := uint(field.Bits), wordBits/field.Bits
	byteAt, shift := col*field.Bits/byteBits, uint(col*field.Bits)%byteBits
	columns := l[col*rowLen:]

	elemMask := byte(1)<<bits - 1

	// The unsigned modulo in shift lets the compiler prove it below 8, and the
	// local row keeps s.row's pointer and length in registers, so the gather
	// takes 14 instructions per element instead of 25.
	row := s.row[:unknowns+1-col]
	for j := range row {
		row[j] = columns[j*rowLen+byteAt] >> shift & elemMask
	}

	// With 1 added to its diagonal entry, the column that eliminates row col
	// from the others divides that row by the pivot instead of clearing it.
	columns[byteAt] ^= 1 << shift

	candidates := min(unknowns-col, perWord)

	window := packWord(s.row[:perWord], bits)
	pick, pivots := pivot(window, uint(candidates), bits, solvable)
	s.picks[col] = pick
	// The factors are the pivot's inverse for column col and for the picked
	// column, and 0 for the others.
	unpackWord(s.factors, field.Inverse(pivots)&mask(pick|1, 0, bits), bits)

	clear(s.scaled)
	field.Prepare(s.factors, s.factorMultipliers)
	field.MulAdd(s.factorMultipliers, 0, columns[:candidates*rowLen], s.scaled, rowLen)

	n := roundUp(unknowns+1-col, field.Batch)
	field.Prepare(s.row[:n], s.rowMultipliers[:n*field.MultiplierLen])
	field.MulAdd(s.rowMultipliers[field.MultiplierLen:], field.MultiplierLen, s.scaled, columns[rowLen:], rowLen)
}

// pivot picks the pivot of one column from window, which holds the column's
// entries in the row being eliminated, at and after the diagonal, of which
// the first candidates count. It returns the pick, which marks the column to
// add if the diagonal entry is 0, and the pivot in every byte, which is what
// Field.Inverse takes. It clears the top bit of solvable if there's no pivot.
//
//uov:public bits
//uov:ct
func pivot(window uint64, candidates, bits uint, solvable *uint64) (uint64, uint64) {
	window &= ^uint64(0) >> (wordBits - candidates*bits)
	nonzeros := nonzero(window, bits)
	first := (nonzeros & -nonzeros) >> (bits - 1)
	*solvable &= first | -first

	return first &^ 1, spread(window&mask(first, 0, bits), bits) & (ones * uint64(byte(1)<<bits-1))
}

// inverse16 and inverse256 are the Field.Inverse of the tiers that have no
// instruction for it.
//
//uov:ct
func inverse16(pivots uint64) uint64 { return scanInverses(pivots, bits16, inverses16) }

//uov:ct
func inverse256(pivots uint64) uint64 { return scanInverses(pivots, bits256, inverses256) }

// scanInverses returns the inverse of the element in every byte of pivots,
// in every element of the word. It reads every word of the field's table, so
// that the time doesn't depend on the element: 2 words for GF(16), 32 for
// GF(256).
//
//uov:public bits, table
//uov:ct
func scanInverses(pivots uint64, bits uint, table []uint64) uint64 {
	var inverse uint64

	for j := range len(table) { //nolint:intrange // ctcheck accepts a range over a public length, and not over a slice
		equal := ^mask(nonzero((lanes+uint64(j)*laneStep)^pivots, bits256), bits256-1, bits256)
		inverse |= table[j] & equal
	}

	return spread(inverse, bits)
}

// packWord returns the elements of elems as a little-endian word.
func packWord(elems []byte, bits uint) uint64 {
	var b [8]byte

	Pack(int(bits), b[:], elems)

	return load64(b[:])
}

// unpackWord writes the elements of the little-endian word w to elems.
func unpackWord(elems []byte, w uint64, bits uint) {
	var b [8]byte

	store64(b[:], w)
	Unpack(int(bits), elems, b[:])
}
