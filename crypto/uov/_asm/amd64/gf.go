//nolint:depguard,ireturn,mnd,revive,varnamelen // avo registers are interfaces, and the numbers are offsets and widths
package main

import (
	"fmt"

	. "github.com/mmcloughlin/avo/build"
	. "github.com/mmcloughlin/avo/operand"
	. "github.com/mmcloughlin/avo/reg"
)

// The kernels are simd.rs's columns for Avx2Gf16 and Avx2Gf256. A function
// takes the number of vectors, from 1 to 6, that it updates in every row of C
// and jumps to the code for that number, which takes the rows of C in blocks of
// R, each with the products of one row of B at a time, and then the rows that
// are left one at a time, with their sums in P sets, so that an add doesn't
// wait for the one before it. The loop over the chunks of the columns is in Go.
//
// A vector of B is split into its low and high nibbles, which index the tables
// of a multiplier. A GF(16) element has one table, and the products of the two
// nibbles go to two sums, which are added after the high one is shifted by 4. A
// GF(256) element has a table for each nibble, and the products of both go to
// one sum.

const (
	vecLen = 32 // the size in bytes of a ymm register
	maxVec = 6  // the most vectors that a kernel updates
	unroll = 4  // the number of products that the main loop adds per pass

	nibbleBits = 4
	tableLen   = 16 // the size in bytes of a table of products
)

// shape is the tiling of a kernel: the number of rows of a block, and the
// number of sets of sums of the rows that are left. A kernel of one row per
// block has none left, and one set.
type shape struct{ rows, parts int }

// field is what differs between the kernels of the two fields.
type field struct {
	name string // the number of bits of an element, as the kernels' names spell it
	mult int    // the size in bytes of a multiplier, which is a table for each nibble
	sums int    // the registers of the sum of a vector

	// shapes[n-1] is the shape of the kernel that updates n vectors.
	//
	// The generator doesn't spill, so a block has to fit in the 16 registers of
	// ymm: the sums, the mask, the multiplier and two registers for the nibbles
	// of a vector. A block of several rows keeps the nibbles of all its
	// vectors, one product register, and a multiplier for one row at a time.
	// simd.rs picks its shapes for a larger register file, and these are the
	// widest that fit.
	shapes [maxVec]shape
}

//nolint:gochecknoglobals // a read-only registry, as the tier tables are
var fields = []field{
	// GF(16): 2 sums per vector and row, 1 table. 4 rows of 1 vector take 13
	// registers, 2 rows of 2 vectors take 15, and 1 row of 6 vectors takes 16.
	{name: "16", mult: tableLen, sums: 2, shapes: [maxVec]shape{
		{rows: 4, parts: 2}, {rows: 2, parts: 2}, {rows: 1, parts: 1},
		{rows: 1, parts: 1}, {rows: 1, parts: 1}, {rows: 1, parts: 1},
	}},
	// GF(256): 1 sum per vector and row, 2 tables. 4 rows of 2 vectors and 2
	// rows of 3 take 16 registers, and 1 row of 6 vectors takes 11.
	{name: "256", mult: 2 * tableLen, sums: 1, shapes: [maxVec]shape{
		{rows: 4, parts: 2}, {rows: 4, parts: 2}, {rows: 2, parts: 2},
		{rows: 1, parts: 1}, {rows: 1, parts: 1}, {rows: 1, parts: 1},
	}},
}

// genGF emits the kernels of both fields: the multiply-add of each, and the
// prepare of each (see prepare.go).
func genGF() {
	mask := ConstData("nibbleMask", U64(0x0f0f_0f0f_0f0f_0f0f))

	for _, f := range fields {
		genField(f, mask)
	}

	genPrepare()
}

// params are the registers that the code for every number of vectors shares.
// a, c and rows move as the blocks go by.
type params struct {
	a, stride, b, inner, c, rows, rowLen, last GPVirtual

	nibbles VecVirtual // the mask of a nibble in every byte
}

// genField emits the function of a field: it loads the parameters, jumps to
// the code of the number of vectors that it is asked for, and every code ends
// in a return.
func genField(f field, mask Mem) {
	name := fmt.Sprintf("mulAdd%sCols", f.name)

	Implement(name)
	Attributes(NOSPLIT)

	vectors := loadGP(Param("vectors"))
	p := &params{
		a: loadGP(Param("a")), stride: loadGP(Param("stride")), b: loadGP(Param("b")), inner: loadGP(Param("inner")),
		c: loadGP(Param("c")), rows: loadGP(Param("rows")), rowLen: loadGP(Param("rowLen")), last: loadGP(Param("last")),
		nibbles: YMM(),
	}

	VPBROADCASTQ(mask, p.nibbles)

	// The code of the most vectors follows the jumps.
	for n := 1; n < maxVec; n++ {
		CMPQ(vectors, imm(n))
		jcc(JEQ, fmt.Sprintf("%s_%d", name, n), "the number of vectors is public")
	}

	for n := maxVec; n >= 1; n-- {
		if n < maxVec {
			Label(fmt.Sprintf("%s_%d", name, n))
		}

		k := &kernel{f: f, n: n, shape: f.shapes[n-1], name: name, labels: 0, p: p, s3: nil}

		k.emit()
	}
}

// kernel is the state of the code that updates one number of vectors.
type kernel struct {
	f     field
	n     int   // the number of vectors
	shape shape // the tiling

	name   string // the function
	labels int    // the labels of the code so far
	p      *params

	s3 GPVirtual // 3*stride, for the fourth row of a block
}

// emit emits the code of the kernel.
func (k *kernel) emit() {
	if k.shape.rows > 3 {
		k.s3 = GP64()
		LEAQ(atIdx(k.p.stride, k.p.stride, 2, 0), k.s3)
	}

	if k.shape.rows > 1 {
		k.rowLoop(k.shape.rows, 1)
	}

	k.rowLoop(1, k.shape.parts)

	VZEROUPPER()
	RET()
}

// label returns a new label of the function.
func (k *kernel) label(kind string) string {
	k.labels++

	return fmt.Sprintf("%s_%d_%s%d", k.name, k.n, kind, k.labels)
}

// rowLoop emits the loop that updates blocks of the given number of rows, with
// the given number of sets of sums, for as long as that many rows are left.
func (k *kernel) rowLoop(rows, parts int) {
	top, done := k.label("rows"), k.label("rowsdone")

	Label(top)
	CMPQ(k.p.rows, imm(rows))
	jcc(JLT, done, "the number of rows is public")
	k.block(rows, parts)
	SUBQ(imm(rows), k.p.rows)
	JMP(LabelRef(top))
	Label(done)
}

// block emits the update of a block of rows of C, and moves the pointers to
// the rows that follow.
func (k *kernel) block(rows, parts int) {
	sums := k.newSums(rows, parts)

	aK, bK, count := GP64(), GP64(), GP64()

	MOVQ(k.p.a, aK)
	MOVQ(k.p.b, bK)

	// Four products per pass, then the rest one by one.
	main, tail, one, done := k.label("by4"), k.label("tail"), k.label("by1"), k.label("sumsdone")

	MOVQ(k.p.inner, count)
	SHRQ(imm(2), count)
	TESTQ(count, count)
	jcc(JZ, tail, "the number of products is public")

	Label(main)

	for j := range unroll {
		k.step(rows, sums[j%parts], aK, bK, j)
		ADDQ(k.p.rowLen, bK)
	}

	ADDQ(imm(unroll*k.f.mult), aK)
	DECQ(count)
	jcc(JNZ, main, "the number of products is public")

	Label(tail)
	MOVQ(k.p.inner, count)
	ANDQ(imm(unroll-1), count)
	TESTQ(count, count)
	jcc(JZ, done, "the number of products is public")

	Label(one)
	k.step(rows, sums[0], aK, bK, 0)
	ADDQ(k.p.rowLen, bK)
	ADDQ(imm(k.f.mult), aK)
	DECQ(count)
	jcc(JNZ, one, "the number of products is public")
	Label(done)

	k.finish(rows, sums)

	for range rows {
		ADDQ(k.p.stride, k.p.a)
	}
}

// newSums returns the zeroed registers of the sums of a block: sums[part][r][n]
// are those of vector n of row r, in each set of sums.
func (k *kernel) newSums(rows, parts int) [][][][]VecVirtual {
	sums := make([][][][]VecVirtual, parts)

	for part := range sums {
		sums[part] = make([][][]VecVirtual, rows)

		for r := range rows {
			sums[part][r] = make([][]VecVirtual, k.n)

			for n := range k.n {
				sums[part][r][n] = make([]VecVirtual, k.f.sums)

				for i := range sums[part][r][n] {
					sum := YMM()
					sums[part][r][n][i] = sum

					VPXOR(sum, sum, sum)
				}
			}
		}
	}

	return sums
}

// vec returns the memory operand of vector n of a row of B or C that starts at
// row. The last vector is last bytes on, as the chunk may be short.
func (k *kernel) vec(row Register, n int) Mem {
	if n == k.n-1 {
		return atIdx(row, k.p.last, 1, 0)
	}

	return at(row, n*vecLen)
}

// multiplier returns the memory operand of the multiplier of row r of a block,
// for the product j after the one that aK points to.
func (k *kernel) multiplier(aK Register, r, j int) Mem {
	disp := j * k.f.mult

	switch r {
	case 0:
		return at(aK, disp)
	case 1:
		return atIdx(aK, k.p.stride, 1, disp)
	case 2:
		return atIdx(aK, k.p.stride, 2, disp)
	default:
		return atIdx(aK, k.s3, 1, disp)
	}
}

// step adds to the sums of the rows of a block the products of the row of B at
// bK with the multipliers j products after those at aK.
func (k *kernel) step(rows int, sums [][][]VecVirtual, aK, bK Register, j int) {
	if rows == 1 {
		// Nothing else reads the nibbles of a vector, so the lookups overwrite them.
		mult := k.loadMultiplier(k.multiplier(aK, 0, j))

		for n := range k.n {
			lo, hi := k.split(bK, n)
			k.lookup(sums[0][n], mult, lo, hi, lo, hi)
		}

		return
	}

	los, his := make([]VecVirtual, k.n), make([]VecVirtual, k.n)

	for n := range k.n {
		los[n], his[n] = k.split(bK, n)
	}

	product := YMM()

	for r := range rows {
		mult := k.loadMultiplier(k.multiplier(aK, r, j))

		for n := range k.n {
			k.lookup(sums[r][n], mult, los[n], his[n], product, product)
		}
	}
}

// loadMultiplier loads the tables of the multiplier at m, each to both halves
// of a register, because VPSHUFB looks up in each half on its own.
func (k *kernel) loadMultiplier(m Mem) []VecVirtual {
	tables := make([]VecVirtual, k.f.mult/tableLen)

	for i := range tables {
		tables[i] = YMM()

		VBROADCASTI128(m.Offset(tableLen*i), tables[i])
	}

	return tables
}

// split loads vector n of the row at bK, and returns its low and its high
// nibbles, each in the low half of the bytes of a register.
func (k *kernel) split(bK Register, n int) (VecVirtual, VecVirtual) {
	lo, hi := YMM(), YMM()

	VMOVDQU(k.vec(bK, n), hi)
	VPAND(k.p.nibbles, hi, lo)
	VPSRLW(imm(nibbleBits), hi, hi)
	VPAND(k.p.nibbles, hi, hi)

	return lo, hi
}

// lookup adds to sum the products of the nibbles lo and hi with the tables of
// mult. It writes the products of the lookups to dstLo and dstHi, one after the
// other, so they may be the same register, or lo and hi.
func (k *kernel) lookup(sum, mult []VecVirtual, lo, hi, dstLo, dstHi VecVirtual) {
	hiTable, hiSum := mult[0], sum[0]
	if k.f.sums == 2 {
		hiSum = sum[1]
	} else {
		hiTable = mult[1]
	}

	VPSHUFB(lo, mult[0], dstLo)
	VPXOR(dstLo, sum[0], sum[0])
	VPSHUFB(hi, hiTable, dstHi)
	VPXOR(dstHi, hiSum, hiSum)
}

// finish adds the sets of sums of each row of the block, and the result to the
// row of C, and moves k.p.c to the next row. It reads every vector of a row of C
// before it writes any, because the last vector can overlap the one before it.
func (k *kernel) finish(rows int, sums [][][][]VecVirtual) {
	for r := range rows {
		results := make([]VecVirtual, k.n)

		for n := range k.n {
			sum := sums[0][r][n]

			for _, part := range sums[1:] {
				for i := range sum {
					VPXOR(part[r][n][i], sum[i], sum[i])
				}
			}

			if k.f.sums == 2 {
				VPSLLW(imm(nibbleBits), sum[1], sum[1])
				VPXOR(sum[1], sum[0], sum[0])
			}

			VPXOR(k.vec(k.p.c, n), sum[0], sum[0])

			results[n] = sum[0]
		}

		for n := range k.n {
			VMOVDQU(results[n], k.vec(k.p.c, n))
		}

		ADDQ(k.p.rowLen, k.p.c)
	}
}
