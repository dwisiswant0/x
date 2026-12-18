//nolint:depguard,mnd,revive,varnamelen // avo registers are interfaces, and the numbers are offsets and widths
package main

import (
	"fmt"
	"log"

	. "github.com/mmcloughlin/avo/build"
	. "github.com/mmcloughlin/avo/operand"
	. "github.com/mmcloughlin/avo/reg"
	"github.com/mmcloughlin/avo/x86"
)

// The kernels are simd.rs's columns, which every tier shares. A function takes
// the number of vectors, from 1 to 6, that it updates in every row of C and
// jumps to the code for that number, which takes the rows of C in blocks of R,
// each with the products of one row of B at a time, and then the rows that are
// left one at a time, with their sums in P sets, so that an add doesn't wait for
// the one before it. The loop over the chunks of the columns is in Go.
//
// What differs between the tiers is the arithmetic: how a vector of B and a
// multiplier are loaded, how one multiplies the other into a sum, and how the
// sum is reduced. That is the arith interface, as the Simd trait of simd.rs is,
// and the tiers are in avx2.go and gfni.go, as x86.rs implements the trait. The
// avx512 tier is the gfni arithmetic on zmm registers, which is the vector
// type below.

const (
	vecLen = 32 // the size in bytes of a ymm register
	zmmLen = 64 // the size in bytes of a zmm register
	maxVec = 6  // the most vectors that a kernel updates
	unroll = 4  // the number of products that the main loop adds per pass

	tableLen = 16 // the size in bytes of a table of products
)

// shape is the tiling of a kernel: the number of rows of a block, and the
// number of sets of sums of the rows that are left. A kernel of one row per
// block has none left, and one set.
type shape struct{ rows, parts int }

// vector is the register width of a tier: the registers that hold a vector of B
// or a sum, and the instructions that zero, xor and move them. The VEX forms of
// ymm and the EVEX forms of zmm are different instructions, and the skeleton
// doesn't tell them apart. The generator doesn't spill, so a block has to fit
// in the 16 ymm registers or the 32 zmm registers.
type vector struct {
	len  int                // the size in bytes of a register
	reg  func() VecVirtual  // allocates a register
	zero func(r VecVirtual) // zeroes r without reading it
	xor  func(a, b, dst Op) // dst = a ^ b
	move func(src, dst Op)  // moves between a register and memory
}

// zmm is the vector of the avx512 tier. VPXORQ and VMOVDQU64 are the EVEX forms
// of the xor and the move that need no AVX512VL, and no mask.
//
//nolint:gochecknoglobals // a read-only value, as the tier tables are
var zmm = vector{
	len:  zmmLen,
	reg:  ZMM,
	zero: zeroZMM,
	xor:  func(a, b, dst Op) { VPXORQ(a, b, dst) },
	move: func(src, dst Op) { VMOVDQU64(src, dst) },
}

// ymm is the vector of the avx2 and gfni tiers.
//
//nolint:gochecknoglobals // a read-only value, as the tier tables are
var ymm = vector{
	len:  vecLen,
	reg:  YMM,
	zero: func(r VecVirtual) { VPXOR(r, r, r) },
	xor:  func(a, b, dst Op) { VPXOR(a, b, dst) },
	move: func(src, dst Op) { VMOVDQU(src, dst) },
}

// zeroZMM zeroes r with VPXORQ. avo takes VPXOR of a register with itself as a
// zeroing idiom, which doesn't read the register, but not VPXORQ, so this marks
// the instruction as one. Without the mark, avo takes a sum as live from the
// entry of the function, gives it a register of its own there, and so uses Z16
// and up, which VZEROUPPER doesn't clear and which then keep the sums of a
// signing after it returns.
func zeroZMM(r VecVirtual) {
	i, err := x86.VPXORQ(r, r, r)
	if err != nil {
		log.Fatal(err)
	}

	i.CancellingInputs = true

	Instruction(i)
}

// arith is the arithmetic of one field in one tier. The kernels hold the
// registers that it returns and pass them back, and don't look inside.
type arith interface {
	// load loads the vector of B at m, in the registers that mulAdd takes.
	load(m Mem) []VecVirtual

	// loadMultiplier loads the multiplier at m, in the registers that mulAdd
	// takes.
	loadMultiplier(m Mem) []VecVirtual

	// mulAdd adds to sum the product of the vector v and the multiplier mult. It
	// writes the product to scratch, or to the registers of v if scratch is nil.
	mulAdd(sum, mult, v []VecVirtual, scratch VecVirtual)

	// reduce combines the registers of sum into its first, as the crate's
	// reduce_add does before it adds C.
	reduce(sum []VecVirtual)
}

// field is the kernel of one field in one tier.
type field struct {
	fn   string // the name of the kernel's function
	mult int    // the size in bytes of a multiplier
	sums int    // the registers of the sum of a vector

	// vec is the register width of the kernel.
	vec vector

	// shapes[n-1] is the shape of the kernel that updates n vectors. A block
	// has to fit in the registers of vec.
	shapes [maxVec]shape

	// newArith emits the code that sets up the arithmetic, and returns it. The
	// kernels run it once, after they have loaded their parameters.
	newArith func() arith
}

// params are the registers that the code for every number of vectors shares.
// a, c and rows move as the blocks go by.
type params struct {
	a, stride, b, inner, c, rows, rowLen, last GPVirtual

	arith arith
}

// genField emits the function of a field: it loads the parameters, jumps to
// the code of the number of vectors that it is asked for, and every code ends
// in a return.
func genField(f field) {
	Implement(f.fn)
	Attributes(NOSPLIT)

	vectors := loadGP(Param("vectors"))
	p := &params{
		a: loadGP(Param("a")), stride: loadGP(Param("stride")), b: loadGP(Param("b")), inner: loadGP(Param("inner")),
		c: loadGP(Param("c")), rows: loadGP(Param("rows")), rowLen: loadGP(Param("rowLen")), last: loadGP(Param("last")),
		arith: nil,
	}

	p.arith = f.newArith()

	// The code of the most vectors follows the jumps.
	for n := 1; n < maxVec; n++ {
		CMPQ(vectors, imm(n))
		jcc(JEQ, fmt.Sprintf("%s_%d", f.fn, n), "the number of vectors is public")
	}

	for n := maxVec; n >= 1; n-- {
		if n < maxVec {
			Label(fmt.Sprintf("%s_%d", f.fn, n))
		}

		k := &kernel{f: f, n: n, shape: f.shapes[n-1], name: f.fn, labels: 0, p: p, s3: nil}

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
					sum := k.f.vec.reg()
					sums[part][r][n][i] = sum

					k.f.vec.zero(sum)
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

	return at(row, n*k.f.vec.len)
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
		// Nothing else reads a vector, so the products overwrite it.
		mult := k.p.arith.loadMultiplier(k.multiplier(aK, 0, j))

		for n := range k.n {
			k.p.arith.mulAdd(sums[0][n], mult, k.p.arith.load(k.vec(bK, n)), nil)
		}

		return
	}

	vs := make([][]VecVirtual, k.n)

	for n := range k.n {
		vs[n] = k.p.arith.load(k.vec(bK, n))
	}

	product := k.f.vec.reg()

	for r := range rows {
		mult := k.p.arith.loadMultiplier(k.multiplier(aK, r, j))

		for n := range k.n {
			k.p.arith.mulAdd(sums[r][n], mult, vs[n], product)
		}
	}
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
					k.f.vec.xor(part[r][n][i], sum[i], sum[i])
				}
			}

			k.p.arith.reduce(sum)

			k.f.vec.xor(k.vec(k.p.c, n), sum[0], sum[0])

			results[n] = sum[0]
		}

		for n := range k.n {
			k.f.vec.move(results[n], k.vec(k.p.c, n))
		}

		ADDQ(k.p.rowLen, k.p.c)
	}
}
