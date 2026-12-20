//nolint:varnamelen // a generator is made of register numbers, offsets and short operand names
package main

import (
	"fmt"
	"slices"
)

// The kernels add the product of a matrix of multipliers and a matrix of
// vectors to the rows of C, the way rust-uov's src/gf/simd.rs does, with the
// field-specific steps of its src/gf/neon.rs.
//
// A call handles the columns of one chunk of vectors of 16 bytes, which the
// caller picks, and every row of C. Each field has one function for chunks of
// any size: it takes the number of vectors, 2 to 6, and jumps to the code of
// the kernel of that many, so that Go calls it directly, not through a func
// value and its ABI wrapper. The 16 bytes of a vector are 16 GF(256) elements or 32 GF(16)
// elements. For a block of rows a kernel loads the vectors of the rows of B
// one at a time, multiplies them by the multipliers of the block's rows and
// keeps a sum per vector per row in registers, which it reduces once, after
// the last row of B, and adds to C.
//
// GF(16) multiplies by a table lookup. A multiplier is a 16-byte table of a·0
// to a·15, TBL looks up the low and the high nibbles of a vector, and the sum
// keeps the products of each in a register, which the reduction joins.
//
// GF(256) multiplies with PMULL of 8-bit polynomials. A multiplier is the
// element itself, which VLD1R copies to every byte, PMULL and PMULL2 give the
// 16-bit products of the low and the high 8 bytes of a vector, and the sum
// keeps the products in two registers. The reduction takes the low and the
// high bytes of the products and folds the high bytes in.
//
// The 8-bit PMULL (PMULL Vd.8H, Vn.8B, Vm.8B) is baseline Advanced SIMD. Only
// the 64-bit form, whose destination is 1Q, is FEAT_PMULL: Linux reports it as
// HWCAP_PMULL, which means ID_AA64ISAR0_EL1.AES == 0b0010, and rust-uov's neon
// backend, which uses the 8-bit form, asks for the neon target feature only. The
// emitter refuses the 64-bit form, so the kernels need no CPU check.

const (
	vectorLen  = 16 // the bytes of a vector
	unroll     = 4  // the rows of B that the main loop of a block adds per iteration
	constReg   = 31 // the register of the constant of the field, V31; V0 to V30 are free
	gf16Mask   = 0x0f
	gf256Poly  = 0x1b // x^8 + x^4 + x^3 + x + 1 without x^8
	field16    = 16   // the sizes of the fields in bits, which the function names carry
	field256   = 256
	firstRowA  = 12 // R12 to R15 walk the multipliers of the rows of a block
	vecsInTurn = 2  // the registers that a block of one row takes turns in for its vectors
)

// The scalar registers of a kernel. R11 holds the number of vectors until the
// kernel's first block starts, and the rows of B left from then on.
const (
	rA      = "R0"   // a, the multipliers of the first row of the block
	rStride = "R1"   // the stride of A in bytes
	rB      = "R2"   // b, the first vector of the first row of B
	rRowLen = "R3"   // the length of a row of B and C in bytes
	rInner  = "R4"   // the number of rows of B
	rC      = "R5"   // c, the first vector of the first row of C of the block
	rRows   = "R6"   // the rows of C left
	rLast   = "R7"   // the offset of the last vector from the first
	rCLast  = "R8"   // the last vector of the first row of C of the block
	rBFirst = "R9"   // the first vector of the row of B
	rBLast  = "R10"  // the last vector of the row of B
	rCount  = "R11"  // the rows of B left
	rVecs   = rCount // the number of vectors, until a block starts
	rBlockA = "R19"  // the stride of A in bytes times the rows of a block
)

// shape is the tiling of one kernel, as tuned in rust-uov's simd.rs.
type shape struct {
	vectors int // the vectors of each row that the kernel updates
	rows    int // the rows of C that a block updates together
	parts   int // the sums into which a block of one row splits its products, after the blocks of rows
}

// shapes has one shape for each number of vectors that a column chunk can have
// when a row has at least 32 bytes. rust-uov also has a shape of one vector,
// which only rows of fewer than 32 bytes need. The tail has parts only if
// there are blocks of several rows before it.
//
//nolint:gochecknoglobals // read-only table
var shapes = []shape{{2, 4, 2}, {3, 3, 2}, {4, 1, 1}, {5, 1, 1}, {6, 1, 1}}

// genGF writes the kernels of internal/gf.
func genGF(e *emitter) {
	for _, bits := range []int{field16, field256} {
		genField(e, bits)
	}

	genPrepare16(e)
}

// genField writes the function of one field, which jumps to the code of the
// kernel of as many vectors as its first argument says. The kernel of the most
// vectors comes right after the jumps, as the one that none of them picks.
func genField(e *emitter, bits int) {
	f := e.text(fmt.Sprintf("mulAdd%dCols", bits),
		"vectors", "a", "stride", "b", "inner", "c", "rows", "rowLen", "last")

	for _, arg := range []struct{ name, reg string }{
		{"vectors", rVecs}, {"a", rA}, {"stride", rStride}, {"b", rB}, {"inner", rInner},
		{"c", rC}, {"rows", rRows}, {"rowLen", rRowLen}, {"last", rLast},
	} {
		e.load(f, arg.name, arg.reg)
	}

	if bits == field16 {
		e.opf("VMOVI $%#x, V%d.B16", gf16Mask, constReg)
	} else {
		e.opf("VMOVI $%#x, V%d.B16", gf256Poly, constReg)
	}

	// The caller keeps the number of vectors in the range of the shapes, as
	// [columns] does for a row of minRowLen bytes or more.
	entries := make([]string, len(shapes))

	for i, s := range shapes[:len(shapes)-1] {
		entries[i] = e.fresh(fmt.Sprintf("vectors%d_", s.vectors))

		e.opf("CMP $%d, %s", s.vectors, rVecs)
		e.b("EQ", entries[i], "the number of vectors is public")
	}

	for i, s := range slices.Backward(shapes) {
		if i < len(shapes)-1 {
			e.label(entries[i])
		}

		g := &gen{shape: s, e: e, gf16: bits == field16, next: 0}
		g.kernel()
	}
}

// gen writes the code of one kernel.
type gen struct {
	shape

	e    *emitter
	gf16 bool
	next int // the first vector register that no block has taken
}

// kernel writes the code of one kernel: the blocks of g.rows rows, then the
// single rows that remain.
func (g *gen) kernel() {
	e := g.e

	e.opf("ADD %s, %s, %s", rLast, rC, rCLast)

	blockA := rStride
	if g.rows > 1 {
		blockA = rBlockA

		e.opf("MOVD $%d, %s", g.rows, rBlockA)
		e.opf("MUL %s, %s, %s", rStride, rBlockA, rBlockA)
	}

	blocks, tail, done := e.fresh("blocks"), e.fresh("tail"), e.fresh("done")

	next := tail
	if g.rows == 1 {
		next = done
	}

	e.label(blocks)
	e.opf("CMP $%d, %s", g.rows, rRows)
	e.b("LT", next, "the number of rows is public")
	g.block(g.rows, 1)
	e.opf("ADD %s, %s, %s", blockA, rA, rA)
	e.opf("SUB $%d, %s, %s", g.rows, rRows, rRows)
	e.jmp(blocks)

	if g.rows > 1 {
		e.label(tail)
		e.cbz(rRows, done, "the number of rows is public")
		g.block(1, g.parts)
		e.opf("ADD %s, %s, %s", rStride, rA, rA)
		e.opf("SUB $1, %s, %s", rRows, rRows)
		e.jmp(tail)
	}

	e.label(done)
	e.opf("RET")
}

// take returns the next free vector register.
func (g *gen) take() int {
	if g.next >= constReg {
		g.e.failf("the kernel needs more than %d vector registers", constReg)

		return 0
	}

	g.next++

	return g.next - 1
}

// vector is the register or the pair of registers that holds a vector of B
// once it is ready to multiply: GF(256) multiplies the vector as it is, in the
// first register, and GF(16) looks up its low nibbles, in the first, and its
// high nibbles, in the second.
type vector [2]int

// slot is a sum of one vector of one row: lo and hi, the registers for the
// products of the low and the high half of the vector, or of its low and high
// nibbles. When the block fuses PMULL and EOR, spare is the pair of registers
// that the next step writes, and the pairs swap.
type slot struct {
	cur, spare, home [2]int
}

// ring hands out the registers of a list in turn.
type ring struct {
	regs []int
	turn int
}

func (r *ring) next() int {
	reg := r.regs[r.turn%len(r.regs)]
	r.turn++

	return reg
}

// block is the code for a block of rows of C, over every row of B.
type block struct {
	*gen

	rows, parts int

	// fused sets the registers of a sum to swap on every step: PMULL writes the
	// spare registers and EOR adds the old sum to them, so that both write the
	// same register, which Apple CPUs execute as one instruction. A block of
	// several rows would need more registers than there are.
	fused bool

	sums  [][][]slot // the sum of each part, row and vector
	vecs  []vector   // the vectors of B, in turn if the block has one row
	muls  ring       // the registers of the multipliers
	temps ring       // the registers of the products that aren't fused, and of the reduction
	turn  int        // the vectors of B that the block has handed out
}

// block writes the code for a block of rows of C that splits its products in
// parts sums. It loops over the rows of B, adds the products, and then adds the
// sums to the rows of C.
func (g *gen) block(rows, parts int) {
	b := &block{
		gen: g, rows: rows, parts: parts, fused: !g.gf16 && rows == 1,
		sums: nil, vecs: nil, muls: ring{regs: nil, turn: 0}, temps: ring{regs: nil, turn: 0}, turn: 0,
	}

	g.next = 0

	b.sums = make([][][]slot, parts)
	for part := range parts {
		b.sums[part] = make([][]slot, rows)

		for row := range rows {
			b.sums[part][row] = make([]slot, g.vectors)

			for n := range g.vectors {
				b.sums[part][row][n] = b.newSlot()
			}
		}
	}

	b.allocate()
	b.start()
	b.loop()
	b.finish()
}

// start points the registers at the first row of B and at the multipliers of
// each row of the block, and clears the sums.
func (b *block) start() {
	e := b.e

	e.opf("MOVD %s, %s", rB, rBFirst)
	e.opf("ADD %s, %s, %s", rLast, rB, rBLast)
	e.opf("MOVD %s, %s", rA, rowA(0))

	for row := 1; row < b.rows; row++ {
		e.opf("ADD %s, %s, %s", rStride, rowA(row-1), rowA(row))
	}

	e.opf("MOVD %s, %s", rInner, rCount)

	b.forSlots(func(s *slot) {
		for _, reg := range s.cur {
			e.veor(reg, reg, reg)
		}
	})
}

// loop adds the products of every row of B to the sums. The main loop adds
// unroll rows per iteration, and alternates the parts. The rows that remain go
// to the first part and don't swap.
func (b *block) loop() {
	e := b.e
	loop, rest, one, finish := e.fresh("loop"), e.fresh("rest"), e.fresh("one"), e.fresh("finish")

	e.opf("CMP $%d, %s", unroll, rCount)
	e.b("LT", rest, "the number of rows of B is public")
	e.label(loop)

	for i := range unroll {
		b.step(i%b.parts, b.fused)
	}

	b.checkHome()

	e.opf("SUB $%d, %s, %s", unroll, rCount, rCount)
	e.opf("CMP $%d, %s", unroll, rCount)
	e.b("GE", loop, "the number of rows of B is public")

	e.label(rest)
	e.cbz(rCount, finish, "the number of rows of B is public")
	e.label(one)
	b.step(0, false)
	e.opf("SUBS $1, %s, %s", rCount, rCount)
	e.b("NE", one, "the number of rows of B is public")
	e.label(finish)
}

// newSlot returns the registers of one sum.
func (b *block) newSlot() slot {
	s := slot{cur: [2]int{b.take(), b.take()}, spare: [2]int{}, home: [2]int{}}
	s.home = s.cur

	if b.fused {
		s.spare = [2]int{b.take(), b.take()}
	}

	return s
}

// allocate takes the registers of the vectors of B, of the multipliers and of
// the temporaries.
func (b *block) allocate() {
	count := b.vectors // a block of rows loads the vectors of a row of B once for all of them
	if b.rows == 1 {
		count = vecsInTurn
	}

	for range count {
		v := vector{b.take(), 0}
		if b.gf16 {
			v[1] = b.take()
		}

		b.vecs = append(b.vecs, v)
	}

	for range 2 {
		b.muls.regs = append(b.muls.regs, b.take())
		b.temps.regs = append(b.temps.regs, b.take())
	}
}

// forSlots calls do for every sum.
func (b *block) forSlots(do func(*slot)) {
	for part := range b.sums {
		for row := range b.sums[part] {
			for n := range b.sums[part][row] {
				do(&b.sums[part][row][n])
			}
		}
	}
}

// checkHome fails the generator if a sum is not in its registers, which the
// loop needs it to be at the end of an iteration.
func (b *block) checkHome() {
	b.forSlots(func(s *slot) {
		if s.cur != s.home {
			b.e.failf("the sums swap an odd number of times in an iteration of the main loop")
		}
	})
}

// rowA returns the register that walks the multipliers of a row of the block.
func rowA(row int) string { return fmt.Sprintf("R%d", firstRowA+row) }

// at returns the operand of vector n of a row, from the first vector's
// register or, for the last, from the last vector's.
func (g *gen) at(n int, first, last string) string {
	if n == g.vectors-1 {
		return "0(" + last + ")"
	}

	return fmt.Sprintf("%d(%s)", n*vectorLen, first)
}

// step adds the products of one row of B to the sums of part.
func (b *block) step(part int, fuse bool) {
	e := b.e

	if b.rows == 1 {
		m := b.muls.next()
		b.loadMultiplier(m, rowA(0))

		for n := range b.vectors {
			v := b.vecs[b.turn%len(b.vecs)]
			b.turn++
			b.fetch(v, n)
			b.mulAdd(&b.sums[part][0][n], v, m, fuse)
		}
	} else {
		for n := range b.vectors {
			b.fetch(b.vecs[n], n)
		}

		for row := range b.rows {
			m := b.muls.next()
			b.loadMultiplier(m, rowA(row))

			for n := range b.vectors {
				b.mulAdd(&b.sums[part][row][n], b.vecs[n], m, fuse)
			}
		}
	}

	e.opf("ADD %s, %s, %s", rRowLen, rBFirst, rBFirst)
	e.opf("ADD %s, %s, %s", rRowLen, rBLast, rBLast)
}

// loadMultiplier loads the next multiplier of a row into register m: the
// element, copied to every byte, or the table of 16 bytes.
func (b *block) loadMultiplier(m int, ptr string) {
	if b.gf16 {
		b.e.opf("VLD1.P %d(%s), [%s]", vectorLen, ptr, vb(m))
	} else {
		b.e.opf("VLD1R.P 1(%s), [%s]", ptr, vb(m))
	}
}

// fetch loads vector n of the row of B into v, and for GF(16) splits it into
// its nibbles.
func (b *block) fetch(v vector, n int) {
	b.e.opf("FMOVQ %s, %s", b.at(n, rBFirst, rBLast), fq(v[0]))

	if b.gf16 {
		b.e.opf("VUSHR $4, %s, %s", vb(v[0]), vb(v[1]))
		b.e.opf("VAND %s, %s, %s", vb(constReg), vb(v[0]), vb(v[0]))
	}
}

// mulAdd adds the products of the vector v and the multiplier in register m to
// the sum s.
func (b *block) mulAdd(s *slot, v vector, m int, fuse bool) {
	e := b.e

	if b.gf16 {
		for half := range 2 {
			t := b.temps.next()

			e.opf("VTBL %s, [%s], %s", vb(v[half]), vb(m), vb(t))
			e.veor(t, s.cur[half], s.cur[half])
		}

		return
	}

	// The low half of the vector goes to the first register of the sum, and the
	// high half to the second.
	for half, pmull := range [2]func(x, y, dst int){e.pmull, e.pmull2} {
		dst := s.spare[half]
		if !fuse {
			dst = b.temps.next()
		}

		pmull(v[0], m, dst)

		if fuse {
			e.veor(dst, s.cur[half], dst)
		} else {
			e.veor(dst, s.cur[half], s.cur[half])
		}
	}

	if fuse {
		s.cur, s.spare = s.spare, s.cur
	}
}

// finish joins the parts of the sums, reduces them, adds them to the rows of C
// and advances to the next rows.
func (b *block) finish() {
	e := b.e

	for row := range b.rows {
		for n := range b.vectors {
			s := &b.sums[0][row][n]

			for part := 1; part < b.parts; part++ {
				for half := range 2 {
					e.veor(b.sums[part][row][n].cur[half], s.cur[half], s.cur[half])
				}
			}
		}

		// The vectors of a row can overlap, so every result is ready before the
		// first one is stored.
		for n := range b.vectors {
			b.reduce(&b.sums[0][row][n], b.at(n, rC, rCLast))
		}

		for n := range b.vectors {
			e.opf("FMOVQ %s, %s", fq(b.sums[0][row][n].cur[0]), b.at(n, rC, rCLast))
		}

		e.opf("ADD %s, %s, %s", rRowLen, rC, rC)
		e.opf("ADD %s, %s, %s", rRowLen, rCLast, rCLast)
	}
}

// reduce leaves in the first register of s the product of the sum, added to
// the vector of C at the operand c.
func (b *block) reduce(s *slot, c string) {
	e := b.e
	lo, hi := s.cur[0], s.cur[1]
	t, u := b.temps.next(), b.temps.next()

	if b.gf16 {
		e.opf("VSLI $4, %s, %s", vb(hi), vb(lo))
		e.opf("FMOVQ %s, %s", c, fq(t))
		e.veor(t, lo, lo)

		return
	}

	// The sum holds 16-bit products l + h·x^8, with h of at most 7 bits. x^8 is
	// 0x1b, and h·0x1b overflows 8 bits by h>>4 and h>>5, which the product of
	// h ^ h>>4 ^ h>>5 and 0x1b has folded in.
	e.opf("VUZP2 %s, %s, %s", vb(hi), vb(lo), vb(t))
	e.opf("VUZP1 %s, %s, %s", vb(hi), vb(lo), vb(lo))
	e.opf("VUSHR $4, %s, %s", vb(t), vb(hi))
	e.opf("VUSHR $5, %s, %s", vb(t), vb(u))
	e.veor(hi, t, t)
	e.veor(u, t, t)
	e.pmull(t, constReg, hi)
	e.pmull2(t, constReg, u)
	e.opf("VUZP1 %s, %s, %s", vb(u), vb(hi), vb(t))
	e.veor(t, lo, lo)
	e.opf("FMOVQ %s, %s", c, fq(t))
	e.veor(t, lo, lo)
}
