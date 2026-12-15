//nolint:mnd,varnamelen // the generator is made of register numbers, offsets and short operand names
package main

import (
	"fmt"
	"strings"

	"go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config
)

// The QuickSilver kernels of internal/core, ported from qs.h (fast/qs.h) as one
// kernel for each stage of a round of the circuit, so that a stage can be
// tested and profiled by itself. A stage that does field arithmetic reads and
// writes its temporaries in the work area, which is the scratch of the kernel,
// because they derive from the witness.
//
// The work area, in bytes:
//
//	0                     the 8 accumulators, 144 bytes each: an fw of 9 vectors
//	qsKeyBase             the operands that are multiplied again and again, as fk
//	qsSlotBase            the elements, 32 bytes each, as an fv
//
// A call of a stage adds its products unreduced to the accumulators, and qsFold
// reduces them into qsState.acc, once for the whole round. The caller clears the
// accumulators before the first stage.

// rKeyByte is the register that holds the address of a key byte.
const rKeyByte = "R10"

const (
	qsAccStride = 144
	qsKeyBase   = 8 * qsAccStride
	qsMaxKeys   = 80
	qsSlotBase  = qsKeyBase + qsMaxKeys*fkBytes
	qsMaxSlots  = 160
	qsWorkMax   = qsSlotBase + qsMaxSlots*fvBytes
	qsByteSize  = 257 // the size of a qsByte: 8 tags of 32 bytes and a value
	qsValueOff  = 256 // the offset of the value
	qsIdxBlock  = 160 // the size of the index tables of one Nst
	qsIdxInv    = 128 // the offset of the inverse index table in a block
)

// The registers of the stages that do field arithmetic: the operand of a product
// (a), the result (x) and a second operand (y), as a pair of registers each.
// V0 to V7 hold the masks of a byte of the witness; V15 to V31 are the field
// helpers' (field.go).
const (
	qsA = 8
	qsX = 10
	qsY = 12
)

// The indices of the constants in params.QS.Const (qs_constants.h:66-82).
const (
	constOmega  = 0
	constDelta  = 1
	constDelta2 = 2
	constGamma  = 3 // gamma1, gamma2, gamma4, gamma8
	constSbox   = 7 // sbox0 to sbox7
	constSbox8  = 15
)

// ref is a place in memory that holds an element in 32 bytes.
type ref struct {
	base string
	off  int
}

// term is a product of an element, which a stage loads, and an operand that it
// has prepared.
type term struct {
	a   ref
	key int
}

// polyTerm is a product of two polynomials, given by the slots of their
// coefficients. The coefficients of b are prepared, so b should be the shorter
// or the one that other products use again.
type polyTerm struct {
	a, b []int
}

// qsGen emits the stages of one field size and side.
type qsGen struct {
	e      *emitter
	f      *fieldGen
	k      *params.QS
	lambda int
	prove  bool
	// The allocation of slots and keys of the stage that is being emitted.
	slots, keys int
	keyAt       map[string]int
}

func newQSGen(e *emitter, lambda int, prove bool) *qsGen {
	return &qsGen{
		e: e, f: &fieldGen{e: e, lambda: lambda}, k: params.QSConstants(), lambda: lambda, prove: prove,
		slots: 0, keys: 0, keyAt: map[string]int{},
	}
}

// side returns the letter that names the kernels of a side.
func (g *qsGen) side() string {
	if g.prove {
		return "P"
	}

	return "V"
}

// begin starts a stage, with no slot or key allocated.
func (g *qsGen) begin() {
	g.slots, g.keys = 0, 0
	clear(g.keyAt)
}

// end checks that the stage fits in the work area.
func (g *qsGen) end(name string) {
	if g.slots > qsMaxSlots || g.keys > qsMaxKeys {
		g.e.failf("%s needs %d slots and %d keys", name, g.slots, g.keys)
	}
}

func (g *qsGen) slot() int {
	s := g.slots
	g.slots++

	return s
}

func slotOff(s int) int { return qsSlotBase + s*fvBytes }

func slotRef(s int) ref { return ref{"R1", slotOff(s)} }

// ld loads the element of a slot into the pair of registers lo.
func (g *qsGen) ld(lo, s int) { g.f.load32(lo, lo+1, "R1", slotOff(s)) }

// st stores the result registers in a slot.
func (g *qsGen) st(s int) { g.f.store32(qsX, qsX+1, "R1", slotOff(s)) }

// vxor writes d = a ^ b for pairs of registers.
func (g *qsGen) vxor(d, a, b int) {
	g.e.opf("VEOR %s, %s, %s", vb(a), vb(b), vb(d))

	if g.f.hasHi() {
		g.e.opf("VEOR %s, %s, %s", vb(a+1), vb(b+1), vb(d+1))
	}
}

// xor writes the slot dst = a ^ b.
func (g *qsGen) xor(dst, a, b int) {
	g.ld(qsX, a)
	g.ld(qsY, b)
	g.vxor(qsX, qsX, qsY)
	g.st(dst)
}

// memoKey prepares the element at r for products, once.
func (g *qsGen) memoKey(r ref) int {
	name := fmt.Sprintf("%s:%d", r.base, r.off)

	off, ok := g.keyAt[name]
	if ok {
		return off
	}

	off = qsKeyBase + g.keys*fkBytes
	g.keys++
	g.keyAt[name] = off
	g.f.load32(qsY, qsY+1, r.base, r.off)
	g.f.prepare(qsY, qsY+1, "R1", off)

	return off
}

// key prepares a slot for products, once.
func (g *qsGen) key(s int) int { return g.memoKey(slotRef(s)) }

// dot writes the slot dst = (the sum of the products) ^ xor, where xor is
// optional. It adds the products unreduced and reduces once.
func (g *qsGen) dot(dst int, terms []term, xor *ref) {
	f := g.f

	f.zeroW()

	for _, t := range terms {
		f.load32(qsA, qsA+1, t.a.base, t.a.off)
		f.mulAdd(qsA, qsA+1, "R1", t.key)
	}

	f.reduce(qsX, qsX+1)

	if xor != nil {
		f.load32(qsY, qsY+1, xor.base, xor.off)
		g.vxor(qsX, qsX, qsY)
	}

	g.st(dst)
}

// mulK writes the slot dst = src*K ^ xor for a prepared K, and returns dst.
func (g *qsGen) mulK(src, key, xor int) int {
	dst := g.slot()
	x := slotRef(xor)

	g.dot(dst, []term{{slotRef(src), key}}, &x)

	return dst
}

// polyProd emits the product of polynomials, summed over the terms, and keeps
// the coefficients up to maxdeg (qs.h:236-296 and 298-308). The verifier has
// only the constant term.
func (g *qsGen) polyProd(maxdeg int, terms ...polyTerm) []int {
	n := 1

	if g.prove {
		for _, t := range terms {
			n = max(n, min(len(t.a)+len(t.b)-2, maxdeg)+1)
		}
	}

	out := make([]int, n)

	for k := range n {
		var products []term

		for _, t := range terms {
			da, db := len(t.a)-1, len(t.b)-1

			for i := max(0, k-db); i <= min(da, k); i++ {
				products = append(products, term{slotRef(t.a[i]), g.key(t.b[k-i])})
			}
		}

		out[k] = g.slot()
		g.dot(out[k], products, nil)
	}

	return out
}

// selSum writes the slot dst = the sum of the table entries whose bit of the
// byte is set, where the masks of its 8 bits are in V0 to V7 (qs.h:73-85). The
// byte is the prover's witness, hence the masks.
func (g *qsGen) selSum(dst int, table ref) {
	for b := range 8 {
		g.f.load32(qsY, qsY+1, table.base, table.off+fvBytes*b)

		into := qsX
		if b > 0 {
			into = qsY
		}

		g.e.opf("VAND %s, %s, %s", vb(b), vb(qsY), vb(into))

		if g.f.hasHi() {
			g.e.opf("VAND %s, %s, %s", vb(b), vb(qsY+1), vb(into+1))
		}

		if b > 0 {
			g.vxor(qsX, qsX, qsY)
		}
	}

	g.st(dst)
}

// masks sets V0 to V7 to the masks of the 8 bits of the byte in a register: all
// ones where the bit is set.
func (g *qsGen) masks(reg string) {
	for b := range 8 {
		g.e.opf("SBFX $%d, %s, $1, R9", b, reg)
		g.e.opf("VDUP R9, %s", vd(b))
	}
}

// tower returns the slots of the 8 conjugates of a byte from the slots of the 8
// tags of its bits (qs.h:288-318): it first moves to the tower basis, with the
// rows of qs_tower_rows.
func (g *qsGen) tower(tags [8]int) [8]int {
	var u, a, a1, x [8]int

	var b [2][4]int

	rows := g.k.TowerRows

	for k := range u {
		u[k] = g.slot()

		first := true

		for i := range tags {
			if rows[k]>>i&1 == 0 {
				continue
			}

			if first {
				g.ld(qsX, tags[i])

				first = false

				continue
			}

			g.ld(qsY, tags[i])
			g.vxor(qsX, qsX, qsY)
		}

		if first {
			g.e.opf("VEOR %s, %s, %s", vb(qsX), vb(qsX), vb(qsX))
			g.e.opf("VEOR %s, %s, %s", vb(qsX+1), vb(qsX+1), vb(qsX+1))
		}

		g.st(u[k])
	}

	constKey := func(idx int) int { return g.memoKey(ref{"R2", fvBytes * idx}) }

	for i := range 4 {
		a[i] = g.mulK(u[2*i+1], constKey(constOmega), u[2*i])
		a1[i] = g.slot()
		g.xor(a1[i], a[i], u[2*i+1])
	}

	for h := range 2 {
		b[h][0] = g.mulK(a[2*h+1], constKey(constDelta), a[2*h])
		b[h][1] = g.mulK(a1[2*h+1], constKey(constDelta2), a1[2*h])
		b[h][2] = g.slot()
		g.xor(b[h][2], b[h][0], a[2*h+1])
		b[h][3] = g.slot()
		g.xor(b[h][3], b[h][1], a1[2*h+1])
	}

	for i := range 4 {
		x[i] = g.mulK(b[1][i], constKey(constGamma+i), b[0][i])
		x[i+4] = g.slot()
		g.xor(x[i+4], x[i], b[1][i])
	}

	return x
}

// conj returns the polynomials of conjugates from j0 to 7: the tag and, for the
// prover, the value, selected with the masks in V0 to V7 from the table of
// Conjugates in R3 (qs.h:320-340).
func (g *qsGen) conj(x [8]int, j0 int) [8][]int {
	var r [8][]int

	for j := j0; j < 8; j++ {
		r[j] = []int{x[j]}

		if g.prove {
			c1 := g.slot()
			g.selSum(c1, ref{"R3", fvBytes * 8 * j})

			r[j] = append(r[j], c1)
		}
	}

	return r
}

// sbox returns the polynomial of the S-box constraint of the byte whose
// conjugates are x, without the constant 0x63 that the caller adds for the
// verifier (qs.h:431-460).
func (g *qsGen) sbox(x [8]int) []int {
	var prod1, sum1 [4][]int

	var prod2, sum2 [2][]int

	conj := g.conj(x, 0)

	for i := range 4 {
		prod1[i] = g.polyProd(2, polyTerm{conj[2*i], conj[2*i+1]})

		s0 := g.slot()
		odd := g.memoKey(ref{"R2", fvBytes * (constSbox + 2*i)})
		even := g.memoKey(ref{"R2", fvBytes * (constSbox + 2*i + 1)})

		g.dot(s0, []term{{slotRef(x[2*i+1]), odd}, {slotRef(x[2*i]), even}}, nil)

		sum1[i] = []int{s0}

		if g.prove {
			s1 := g.slot()
			g.selSum(s1, ref{"R4", fvBytes * 8 * i})

			sum1[i] = append(sum1[i], s1)
		}
	}

	for i := range 2 {
		prod2[i] = g.polyProd(4, polyTerm{prod1[2*i], prod1[2*i+1]})
		sum2[i] = g.polyProd(3, polyTerm{sum1[2*i], prod1[2*i+1]}, polyTerm{sum1[2*i+1], prod1[2*i]})
	}

	return g.polyProd(6, polyTerm{prod2[1], sum2[0]}, polyTerm{prod2[0], sum2[1]})
}

// inverseSbox returns the polynomial of the inverse S-box constraint of a byte,
// the product of the conjugates 1 to 7 of its input (qs.h:462-479).
func (g *qsGen) inverseSbox(x [8]int) []int {
	conj := g.conj(x, 1)

	a := g.polyProd(2, polyTerm{conj[1], conj[2]})
	b := g.polyProd(2, polyTerm{conj[3], conj[4]})
	c := g.polyProd(2, polyTerm{conj[5], conj[6]})
	ab := g.polyProd(4, polyTerm{a, b})
	cc := g.polyProd(3, polyTerm{c, conj[7]})

	return g.polyProd(6, polyTerm{ab, cc})
}

// absorb adds the product of the element at a and the prepared key to
// accumulator j, unreduced.
func (g *qsGen) absorb(j int, a ref, key int) {
	f := g.f

	for i := range f.parts() {
		g.e.opf("FMOVQ %d(R1), %s", j*qsAccStride+16*i, fq(fw(i)))
	}

	f.load32(qsA, qsA+1, a.base, a.off)
	f.mulAdd(qsA, qsA+1, "R1", key)

	for i := range f.parts() {
		g.e.opf("FMOVQ %s, %d(R1)", fq(fw(i)), j*qsAccStride+16*i)
	}
}

// absorb7 adds the polynomial p, times the weight with the prepared key, to the
// accumulators 0 to 6 (qs.h:415-428). The verifier has only the constant term.
func (g *qsGen) absorb7(p []int, key int) {
	for j, s := range p {
		g.absorb(j, slotRef(s), key)
	}
}

// idxTable sets dst to the index table of the Nst in a register, plus off.
func (g *qsGen) idxTable(nst, dst string, off int) {
	e := g.e

	e.opf("MOVD $qsIdx<>(SB), %s", dst)
	e.opf("SUB $4, %s, R10", nst)
	e.opf("LSR $1, R10, R10")
	e.opf("MOVD $%d, R11", qsIdxBlock)
	e.opf("MUL R11, R10, R10")
	e.opf("ADD R10, %s, %s", dst, dst)

	if off != 0 {
		e.opf("ADD $%d, %s, %s", off, dst, dst)
	}
}

// loop writes the end of the loop of the bytes, whose count is in R6.
func (g *qsGen) loop() {
	g.e.opf("SUBS $1, R6, R6")
	g.e.b("NE", "byte", "the byte count is public")
}

// fwd emits the stage of the forward S-boxes of the state bytes of a round:
// qsFwd<lambda><side>(s, work, kc, kj, kp, k0, nst) (qs.h:660-707).
//
//nolint:funlen // the straight-line text of one kernel
func (g *qsGen) fwd() {
	e, f := g.e, g.f
	name := fmt.Sprintf("qsFwd%d%s", g.lambda, g.side())
	fn := e.text(name, ptr("s"), ptr("work"), ptr("kc"), ptr("kj"), ptr("kp"), num("k0"), num("nst"))

	g.begin()
	e.load(fn, "s", "R0")
	e.load(fn, "work", "R1")
	e.load(fn, "kc", "R2")
	e.load(fn, "kj", "R3")
	e.load(fn, "kp", "R4")
	e.load(fn, "k0", "R5")
	e.load(fn, "nst", "R6")

	e.opf("ADD R5<<5, R0, R5")
	e.opf("ADD $qsState_weight, R5, R5")
	g.idxTable("R6", "R7", 0)
	e.opf("LSL $2, R6, R6")
	e.opf("ADD $qsState_state, R0, R8")
	f.setup()

	// The constants are prepared once, before the loop.
	conjKey := g.memoKey(ref{"R3", fvBytes})

	for idx := range constSbox + 8 {
		g.memoKey(ref{"R2", fvBytes * idx})
	}

	e.label("byte")

	if g.prove {
		e.opf("MOVBU %d(R8), R15", qsValueOff)
		g.masks("R15")
	}

	var tags [8]int

	for i := range tags {
		tags[i] = g.slot()

		f.load(qsX, qsX+1, "R8", fvBytes*i)
		g.st(tags[i])
	}

	x := g.tower(tags)
	res := g.sbox(x)

	// The weights of the 4 constraints that go through the S-box:
	// kw = (w0+w1)*conj(0,1) + w1+w2+w3.
	e.opf("MOVWU.P 4(R7), R10")

	for c := range 4 {
		e.opf("UBFX $%d, R10, $8, R%d", 8*c, 11+c)
		e.opf("ADD R%d<<5, R5, R%d", 11+c, 11+c)
	}

	wt := func(c int) ref { return ref{fmt.Sprintf("R%d", 11+c), 0} }

	s1, s2 := g.slot(), g.slot()

	f.load32(qsX, qsX+1, wt(0).base, 0)
	f.load32(qsY, qsY+1, wt(1).base, 0)
	g.vxor(qsX, qsX, qsY)
	g.st(s1)
	f.load32(qsX, qsX+1, wt(1).base, 0)
	f.load32(qsY, qsY+1, wt(2).base, 0)
	g.vxor(qsX, qsX, qsY)
	f.load32(qsY, qsY+1, wt(3).base, 0)
	g.vxor(qsX, qsX, qsY)
	g.st(s2)

	kw := g.mulK(s1, conjKey, s2)
	kwKey := g.key(kw)

	if !g.prove {
		g.absorb(7, ref{"R2", fvBytes * constSbox8}, kwKey)
	}

	g.absorb7(res, kwKey)

	e.opf("ADD $%d, R8, R8", qsByteSize)
	g.loop()
	e.opf("RET")
	g.end(name)
}

// inv emits the stage of the inverse S-boxes of the shifted bytes of a round:
// qsInv<lambda><side>(s, work, kj, k0, nst) (qs.h:709-740).
//
//nolint:funlen // the straight-line text of one kernel
func (g *qsGen) inv() {
	e, f := g.e, g.f
	name := fmt.Sprintf("qsInv%d%s", g.lambda, g.side())
	fn := e.text(name, ptr("s"), ptr("work"), ptr("kc"), ptr("kj"), num("k0"), num("nst"))

	g.begin()
	e.load(fn, "s", "R0")
	e.load(fn, "work", "R1")
	e.load(fn, "kc", "R2")
	e.load(fn, "kj", "R3")
	e.load(fn, "k0", "R5")
	e.load(fn, "nst", "R6")

	e.opf("ADD R5<<5, R0, R5")
	e.opf("ADD $qsState_weight, R5, R5")
	g.idxTable("R6", "R7", qsIdxInv)
	e.opf("LSL $2, R6, R6")
	e.opf("ADD $qsState_shifted, R0, R8")
	e.opf("ADD $qsState_delta, R0, R15")
	f.setup()

	for idx := range constGamma + 4 {
		g.memoKey(ref{"R2", fvBytes * idx})
	}

	e.label("byte")

	if g.prove {
		// x.v = rotl(v, 1) ^ rotl(v, 3) ^ rotl(v, 6) ^ 0x05
		e.opf("MOVBU %d(R8), R12", qsValueOff)
		e.opf("ORR R12<<8, R12, R12")
		e.opf("UBFX $7, R12, $8, R13")
		e.opf("UBFX $5, R12, $8, R14")
		e.opf("EOR R14, R13, R13")
		e.opf("UBFX $2, R12, $8, R14")
		e.opf("EOR R14, R13, R13")
		e.opf("EOR $5, R13, R13")
		g.masks("R13")
	}

	// The tags of the byte before the affine map is undone: x.t[i] is the sum of
	// y.t[i+7], y.t[i+5] and y.t[i+2], and the verifier adds delta to x.t[0] and
	// x.t[2], the tags of the constant 0x05.
	var tags [8]int

	for i := range tags {
		tags[i] = g.slot()

		f.load(qsX, qsX+1, "R8", fvBytes*((i+7)%8))
		f.load(qsY, qsY+1, "R8", fvBytes*((i+5)%8))
		g.vxor(qsX, qsX, qsY)
		f.load(qsY, qsY+1, "R8", fvBytes*((i+2)%8))
		g.vxor(qsX, qsX, qsY)

		if !g.prove && (i == 0 || i == 2) {
			f.load(qsY, qsY+1, "R15", 0)
			g.vxor(qsX, qsX, qsY)
		}

		g.st(tags[i])
	}

	res := g.inverseSbox(g.tower(tags))

	e.opf("MOVBU.P 1(R7), R10")
	e.opf("ADD R10<<5, R5, R10")

	wl := g.slot()

	f.load32(qsX, qsX+1, "R10", 0)
	g.st(wl)
	g.absorb7(res, g.key(wl))

	e.opf("ADD $%d, R8, R8", qsByteSize)
	g.loop()
	e.opf("RET")
	g.end(name)
}

// keyLift emits the stage of the key contributions of a round of a cipher with a
// key schedule: qsKeys<lambda>(s, work, kj, k0, nst, keyIdx), in which keyIdx is
// the index of the first byte of the round key in qsState.keys (qs.h:709-740).
// The tag of a key byte's first conjugate, times the weight, goes to
// accumulator 6, for both sides.
func (g *qsGen) keyLift() {
	e, f := g.e, g.f
	name := fmt.Sprintf("qsKeys%d", g.lambda)
	fn := e.text(name, ptr("s"), ptr("work"), ptr("kj"), num("k0"), num("nst"), num("keyIdx"))

	g.begin()
	e.load(fn, "s", "R0")
	e.load(fn, "work", "R1")
	e.load(fn, "kj", "R3")
	e.load(fn, "k0", "R5")
	e.load(fn, "nst", "R6")
	e.load(fn, "keyIdx", "R8")

	e.opf("ADD R5<<5, R0, R5")
	e.opf("ADD $qsState_weight, R5, R5")
	e.opf("LSL $2, R6, R6")
	e.opf("MOVD $%d, R10", qsByteSize)
	e.opf("MUL R10, R8, R8")
	e.opf("ADD R0, R8, R8")
	e.opf("ADD $qsState_keys, R8, R8")
	f.setup()

	var terms []term

	for b := 1; b < 8; b++ {
		terms = append(terms, term{ref{"R8", fvBytes * b}, g.memoKey(ref{"R3", fvBytes * b})})
	}

	e.label("byte")

	t0 := g.slot()
	tag0 := ref{"R8", 0}

	g.dot(t0, terms, &tag0)
	g.absorb(6, slotRef(t0), g.memoKey(ref{"R5", 0}))
	e.opf("ADD $%d, R8, R8", qsByteSize)
	e.opf("ADD $%d, R5, R5", fvBytes)
	g.loop()
	e.opf("RET")
	g.end(name)
}

// keyEM emits the stage of the key contributions of a round for the verifier
// of an EM set, whose round keys are public: qsKeysEM<lambda>(s, work, kj, k0,
// nst, keyIdx). The key byte, times the weight, goes to accumulator 7.
func (g *qsGen) keyEM() {
	e, f := g.e, g.f
	name := fmt.Sprintf("qsKeysEM%d", g.lambda)
	fn := e.text(name, ptr("s"), ptr("work"), ptr("kj"), num("k0"), num("nst"), num("keyIdx"))

	g.begin()
	e.load(fn, "s", "R0")
	e.load(fn, "work", "R1")
	e.load(fn, "kj", "R3")
	e.load(fn, "k0", "R5")
	e.load(fn, "nst", "R6")
	e.load(fn, "keyIdx", "R8")

	e.opf("ADD R5<<5, R0, R5")
	e.opf("ADD $qsState_weight, R5, R5")
	e.opf("LSL $2, R6, R6")
	e.opf("ADD R0, R8, R8")
	e.opf("ADD $qsState_rkBytes, R8, R8")
	f.setup()

	e.label("byte")
	e.opf("MOVBU.P 1(R8), R10")
	g.masks("R10")

	t := g.slot()

	g.selSum(t, ref{"R3", 0})
	g.absorb(7, slotRef(t), g.memoKey(ref{"R5", 0}))
	e.opf("ADD $%d, R5, R5", fvBytes)
	g.loop()
	e.opf("RET")
	g.end(name)
}

// fold emits qsFold<lambda>(work, acc), which reduces the 8 accumulators and
// adds them to qsState.acc.
func (g *qsGen) fold() {
	e, f := g.e, g.f
	name := fmt.Sprintf("qsFold%d", g.lambda)
	fn := e.text(name, ptr("work"), ptr("acc"))

	e.load(fn, "work", "R1")
	e.load(fn, "acc", "R2")
	f.setup()

	for j := range 8 {
		for i := range f.parts() {
			e.opf("FMOVQ %d(R1), %s", j*qsAccStride+16*i, fq(fw(i)))
		}

		f.reduce(qsX, qsX+1)
		f.load32(qsY, qsY+1, "R2", fvBytes*j)
		g.vxor(qsX, qsX, qsY)
		g.storeTag(qsX, "R2", fvBytes*j)
	}

	e.opf("RET")
}

// storeTag stores the pair of registers lo as 32 bytes at off(base), with zeros
// past the field size.
func (g *qsGen) storeTag(lo int, base string, off int) {
	g.e.opf("FMOVQ %s, %d(%s)", fq(lo), off, base)

	if g.f.hasHi() {
		g.e.opf("FMOVQ %s, %d(%s)", fq(lo+1), off+16, base)
	} else {
		g.e.opf("FMOVQ %s, %d(%s)", fq(regZeroF), off+16, base)
	}
}

// shiftLoad emits qsShiftLoad<lambda>(s, rows, w, first, nst, prove), which
// loads the shifted bytes first+i of the witness, with their tags from rows
// (qs.h:166-175).
func (g *qsGen) shiftLoad() {
	e, f := g.e, g.f
	lb := g.lambda / 8
	name := fmt.Sprintf("qsShiftLoad%d", g.lambda)
	fn := e.text(name, ptr("s"), ptr("rows"), ptr("w"), num("first"), num("nst"), num("prove"))

	e.load(fn, "s", "R0")
	e.load(fn, "rows", "R3")
	e.load(fn, "w", "R4")
	e.load(fn, "first", "R5")
	e.load(fn, "nst", "R6")
	e.load(fn, "prove", "R7")

	e.opf("LSL $2, R6, R6")
	e.opf("ADD $qsState_shifted, R0, R8")
	e.opf("VEOR %s, %s, %s", vb(regZeroF), vb(regZeroF), vb(regZeroF))
	e.opf("MOVD $%d, R10", 8*lb)
	e.opf("MUL R10, R5, R10")
	e.opf("ADD R10, R3, R3")
	e.opf("ADD R5, R4, R4")

	e.label("byte")

	for k := range 8 {
		f.load(0, 1, "R3", k*lb)
		g.storeTag(0, "R8", fvBytes*k)
	}

	e.opf("MOVD $0, R9")
	e.cbz("R7", "noValue", "the side is public")
	e.opf("MOVBU (R4), R9")
	e.label("noValue")
	e.opf("MOVB R9, %d(R8)", qsValueOff)
	e.opf("ADD $%d, R3, R3", 8*lb)
	e.opf("ADD $1, R4, R4")
	e.opf("ADD $%d, R8, R8", qsByteSize)
	g.loop()
	e.opf("RET")
}

// mix emits qsMix(s, nst), the linear step of a round: for each column of the
// shifted bytes a, the state byte of row r is a[r] + sum(a) + 2*a[r] +
// 2*a[r+1], where 2*a is qbXtime (qs.h:177-195 and 131-141). The tags of the 8
// bits of the 4 bytes go through the registers one bit at a time. It doesn't
// depend on the field, since a tag is 32 bytes whatever the field's size.
//
//nolint:cyclop,funlen // the straight-line text of one kernel, with the cases of the 8 tags
func mix(e *emitter) {
	fn := e.text("qsMix", ptr("s"), num("nst"))

	// The rows of the column: R10 to R13 for the shifted bytes, R14, R15, R19 and
	// R20 for the state bytes.
	srcRow := func(r int) string { return fmt.Sprintf("R%d", 10+r) }
	dstRow := func(r int) string { return fmt.Sprintf("R%d", []int{14, 15, 19, 20}[r]) }

	e.load(fn, "s", "R0")
	e.load(fn, "nst", "R6")

	for r := range 4 {
		e.opf("ADD $qsState_shifted+%d, R0, %s", qsByteSize*r, srcRow(r))
		e.opf("ADD $qsState_state+%d, R0, %s", qsByteSize*r, dstRow(r))
	}

	e.opf("MOVD $0x1b, R25")
	e.label("column")

	// The registers of the bit k: V0 to V7 hold a[r].t[k], V8 to V15 the tag of
	// 2*a[r], V16 the sum, V18 a temporary, as pairs of 16 bytes.
	for k := range 8 {
		for r := range 4 {
			e.opf("FLDPQ %d(%s), (F%d, F%d)", fvBytes*k, srcRow(r), 2*r, 2*r+1)
		}

		for r := range 4 {
			d := 8 + 2*r

			switch k {
			case 0, 2, 5, 6, 7:
				// The tags that only move.
				e.opf("FLDPQ %d(%s), (F%d, F%d)", fvBytes*((k+7)%8), srcRow(r), d, d+1)
			default:
				// The tags 1, 3 and 4 add the top tag.
				e.opf("FLDPQ %d(%s), (F18, F19)", fvBytes*map[int]int{1: 0, 3: 2, 4: 3}[k], srcRow(r))
				e.opf("FLDPQ %d(%s), (F%d, F%d)", fvBytes*7, srcRow(r), d, d+1)
				e.opf("VEOR %s, %s, %s", vb(d), vb(18), vb(d))
				e.opf("VEOR %s, %s, %s", vb(d+1), vb(19), vb(d+1))
			}
		}

		e.opf("VEOR %s, %s, %s", vb(0), vb(2), vb(16))
		e.opf("VEOR %s, %s, %s", vb(1), vb(3), vb(17))
		e.opf("VEOR %s, %s, %s", vb(4), vb(16), vb(16))
		e.opf("VEOR %s, %s, %s", vb(5), vb(17), vb(17))
		e.opf("VEOR %s, %s, %s", vb(6), vb(16), vb(16))
		e.opf("VEOR %s, %s, %s", vb(7), vb(17), vb(17))

		for r := range 4 {
			next := 8 + 2*((r+1)%4)

			e.opf("VEOR %s, %s, %s", vb(2*r), vb(16), vb(18))
			e.opf("VEOR %s, %s, %s", vb(2*r+1), vb(17), vb(19))
			e.opf("VEOR %s, %s, %s", vb(18), vb(8+2*r), vb(18))
			e.opf("VEOR %s, %s, %s", vb(19), vb(9+2*r), vb(19))
			e.opf("VEOR %s, %s, %s", vb(18), vb(next), vb(18))
			e.opf("VEOR %s, %s, %s", vb(19), vb(next+1), vb(19))
			e.opf("FSTPQ (F18, F19), %d(%s)", fvBytes*k, dstRow(r))
		}
	}

	// The values, which are the same sums on bytes: a[r] in R21 to R24, 2*a[r]
	// in R2 to R5 and the sum in R7.
	for r := range 4 {
		e.opf("MOVBU %d(%s), R%d", qsValueOff, srcRow(r), 21+r)
		e.opf("UBFX $7, R%d, $1, R9", 21+r)
		e.opf("NEG R9, R9")
		e.opf("AND R25, R9, R9")
		e.opf("LSL $1, R%d, R%d", 21+r, 2+r)
		e.opf("AND $255, R%d, R%d", 2+r, 2+r)
		e.opf("EOR R9, R%d, R%d", 2+r, 2+r)
	}

	e.opf("EOR R22, R21, R7")
	e.opf("EOR R23, R7, R7")
	e.opf("EOR R24, R7, R7")

	for r := range 4 {
		e.opf("EOR R%d, R7, R9", 21+r)
		e.opf("EOR R%d, R9, R9", 2+r)
		e.opf("EOR R%d, R9, R9", 2+(r+1)%4)
		e.opf("MOVB R9, %d(%s)", qsValueOff, dstRow(r))
	}

	for r := range 4 {
		e.opf("ADD $%d, %s, %s", 4*qsByteSize, srcRow(r), srcRow(r))
		e.opf("ADD $%d, %s, %s", 4*qsByteSize, dstRow(r), dstRow(r))
	}

	e.opf("SUBS $1, R6, R6")
	e.b("NE", "column", "the column count is public")
	e.opf("RET")
}

// addKey emits qsAddKey(s, dst, src, n, keyIdx, em, prove), which sets the n
// bytes at dst to those at src plus the round key bytes from keyIdx: for a
// cipher with a key schedule, the circuit bytes of qsState.keys (qs.h:131-141);
// for EM, the public bytes of qsState.rkBytes, whose tags the verifier adds
// delta to, bit by bit (qs.h:144-156). dst may be src. It doesn't depend on the
// field, since a tag is 32 bytes whatever the field's size.
//
//nolint:funlen // the straight-line text of one kernel
func addKey(e *emitter) {
	fn := e.text("qsAddKey", ptr("s"), ptr("dst"), ptr("src"), num("n"), num("keyIdx"), num("em"), num("prove"))

	e.load(fn, "s", "R0")
	e.load(fn, "dst", "R1")
	e.load(fn, "src", "R2")
	e.load(fn, "n", "R3")
	e.load(fn, "keyIdx", "R4")
	e.load(fn, "em", "R5")
	e.load(fn, "prove", "R6")

	e.opf("MOVD $%d, R10", qsByteSize)
	e.opf("MUL R10, R4, R7")
	e.opf("ADD R0, R7, R7")
	e.opf("ADD $qsState_keys, R7, R7")
	e.opf("ADD R0, R4, R8")
	e.opf("ADD $qsState_rkBytes, R8, R8")
	e.opf("ADD $qsState_delta, R0, R11")
	e.opf("FLDPQ (R11), (F28, F29)")
	e.cbz("R5", "keys", "the cipher is public")
	e.cbz("R6", "verify", "the side is public")

	// EM, prover: only the values change.
	e.label("prove")
	e.opf("MOVBU.P 1(R8), R9")

	for k := range 8 {
		e.opf("FLDPQ %d(R2), (F0, F1)", fvBytes*k)
		e.opf("FSTPQ (F0, F1), %d(R1)", fvBytes*k)
	}

	e.opf("MOVBU %d(R2), R10", qsValueOff)
	e.opf("EOR R9, R10, R10")
	e.opf("MOVB R10, %d(R1)", qsValueOff)
	e.opf("ADD $%d, R1, R1", qsByteSize)
	e.opf("ADD $%d, R2, R2", qsByteSize)
	e.opf("SUBS $1, R3, R3")
	e.b("NE", "prove", "the byte count is public")
	e.opf("RET")

	// EM, verifier: the tag of bit k adds delta if the bit of the key is set.
	e.label("verify")
	e.opf("MOVBU.P 1(R8), R9")

	for k := range 8 {
		e.opf("SBFX $%d, R9, $1, R10", k)
		e.opf("VDUP R10, %s", vd(4))
		e.opf("VAND %s, %s, %s", vb(4), vb(28), vb(5))
		e.opf("VAND %s, %s, %s", vb(4), vb(29), vb(6))
		e.opf("FLDPQ %d(R2), (F0, F1)", fvBytes*k)
		e.opf("VEOR %s, %s, %s", vb(0), vb(5), vb(0))
		e.opf("VEOR %s, %s, %s", vb(1), vb(6), vb(1))
		e.opf("FSTPQ (F0, F1), %d(R1)", fvBytes*k)
	}

	e.opf("MOVBU %d(R2), R10", qsValueOff)
	e.opf("EOR R9, R10, R10")
	e.opf("MOVB R10, %d(R1)", qsValueOff)
	e.opf("ADD $%d, R1, R1", qsByteSize)
	e.opf("ADD $%d, R2, R2", qsByteSize)
	e.opf("SUBS $1, R3, R3")
	e.b("NE", "verify", "the byte count is public")
	e.opf("RET")

	// A cipher with a key schedule: the key's circuit bytes.
	e.label("keys")

	for k := range 8 {
		e.opf("FLDPQ %d(R2), (F0, F1)", fvBytes*k)
		e.opf("FLDPQ %d(R7), (F2, F3)", fvBytes*k)
		e.opf("VEOR %s, %s, %s", vb(0), vb(2), vb(0))
		e.opf("VEOR %s, %s, %s", vb(1), vb(3), vb(1))
		e.opf("FSTPQ (F0, F1), %d(R1)", fvBytes*k)
	}

	e.opf("MOVBU %d(R2), R10", qsValueOff)
	e.opf("MOVBU %d(R7), R9", qsValueOff)
	e.opf("EOR R9, R10, R10")
	e.opf("MOVB R10, %d(R1)", qsValueOff)
	e.opf("ADD $%d, R1, R1", qsByteSize)
	e.opf("ADD $%d, R2, R2", qsByteSize)
	e.opf("ADD $%d, R7, R7", qsByteSize)
	e.opf("SUBS $1, R3, R3")
	e.b("NE", "keys", "the byte count is public")
	e.opf("RET")
}

// horner emits qsHorner<lambda><side>(rows, ell, pts, d, delta, work), which
// evaluates the ell rows at the 4 points of qsState.pts by Horner's rule
// (qs.h:540-566, proof.h:43-50). The 4 results are the accumulators of the 4
// streams, at recAcc of each record of work, which the caller reads. The rows
// go through the blocks of voleHash, 8 at a time with one reduction, after the
// ell%8 rows at the front, which go one at a time. The verifier first adds
// delta to the row of every witness bit that d has set, in place.
//
//nolint:funlen // the straight-line text of one kernel
func (g *qsGen) horner() {
	e, f := g.e, g.f
	gf := newGFGen(e, g.lambda)
	name := fmt.Sprintf("qsHorner%d%s", g.lambda, g.side())
	fn := e.text(name, ptr("rows"), num("ell"), ptr("pts"), ptr("d"), ptr("delta"), ptr("work"))

	gf.streams = 4

	e.load(fn, "rows", "R1")
	e.load(fn, "ell", "R3")
	e.load(fn, "pts", "R2")
	e.load(fn, "d", "R6")
	e.load(fn, "delta", "R5")
	e.load(fn, "work", "R4")
	f.setup()

	if !g.prove {
		f.load(0, 1, "R5", 0)
		e.opf("MOVD R1, R12")
		e.opf("MOVD $0, R13")
		e.opf("MOVD R3, R14")
		e.label("mask")
		e.opf("LSR $3, R13, R15")
		e.opf("MOVBU (R6)(R15), R15")
		e.opf("AND $7, R13, R9")
		e.opf("LSR R9, R15, R15")
		e.opf("AND $1, R15, R15")
		e.opf("NEG R15, R15")
		e.opf("VDUP R15, %s", vd(2))
		e.opf("VAND %s, %s, %s", vb(2), vb(0), vb(3))

		if f.hasHi() {
			e.opf("VAND %s, %s, %s", vb(2), vb(1), vb(4))
		}

		f.load(5, 6, "R12", 0)
		g.vxor(5, 5, 3)
		f.store(5, 6, "R12", 0)
		e.opf("ADD $%d, R12, R12", gf.lb)
		e.opf("ADD $1, R13, R13")
		e.opf("SUBS $1, R14, R14")
		e.b("NE", "mask", "the row count is public")
	}

	// The powers 1 to 8 of each point as keys, and the accumulators cleared.
	e.opf("MOVD R4, R10")
	e.opf("MOVD R2, R12")
	e.opf("MOVD $%d, R11", gf.streams)
	e.label("powers")
	f.load(0, 1, "R12", 0)
	f.prepare(0, 1, "R10", recFK)
	e.opf("VMOV %s, %s", vb(0), vb(2))
	e.opf("VMOV %s, %s", vb(1), vb(3))

	for k := 2; k <= 8; k++ {
		f.zeroW()
		f.mulAdd(2, 3, "R10", recFK)
		f.reduce(qsX, qsX+1)
		e.opf("VMOV %s, %s", vb(qsX), vb(2))
		e.opf("VMOV %s, %s", vb(qsX+1), vb(3))
		f.prepare(2, 3, "R10", recFK+(k-1)*fkBytes)
	}

	e.opf("FSTPQ (%s, %s), %d(R10)", fq(regZeroF), fq(regZeroF), recAcc)
	e.opf("ADD $%d, R10, R10", recSize)
	e.opf("ADD $%d, R12, R12", fvBytes)
	e.opf("SUBS $1, R11, R11")
	e.b("NE", "powers", "the stream count is public")

	// The first ell%8 rows, one at a time: acc = acc*z + row.
	e.opf("AND $7, R3, R7")
	e.opf("LSR $3, R3, R8")
	e.cbz("R7", "blocks", "the row count is public")
	e.label("head")
	gf.streamLoop(e.fresh("streams"), func() {
		f.load32(0, 1, "R10", recAcc)
		f.zeroW()
		f.mulAdd(0, 1, "R10", recFK)
		f.reduce(qsX, qsX+1)
		f.load(2, 3, "R1", 0)
		g.vxor(qsX, qsX, 2)
		f.store32(qsX, qsX+1, "R10", recAcc)
	})
	e.opf("ADD $%d, R1, R1", gf.lb)
	e.opf("SUBS $1, R7, R7")
	e.b("NE", "head", "the row count is public")

	e.label("blocks")
	e.cbz("R8", "done", "the block count is public")
	e.label("block")
	gf.rowsBlock("R1", gf.lb)
	e.opf("ADD $%d, R1, R1", 8*gf.lb)
	e.opf("SUBS $1, R8, R8")
	e.b("NE", "block", "the block count is public")
	e.label("done")
	e.opf("RET")
}

// keySched emits the stage of the key schedule's S-boxes:
// qsKS<lambda><side>(s, work, kj, idx, n). For each of the n S-boxes it takes
// the byte x = keys[idx[i]] and the byte tmp[i] before the affine map, and
// absorbs the constraints x2*y1 and x1*y2, where x1 and x2 are the first two
// conjugates of x and y1 and y2 those of y, the byte after the affine map is
// undone (qs.h:568-620). The weights are those of constraints 1+2i and 2+2i.
//
//nolint:cyclop,funlen // the straight-line text of one kernel
func (g *qsGen) keySched() {
	e, f := g.e, g.f
	name := fmt.Sprintf("qsKS%d%s", g.lambda, g.side())
	fn := e.text(name, ptr("s"), ptr("work"), ptr("kj"), ptr("idx"), num("n"))

	g.begin()
	e.load(fn, "s", "R0")
	e.load(fn, "work", "R1")
	e.load(fn, "kj", "R3")
	e.load(fn, "idx", "R4")
	e.load(fn, "n", "R6")

	e.opf("ADD $qsState_weight+%d, R0, R5", fvBytes)
	e.opf("ADD $qsState_keys, R0, R8")
	e.opf("ADD $qsState_tmp, R0, R12")
	e.opf("ADD $qsState_delta, R0, R15")
	f.setup()

	// The tags of the conjugates 0 and 1 of the other bits, as keys.
	var lift [2][]term

	for j := range 2 {
		for b := 1; b < 8; b++ {
			lift[j] = append(lift[j], term{ref{rKeyByte, fvBytes * b}, g.memoKey(ref{"R3", fvBytes * (8*j + b)})})
		}
	}

	e.label("byte")
	e.opf("MOVBU.P 1(R4), R10")
	e.opf("MOVD $%d, R11", qsByteSize)
	e.opf("MUL R11, R10, R10")
	e.opf("ADD R8, R10, R10")

	// x1 and x2: conjugates 0 and 1 of the key byte.
	var x1, x2, y1, y2 []int

	for j, dst := range []*[]int{&x1, &x2} {
		tag := ref{"R10", 0}
		t0 := g.slot()

		g.dot(t0, lift[j], &tag)

		*dst = []int{t0}
	}

	if g.prove {
		e.opf("MOVBU %d(R10), R13", qsValueOff)
		g.masks("R13")

		for j, dst := range []*[]int{&x1, &x2} {
			t1 := g.slot()

			g.selSum(t1, ref{"R3", fvBytes * 8 * j})

			*dst = append(*dst, t1)
		}
	}

	// y: the byte before the affine map is undone.
	var tags [8]int

	for i := range tags {
		tags[i] = g.slot()

		f.load(qsX, qsX+1, "R12", fvBytes*((i+7)%8))
		f.load(qsY, qsY+1, "R12", fvBytes*((i+5)%8))
		g.vxor(qsX, qsX, qsY)
		f.load(qsY, qsY+1, "R12", fvBytes*((i+2)%8))
		g.vxor(qsX, qsX, qsY)

		if !g.prove && (i == 0 || i == 2) {
			f.load(qsY, qsY+1, "R15", 0)
			g.vxor(qsX, qsX, qsY)
		}

		g.st(tags[i])
	}

	for j, dst := range []*[]int{&y1, &y2} {
		var terms []term

		for b := 1; b < 8; b++ {
			terms = append(terms, term{slotRef(tags[b]), g.memoKey(ref{"R3", fvBytes * (8*j + b)})})
		}

		t0 := g.slot()
		tag0 := slotRef(tags[0])

		g.dot(t0, terms, &tag0)

		*dst = []int{t0}
	}

	if g.prove {
		// y.v = rotl(v, 1) ^ rotl(v, 3) ^ rotl(v, 6) ^ 0x05
		e.opf("MOVBU %d(R12), R13", qsValueOff)
		g.rotMix("R13", "R14")
		g.masks("R14")

		for j, dst := range []*[]int{&y1, &y2} {
			t1 := g.slot()

			g.selSum(t1, ref{"R3", fvBytes * 8 * j})

			*dst = append(*dst, t1)
		}
	}

	a := g.polyProd(1, polyTerm{x2, y1})
	b := g.polyProd(1, polyTerm{x1, y2})

	// The linear coefficient: the product's, which only the prover has, plus the
	// tag of the factor that the other side's constant multiplies.
	la, lb := x1[0], y1[0]

	if g.prove {
		la, lb = g.slot(), g.slot()

		g.xor(la, a[1], x1[0])
		g.xor(lb, b[1], y1[0])
	}

	wa, wb := g.memoKey(ref{"R5", 0}), g.memoKey(ref{"R5", fvBytes})

	g.absorb(5, slotRef(a[0]), wa)
	g.absorb(6, slotRef(la), wa)
	g.absorb(5, slotRef(b[0]), wb)
	g.absorb(6, slotRef(lb), wb)

	e.opf("ADD $%d, R5, R5", 2*fvBytes)
	e.opf("ADD $%d, R12, R12", qsByteSize)
	g.loop()
	e.opf("RET")
	g.end(name)
}

// rotMix sets dst to rotl(v, 1) ^ rotl(v, 3) ^ rotl(v, 6) ^ 0x05 for the byte
// in src, which the inverse affine map of the S-box does to a value. It uses
// R9 to R11.
func (g *qsGen) rotMix(src, dst string) {
	e := g.e

	e.opf("ORR %s<<8, %s, R9", src, src)
	e.opf("UBFX $7, R9, $8, %s", dst)
	e.opf("UBFX $5, R9, $8, R10")
	e.opf("EOR R10, %s, %s", dst, dst)
	e.opf("UBFX $2, R9, $8, R10")
	e.opf("EOR R10, %s, %s", dst, dst)
	e.opf("EOR $5, %s, %s", dst, dst)
}

// weights emits qsWeights<lambda>(chall2, weight, m, r0sM, r1tM, work), the
// weights of the constraints from the challenge: the weight of constraint k is
// r0*s^(m-1-k) + r1*t^(m-1-k), for the points s and t of chall2, and the
// products r0*s^m and r1*t^m are the weights beyond the last constraint
// (qs.h:775-802). It writes weight[m-1], weight[m-2] and so on, in 32 bytes
// each. The challenge is public, so the work area only holds the two keys.
func (g *qsGen) weights() {
	e, f := g.e, g.f
	lb := g.lambda / 8
	name := fmt.Sprintf("qsWeights%d", g.lambda)
	fn := e.text(name, ptr("chall2"), ptr("weight"), num("m"), ptr("r0sM"), ptr("r1tM"), ptr("work"))

	e.load(fn, "chall2", "R2")
	e.load(fn, "weight", "R3")
	e.load(fn, "m", "R6")
	e.load(fn, "r0sM", "R4")
	e.load(fn, "r1tM", "R5")
	e.load(fn, "work", "R1")
	f.setup()

	// r0 and r1 in V0 to V3, and the keys of the points z0 and z1. The point z1
	// has 8 bytes.
	f.load(0, 1, "R2", 0)
	f.load(2, 3, "R2", lb)
	f.load(4, 5, "R2", 2*lb)
	f.prepare(4, 5, "R1", qsKeyBase)
	e.opf("FMOVD %d(R2), %s", 3*lb, fq(4))

	if f.hasHi() {
		e.opf("VEOR %s, %s, %s", vb(5), vb(5), vb(5))
	}

	f.prepare(4, 5, "R1", qsKeyBase+fkBytes)
	e.opf("SUB $1, R6, R7")
	e.opf("ADD R7<<5, R3, R7")
	e.label("byte")
	g.vxor(6, 0, 2)
	g.storeTag(6, "R7", 0)
	f.zeroW()
	f.mulAdd(0, 1, "R1", qsKeyBase)
	f.reduce(0, 1)
	f.zeroW()
	f.mulAdd(2, 3, "R1", qsKeyBase+fkBytes)
	f.reduce(2, 3)
	e.opf("SUB $%d, R7, R7", fvBytes)
	g.loop()
	g.storeTag(0, "R4", 0)
	g.storeTag(2, "R5", 0)
	e.opf("RET")
}

// genQS writes the kernels of internal/core.
func genQS(e *emitter) {
	e.rawf("%s", qsIndexTables())
	mix(e)
	addKey(e)

	for _, lambda := range []int{128, 192, 256} {
		for _, prove := range []bool{true, false} {
			g := newQSGen(e, lambda, prove)
			g.fwd()
			g.inv()
			g.horner()
			g.keySched()
		}

		g := newQSGen(e, lambda, true)
		g.keyLift()
		g.fold()
		g.shiftLoad()
		g.weights()

		g = newQSGen(e, lambda, false)
		g.keyEM()
	}
}

// qsIndexTables returns the DATA of the weight indices of the S-boxes, for the
// Nst of 4, 6 and 8. Each block is the forward table, 4 bytes for each state
// byte j, and the inverse table, 1 byte for each j. The weights of the S-box of
// state byte j are those of the bytes of its column and its row's shift:
// forward 4*cc + (rp+4-c)%4 for c < 4, and inverse 4*cc + rp with another
// column, where rp = j%4 (qs.go: qsRoundGeneric). The indices are relative to the
// round's first weight.
//
//nolint:gosec // the indices are below 32, and the table is 160 bytes
func qsIndexTables() string {
	var sb strings.Builder

	for blk, nst := range []int{4, 6, 8} {
		data := make([]byte, qsIdxBlock)
		shifts := [4]int{0, 1, 2, 3}

		if nst == 8 {
			shifts = [4]int{0, 1, 3, 4}
		}

		for j := range 4 * nst {
			rp := j % 4
			fwd := (j/4 + nst - shifts[rp]) % nst
			inv := (j/4 + shifts[rp]) % nst

			for c := range 4 {
				data[4*j+c] = byte(4*fwd + (rp+4-c)%4)
			}

			data[qsIdxInv+j] = byte(4*inv + rp)
		}

		for w := 0; w < qsIdxBlock; w += 8 {
			var v uint64

			for i := range 8 {
				v |= uint64(data[w+i]) << (8 * i)
			}

			fmt.Fprintf(&sb, "DATA qsIdx<>+%d(SB)/8, $0x%016x\n", blk*qsIdxBlock+w, v)
		}
	}

	fmt.Fprintf(&sb, "GLOBL qsIdx<>(SB), RODATA|NOPTR, $%d\n", 3*qsIdxBlock)

	return sb.String()
}
