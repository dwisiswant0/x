//nolint:depguard,ireturn,mnd,revive,varnamelen // avo registers are interfaces, and the names and numbers are the C's
package main

import (
	"fmt"
	"log"

	. "github.com/mmcloughlin/avo/build"
	. "github.com/mmcloughlin/avo/operand"
	. "github.com/mmcloughlin/avo/reg"

	"go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config
)

// scratchQS is the scratch of the QS kernels. It must be that of
// core.scratchQS.
const scratchQS = 9984

// genQS emits the kernels of the QuickSilver proof (qs.h), which core wraps.
func genQS() {
	polys := newPolys()

	for _, lambda := range []int{128, 192, 256} {
		genQSWeights(lambda, polys)
		genQSHorner(lambda, polys)
		genLinKeys(lambda, polys)
		genLinEM(lambda, polys)

		for _, prove := range []bool{true, false} {
			genSboxFwd(lambda, prove, polys)
			genSboxInv(lambda, prove, polys)
			genKeySched(lambda, prove, polys)
		}
	}
}

// stateMem returns the address of a field of the qsState that sp points at.
func stateMem(sp GPVirtual, field string) Mem {
	c := Param("s").Dereference(sp).Field(field)

	for range 4 {
		b, err := c.Resolve()
		if err == nil {
			return b.Addr
		}

		c = c.Index(0)
	}

	panic("qsState." + field + " has no first byte")
}

// stateBytes returns the address of the first byte of an array of qsByte in the
// qsState that sp points at.
func stateBytes(sp GPVirtual, field string) Mem {
	c := Param("s").Dereference(sp).Field(field).Index(0).Field("t").Index(0).Index(0)

	b, err := c.Resolve()
	if err != nil {
		log.Fatal(err)
	}

	return b.Addr
}

// genQSWeights emits qsWeights<lambda>AESNI. It stores the weight of
// constraint M-1-e, r0*s^e + r1*t^e, for e < M, and r0*s^M and r1*t^M after
// them (qs_weights, qs.h:776-795).
func genQSWeights(lambda int, polys [2]Mem) {
	name := fmt.Sprintf("qsWeights%dAESNI", lambda)
	Implement(name)
	Attributes(NOSPLIT)

	scr := loadGP(Param("scratch").Base())
	sp := loadGP(Param("s"))
	chall2 := loadGP(Param("chall2").Base())
	m := loadGP(Param("m"))
	lb := lambda / 8

	kz0, kz1 := fk{at: at(scr, 0)}, fk{at: at(scr, fkSize)}

	r0 := loadExact(lambda, at(chall2, 0))
	r1 := loadExact(lambda, at(chall2, lb))
	fkPrepare(lambda, loadExact(lambda, at(chall2, 2*lb)), kz0)

	z1 := fv{lo: XMM(), hi: nil}
	VMOVQ(at(chall2, 3*lb), z1.lo)

	if lambda > 128 {
		z1.hi = zeroV()
	}

	fkPrepare(lambda, z1, kz1)

	// r0 and r1 are carried round the loop, so their registers are fixed.
	r0, r1 = copyFv(lambda, r0), copyFv(lambda, r1)

	cur, count := GP64(), GP64()
	LEAQ(stateMem(sp, "weight"), cur)
	MOVQ(m, count)
	SHLQ(Imm(5), m)
	ADDQ(m, cur)
	SUBQ(imm32(32), cur)

	loop := name + "_loop"
	Label(loop)

	storeFull(lambda, xorFv(lambda, r0, r1), at(cur, 0))
	assignFv(lambda, r0, mulFv(lambda, r0, kz0, polys[0], polys[1]))
	assignFv(lambda, r1, mulFv(lambda, r1, kz1, polys[0], polys[1]))
	SUBQ(imm32(32), cur)
	DECQ(count)
	jcc(JNZ, loop, "the number of constraints is public")

	storeFull(lambda, r0, stateMem(sp, "r0sM"))
	storeFull(lambda, r1, stateMem(sp, "r1tM"))

	RET()
}

// copyFv returns new registers that hold a.
func copyFv(lambda int, a fv) fv {
	r := fv{lo: XMM(), hi: nil}
	VMOVDQA(a.lo, r.lo)

	if lambda > 128 {
		r.hi = XMM()
		VMOVDQA(a.hi, r.hi)
	}

	return r
}

// genQSHorner emits qsHorner<lambda>AESNI: the evaluation of the ell rows at
// the 4 points of the proof by Horner's rule (horner_rows4, qs.h:541-566), one
// point at a time like vole hash does.
func genQSHorner(lambda int, polys [2]Mem) {
	name := fmt.Sprintf("qsHorner%dAESNI", lambda)
	Implement(name)
	Attributes(NOSPLIT)

	k := &voleKernel{lambda: lambda, lb: lambda / 8, scr: loadGP(Param("scratch").Base()), poly: polys}
	pts := loadGP(Param("pts"))
	rows := loadGP(Param("rows").Base())
	ell := loadGP(Param("ell"))
	out := loadGP(Param("y"))
	labels := newLabels(name)

	blocks, rem := GP64(), GP64()
	MOVQ(ell, blocks)
	SHRQ(Imm(3), blocks)
	MOVQ(ell, rem)
	ANDQ(imm32(7), rem)

	s := GP64()
	XORQ(s, s)

	stream := labels.next("stream")
	Label(stream)

	k.prepareStream(loadFull(lambda, atIdx(pts, s, 0)))
	storeFull(lambda, k.walk(rows, blocks, rem, false, labels), atIdx(out, s, 0))

	ADDQ(imm32(32), s)
	CMPQ(s, imm32(4*32))
	jcc(JB, stream, "the number of points is public")

	RET()
}

// The indices of the constants in params.QS.Const, as in core/qs.go.
const (
	qcOmega  = 0
	qcDelta  = 1
	qcDelta2 = 2
	qcGamma  = 3 // gamma1, gamma2, gamma4 and gamma8 follow
	qcSbox0  = 7 // sbox0 to sbox7 follow
	qcSbox8  = 15
)

// qsGen emits the field arithmetic of one QS kernel. Every element lives in a
// 32-byte slot of the scratch, which the generator hands out in order: the
// kernel loops over bytes at run time, so the slots are reused by every byte,
// and no register is live across the products. An element is the tags of a
// byte, or a coefficient of a polynomial in delta.
type qsGen struct {
	lambda int
	prove  bool
	polys  [2]Mem
	scr    GPVirtual
	sp     GPVirtual
	next   int
	tmp    fk
	accOff int
	maskAt int
}

// newQSGen starts a kernel that works in scratch from offset 0.
func newQSGen(lambda int, prove bool, polys [2]Mem, scr, sp GPVirtual) *qsGen {
	g := new(qsGen)
	g.lambda, g.prove, g.polys, g.scr, g.sp = lambda, prove, polys, scr, sp
	g.tmp = fk{at: at(scr, g.alloc(fkSize))}
	g.accOff = g.alloc(8 * fwSize)
	g.maskAt = g.alloc(8 * 16)

	return g
}

// fwSize is the bytes of an fw in memory: 9 vectors.
const fwSize = 9 * 16

func (g *qsGen) alloc(n int) int {
	off := g.next
	g.next += n

	if g.next > scratchQS {
		panic(fmt.Sprintf("qs: a kernel needs %d bytes of scratch, scratchQS is %d", g.next, scratchQS))
	}

	return off
}

// slot returns a new 32-byte slot.
func (g *qsGen) slot() int { return g.alloc(fvSize) }

func (g *qsGen) ld(slot int) fv { return loadFull(g.lambda, at(g.scr, slot)) }

// put stores a in a new slot and returns it.
func (g *qsGen) put(a fv) int {
	s := g.slot()
	storeFull(g.lambda, a, at(g.scr, s))

	return s
}

func (g *qsGen) fkSlot() fk { return fk{at: at(g.scr, g.alloc(fkSize))} }

// mulK returns a*k.
func (g *qsGen) mulK(a fv, k fk) fv { return mulFv(g.lambda, a, k, g.polys[0], g.polys[1]) }

// mulS returns the slot of the product of the elements in slots a and b.
func (g *qsGen) mulS(a, b int) int {
	fkPrepare(g.lambda, g.ld(b), g.tmp)

	return g.put(g.mulK(g.ld(a), g.tmp))
}

// addS returns the slot of the sum of the elements in slots a and b.
func (g *qsGen) addS(a, b int) int { return g.put(xorFv(g.lambda, g.ld(a), g.ld(b))) }

// sums returns the slot of the sum of the elements in the slots.
func (g *qsGen) sums(slots ...int) int {
	r := g.ld(slots[0])
	for _, s := range slots[1:] {
		r = xorFv(g.lambda, r, g.ld(s))
	}

	return g.put(r)
}

// constFk prepares the constant at p+off, which is lambda/8 bytes, as a factor.
func (g *qsGen) constFk(p GPVirtual, off int) fk {
	k := g.fkSlot()
	fkPrepare(g.lambda, loadExact(g.lambda, at(p, off)), k)

	return k
}

// qpoly is a polynomial in delta by the slots of its coefficients. A
// coefficient past the end is zero.
type qpoly []int

// kara11 is the product of two polynomials of degree 1 by 3 products
// (kara11, qs.h:218-226).
func (g *qsGen) kara11(a0, a1, b0, b1 int) (int, int, int) {
	p0, p2 := g.mulS(a0, b0), g.mulS(a1, b1)
	mid := g.mulS(g.addS(a0, a1), g.addS(b0, b1))

	return p0, g.sums(mid, p0, p2), p2
}

// mulKara multiplies a, of degree da, by b, of degree db, for the degrees that
// qs_encryption uses: (1, 1), (1, 2), (2, 2) and (3, 4) (qp_mul_kara,
// qs.h:228-283). It keeps the coefficients up to maxdeg.
func (g *qsGen) mulKara(a qpoly, da int, b qpoly, db, maxdeg int) qpoly {
	var c qpoly

	switch [2]int{da, db} {
	case [2]int{1, 1}:
		c0, c1, c2 := g.kara11(a[0], a[1], b[0], b[1])
		c = qpoly{c0, c1, c2}
	case [2]int{1, 2}:
		c0, c1, c2 := g.kara11(a[0], a[1], b[0], b[1])
		c = qpoly{c0, c1, g.addS(c2, g.mulS(a[0], b[2]))}

		if maxdeg >= 3 {
			c = append(c, g.mulS(a[1], b[2]))
		}
	case [2]int{2, 2}:
		p00, p11, p22 := g.mulS(a[0], b[0]), g.mulS(a[1], b[1]), g.mulS(a[2], b[2])
		m01 := g.mulS(g.addS(a[0], a[1]), g.addS(b[0], b[1]))
		m02 := g.mulS(g.addS(a[0], a[2]), g.addS(b[0], b[2]))
		m12 := g.mulS(g.addS(a[1], a[2]), g.addS(b[1], b[2]))
		c = qpoly{p00, g.sums(m01, p00, p11), g.sums(m02, p00, p22, p11), g.sums(m12, p11, p22), p22}
	case [2]int{3, 4}:
		l0, l1, l2 := g.kara11(a[0], a[1], b[0], b[1])
		h0, h1, h2 := g.kara11(a[2], a[3], b[2], b[3])
		m0, m1, m2 := g.kara11(g.addS(a[0], a[2]), g.addS(a[1], a[3]), g.addS(b[0], b[2]), g.addS(b[1], b[3]))
		m0, m1, m2 = g.sums(m0, l0, h0), g.sums(m1, l1, h1), g.sums(m2, l2, h2)
		c = qpoly{
			l0, l1, g.addS(l2, m0), m1,
			g.sums(m2, h0, g.mulS(a[0], b[4])),
			g.addS(h1, g.mulS(a[1], b[4])),
			g.addS(h2, g.mulS(a[2], b[4])),
		}
	default:
		log.Fatalf("no Karatsuba product of degrees %d and %d", da, db)
	}

	return c[:min(len(c), maxdeg+1)]
}

// polyMul is qp_mul (qs.h:285-343): the verifier has only the value at delta,
// which is the product of the constant terms.
func (g *qsGen) polyMul(a qpoly, da int, b qpoly, db, maxdeg int) qpoly {
	if !g.prove {
		return qpoly{g.mulS(a[0], b[0])}
	}

	if da < db {
		return g.mulKara(a, da, b, db, maxdeg)
	}

	// The products with the larger factor first are those of the C.
	if da == db {
		return g.mulKara(a, da, b, db, maxdeg)
	}

	return g.mulKara(b, db, a, da, maxdeg)
}

// polyAdd is qp_add (qs.h:345-356): the verifier keeps the constant term.
func (g *qsGen) polyAdd(a, b qpoly, d int) qpoly {
	n := d + 1
	if !g.prove {
		n = 1
	}

	r := make(qpoly, n)
	for k := range r {
		r[k] = g.addS(a[k], b[k])
	}

	return r
}

// masks stores the 8 masks of the bits of the byte in v, which is secret.
// Bit b of the byte becomes a vector of all ones or all zeros.
func (g *qsGen) masks(v GPVirtual) {
	for b := range 8 {
		t := GP32()
		MOVL(v, t)

		if b > 0 {
			SHRL(imm(b), t)
		}

		ANDL(imm32(1), t)
		NEGL(t)

		m := XMM()
		VMOVD(t, m)
		VPSHUFD(Imm(0), m, m)
		VMOVDQU(m, at(g.scr, g.maskAt+16*b))
	}
}

// selectSum returns the sum of the 8 table entries, which are 32 bytes apart
// from tbl, whose bit of the byte is set. The masks of the byte are in scratch.
func (g *qsGen) selectSum(tbl Mem) int {
	r := zeroFv(g.lambda)

	for b := range 8 {
		x := loadFull(g.lambda, tbl.Offset(32*b))
		VPAND(at(g.scr, g.maskAt+16*b), x.lo, x.lo)

		if g.lambda > 128 {
			VPAND(at(g.scr, g.maskAt+16*b), x.hi, x.hi)
		}

		r = xorFv(g.lambda, r, x)
	}

	return g.put(r)
}

// absorb adds the element in slot a times kw to accumulator j.
func (g *qsGen) absorb(j, a int, kw fk) {
	var acc fw

	mulAdd(g.lambda, &acc, g.ld(a), kw)

	for i, v := range acc.vectors() {
		if v == nil {
			continue
		}

		at := at(g.scr, g.accOff+fwSize*j+16*i)
		t := load(at)
		VPXOR(v, t, t)
		VMOVDQU(t, at)
	}
}

// vectors lists the 9 vectors of an fw in memory order.
func (w fw) vectors() [9]VecVirtual {
	return [9]VecVirtual{w.l0, w.m0, w.h0, w.l1, w.m1, w.h1, w.l2, w.m2, w.h2}
}

// zeroAcc clears the accumulators in js.
func (g *qsGen) zeroAcc(js ...int) {
	z := zeroV()

	for _, j := range js {
		for i := range 9 {
			VMOVDQU(z, at(g.scr, g.accOff+fwSize*j+16*i))
		}
	}
}

// flush reduces accumulator j and adds it to s.acc[j].
func (g *qsGen) flush(j int) {
	var w fw

	vecs := []*VecVirtual{&w.l0, &w.m0, &w.h0, &w.l1, &w.m1, &w.h1, &w.l2, &w.m2, &w.h2}
	used := map[int]bool{0: true, 1: true, 2: true}

	switch g.lambda {
	case 192:
		for _, i := range []int{3, 4, 5, 6} {
			used[i] = true
		}
	case 256:
		for i := range 9 {
			used[i] = true
		}
	}

	for i, p := range vecs {
		if used[i] {
			*p = load(at(g.scr, g.accOff+fwSize*j+16*i))
		}
	}

	r := reduce(g.lambda, w, g.polys[0], g.polys[1])
	dst := stateMem(g.sp, "acc").Offset(32 * j)
	storeFull(g.lambda, xorFv(g.lambda, r, loadFull(g.lambda, dst)), dst)
}

// consts holds the prepared constants of the field's tower (qs_init_constants,
// qs.h:91-125).
type consts struct {
	omega, delta, delta2 fk
	gamma                [4]fk
}

// loadConsts prepares the constants of conj_all from the table at c.
func (g *qsGen) loadConsts(c GPVirtual) consts {
	var k consts

	k.omega = g.constFk(c, 32*qcOmega)
	k.delta = g.constFk(c, 32*qcDelta)
	k.delta2 = g.constFk(c, 32*qcDelta2)

	for i := range k.gamma {
		k.gamma[i] = g.constFk(c, 32*(qcGamma+i))
	}

	return k
}

// conjAll returns the slots of the 8 conjugates of a byte from the 8 tags of
// its bits (qs_conj_all, qs.h:349-376). It first moves to the tower basis, with
// the rows of the table.
func (g *qsGen) conjAll(tag func(int) fv, k consts) [8]int {
	rows := params.QSConstants().TowerRows

	var u [8]int

	for j := range u {
		r := zeroFv(g.lambda)

		for i := range 8 {
			if rows[j]>>i&1 == 1 {
				r = xorFv(g.lambda, r, tag(i))
			}
		}

		u[j] = g.put(r)
	}

	var a, a1 [4]int

	for i := range a {
		a[i] = g.put(xorFv(g.lambda, g.ld(u[2*i]), g.mulK(g.ld(u[2*i+1]), k.omega)))
		a1[i] = g.addS(a[i], u[2*i+1])
	}

	var b [2][4]int

	for h := range b {
		b[h][0] = g.put(xorFv(g.lambda, g.ld(a[2*h]), g.mulK(g.ld(a[2*h+1]), k.delta)))
		b[h][1] = g.put(xorFv(g.lambda, g.ld(a1[2*h]), g.mulK(g.ld(a1[2*h+1]), k.delta2)))
		b[h][2] = g.addS(b[h][0], a[2*h+1])
		b[h][3] = g.addS(b[h][1], a1[2*h+1])
	}

	var x [8]int

	for i := range 4 {
		x[i] = g.put(xorFv(g.lambda, g.ld(b[0][i]), g.mulK(g.ld(b[1][i]), k.gamma[i])))
		x[i+4] = g.addS(x[i], b[1][i])
	}

	return x
}

// liftAll returns the 8 conjugates of a byte as polynomials: the tag and, for
// the prover, the value, which selects among the conjugates of the bits
// (ql_lift_all, qs.h:378-395). conj is the table of the conjugates of the
// bits.
func (g *qsGen) liftAll(tag func(int) fv, k consts, conj GPVirtual) [8]qpoly {
	c := g.conjAll(tag, k)

	var r [8]qpoly

	for j := range r {
		r[j] = qpoly{c[j]}

		if g.prove {
			r[j] = append(r[j], g.selectSum(at(conj, 256*j)))
		}
	}

	return r
}

// affine returns the slots of the tags of the byte before the affine map of
// the S-box, from the tags of its output (ql_inverse_affine, qs.h:197-212).
// The verifier's tag of the constant 0x05 is delta in bits 0 and 2.
func (g *qsGen) affine(tag func(int) fv, delta Mem) [8]int {
	var r [8]int

	for i := range r {
		t := xorFv(g.lambda, xorFv(g.lambda, tag((i+7)%8), tag((i+5)%8)), tag((i+2)%8))

		if !g.prove && (i == 0 || i == 2) {
			t = xorFv(g.lambda, t, loadFull(g.lambda, delta))
		}

		r[i] = g.put(t)
	}

	return r
}

// affineValue returns the value of the byte before the affine map, as the
// byte in a new register.
func affineValue(v GPVirtual) GPVirtual {
	r, t := GP32(), GP32()

	MOVL(v, r)
	ROLB(imm(1), r.As8())
	MOVL(v, t)
	ROLB(imm(3), t.As8())
	XORL(t, r)
	MOVL(v, t)
	ROLB(imm(6), t.As8())
	XORL(t, r)
	XORL(imm32(0x05), r)
	MOVBLZX(r.As8(), r)

	return r
}

// slotTags returns the loader of the tags that are in the slots.
func (g *qsGen) slotTags(s [8]int) func(int) fv {
	return func(i int) fv { return g.ld(s[i]) }
}

// memTags returns the loader of the 8 tags of the circuit byte at p.
func (g *qsGen) memTags(p GPVirtual) func(int) fv {
	return func(i int) fv { return loadFull(g.lambda, at(p, 32*i)) }
}

// weightPtr returns the address of weight idx*32 bytes from the first.
func (g *qsGen) weightAt(idx GPVirtual) Mem {
	base := GP64()
	LEAQ(stateMem(g.sp, "weight"), base)

	return atIdx(base, idx, 0)
}

// loadWeight returns the weight whose index is the 16-bit value at m.
func (g *qsGen) loadWeight(m Mem) fv {
	idx := GP64()
	MOVWQZX(m, idx)
	SHLQ(imm(5), idx)

	return loadFull(g.lambda, g.weightAt(idx))
}

// sboxPoly returns the polynomial of the S-box constraint of the byte, without
// the constant 0x63 (ql_sbox, qs.h:431-460).
func (g *qsGen) sboxPoly(conj [8]qpoly, pairK [8]fk, pair GPVirtual) qpoly {
	var prod1, sum1 [4]qpoly

	for i := range prod1 {
		prod1[i] = g.polyMul(conj[2*i], 1, conj[2*i+1], 1, 2)

		var acc fw

		mulAdd(g.lambda, &acc, g.ld(conj[2*i+1][0]), pairK[2*i])
		mulAdd(g.lambda, &acc, g.ld(conj[2*i][0]), pairK[2*i+1])

		sum1[i] = qpoly{g.put(reduce(g.lambda, acc, g.polys[0], g.polys[1]))}

		if g.prove {
			sum1[i] = append(sum1[i], g.selectSum(at(pair, 256*i)))
		}
	}

	var prod2, sum2 [2]qpoly

	for i := range prod2 {
		prod2[i] = g.polyMul(prod1[2*i], 2, prod1[2*i+1], 2, 4)
		t0 := g.polyMul(sum1[2*i], 1, prod1[2*i+1], 2, 3)
		t1 := g.polyMul(sum1[2*i+1], 1, prod1[2*i], 2, 3)
		sum2[i] = g.polyAdd(t0, t1, 3)
	}

	t0 := g.polyMul(sum2[0], 3, prod2[1], 4, 6)
	t1 := g.polyMul(sum2[1], 3, prod2[0], 4, 6)

	return g.polyAdd(t0, t1, 6)
}

// inverseSboxPoly returns the polynomial of the inverse S-box constraint, the
// product of the conjugates 1 to 7 of its input (ql_inverse_sbox,
// qs.h:462-479).
func (g *qsGen) inverseSboxPoly(conj [8]qpoly) qpoly {
	a := g.polyMul(conj[1], 1, conj[2], 1, 2)
	b := g.polyMul(conj[3], 1, conj[4], 1, 2)
	c := g.polyMul(conj[5], 1, conj[6], 1, 2)
	ab := g.polyMul(a, 2, b, 2, 4)
	cc := g.polyMul(c, 2, conj[7], 1, 3)

	return g.polyMul(ab, 4, cc, 3, 6)
}

// absorb7 adds the polynomial times kw to the accumulators (qs_absorb7,
// qs.h:415-428).
func (g *qsGen) absorb7(p qpoly, kw fk) {
	if !g.prove {
		g.absorb(0, p[0], kw)

		return
	}

	for j := range 7 {
		g.absorb(j, p[j], kw)
	}
}

// accsOf lists the accumulators that a kernel touches.
func accsOf(prove bool, verify ...int) []int {
	if prove {
		return []int{0, 1, 2, 3, 4, 5, 6}
	}

	return verify
}

// kernelName returns the name of a kernel, with P or V for the side.
func kernelName(kind string, lambda int, prove bool) string {
	side := "V"
	if prove {
		side = "P"
	}

	return fmt.Sprintf("%s%d%sAESNI", kind, lambda, side)
}

// open starts a QS kernel with its scratch, state and constants parameters.
func openQS(name string, lambda int, prove bool, polys [2]Mem) *qsGen {
	Implement(name)
	Attributes(NOSPLIT)

	return newQSGen(lambda, prove, polys, loadGP(Param("scratch").Base()), loadGP(Param("s")))
}

// genSboxFwd emits qsSboxFwd<lambda><P|V>AESNI: the S-box constraints of the n
// bytes at bytes, whose weights are at the indices of widx (the first loop of
// qs_encryption, qs.h:640-662).
func genSboxFwd(lambda int, prove bool, polys [2]Mem) {
	name := kernelName("qsSboxFwd", lambda, prove)
	g := openQS(name, lambda, prove, polys)
	bytes := loadGP(Param("bytes"))
	widx := loadGP(Param("widx"))
	count := loadGP(Param("n"))
	cptr := loadGP(Param("c"))
	conj := loadGP(Param("conj"))
	pair := loadGP(Param("pair"))

	k := g.loadConsts(cptr)
	conj01 := g.constFk(conj, 32*1)

	var pairK [8]fk
	for i := range pairK {
		pairK[i] = g.constFk(cptr, 32*(qcSbox0+i))
	}

	sbox63 := g.put(loadExact(lambda, at(cptr, 32*qcSbox8)))
	kw := g.fkSlot()
	zeroes := accsOf(prove, 0, 7)
	g.zeroAcc(zeroes...)

	loop := name + "_loop"
	Label(loop)

	var v GPVirtual
	if prove {
		v = GP32()
		MOVBLZX(at(bytes, 256), v)
		g.masks(v)
	}

	w0, w1 := g.loadWeight(at(widx, 0)), g.loadWeight(at(widx, 2))
	w2, w3 := g.loadWeight(at(widx, 4)), g.loadWeight(at(widx, 6))
	first := g.mulK(xorFv(lambda, w0, w1), conj01)
	kwv := xorFv(lambda, first, xorFv(lambda, w1, xorFv(lambda, w2, w3)))
	fkPrepare(lambda, kwv, kw)

	poly := g.sboxPoly(g.liftAll(g.memTags(bytes), k, conj), pairK, pair)

	if !prove {
		g.absorb(7, sbox63, kw)
	}

	g.absorb7(poly, kw)

	ADDQ(imm32(257), bytes)
	ADDQ(imm32(8), widx)
	DECQ(count)
	jcc(JNZ, loop, "the number of bytes is public")

	for _, j := range zeroes {
		g.flush(j)
	}

	RET()
}

// genSboxInv emits qsSboxInv<lambda><P|V>AESNI: the inverse S-box constraints
// of the n bytes at bytes, with the weights at the index of widx (the second
// loop of qs_encryption, qs.h:731-755).
func genSboxInv(lambda int, prove bool, polys [2]Mem) {
	name := kernelName("qsSboxInv", lambda, prove)
	g := openQS(name, lambda, prove, polys)
	bytes := loadGP(Param("bytes"))
	widx := loadGP(Param("widx"))
	count := loadGP(Param("n"))
	cptr := loadGP(Param("c"))
	conj := loadGP(Param("conj"))

	k := g.loadConsts(cptr)
	kw := g.fkSlot()
	zeroes := accsOf(prove, 0)
	g.zeroAcc(zeroes...)

	loop := name + "_loop"
	Label(loop)

	delta := stateMem(g.sp, "delta")
	xs := g.affine(g.memTags(bytes), delta)

	var xv GPVirtual

	if prove {
		v := GP32()
		MOVBLZX(at(bytes, 256), v)
		xv = affineValue(v)
		g.masks(xv)
	}

	fkPrepare(lambda, g.loadWeight(at(widx, 0)), kw)
	g.absorb7(g.inverseSboxPoly(g.liftAll(g.slotTags(xs), k, conj)), kw)

	ADDQ(imm32(257), bytes)
	ADDQ(imm32(2), widx)
	DECQ(count)
	jcc(JNZ, loop, "the number of bytes is public")

	for _, j := range zeroes {
		g.flush(j)
	}

	RET()
}

// liftOne returns conjugate j of a byte as a polynomial, from the definition
// (ql_lift, qs.h:397-413): the tag t0 plus the tags of the other bits times the
// conjugates of those bits. The masks of the byte's value are in scratch.
func (g *qsGen) liftOne(tag func(int) fv, j int, conjK [2][8]fk, conj GPVirtual, withValue bool) qpoly {
	var acc fw

	for b := 1; b < 8; b++ {
		mulAdd(g.lambda, &acc, tag(b), conjK[j][b])
	}

	r := qpoly{g.put(xorFv(g.lambda, reduce(g.lambda, acc, g.polys[0], g.polys[1]), tag(0)))}

	if withValue {
		r = append(r, g.selectSum(at(conj, 256*j)))
	}

	return r
}

// keySchedSbox absorbs the constraints of one S-box of the key schedule: the
// input byte at xp and the output byte at yp, with the weights at wp.
func (g *qsGen) keySchedSbox(xp, yp, wp, conj GPVirtual, conjK [2][8]fk, kwa, kwb fk) {
	prove, lambda := g.prove, g.lambda

	if prove {
		v := GP32()
		MOVBLZX(at(xp, 256), v)
		g.masks(v)
	}

	x1 := g.liftOne(g.memTags(xp), 0, conjK, conj, prove)
	x2 := g.liftOne(g.memTags(xp), 1, conjK, conj, prove)

	ys := g.affine(g.memTags(yp), stateMem(g.sp, "delta"))

	if prove {
		v := GP32()
		MOVBLZX(at(yp, 256), v)
		g.masks(affineValue(v))
	}

	y1 := g.liftOne(g.slotTags(ys), 0, conjK, conj, prove)
	y2 := g.liftOne(g.slotTags(ys), 1, conjK, conj, prove)

	fkPrepare(lambda, loadFull(lambda, at(wp, 0)), kwa)
	fkPrepare(lambda, loadFull(lambda, at(wp, 32)), kwb)

	a := g.polyMul(x2, 1, y1, 1, 1)
	b := g.polyMul(x1, 1, y2, 1, 1)

	lin := func(p qpoly, t qpoly) int {
		if prove {
			return g.addS(p[1], t[0])
		}

		return t[0]
	}

	g.absorb(5, a[0], kwa)
	g.absorb(6, lin(a, x1), kwa)
	g.absorb(5, b[0], kwb)
	g.absorb(6, lin(b, y1), kwb)
}

// genKeySched emits qsKeySched<lambda><P|V>AESNI: the constraints of the n
// S-boxes of the key schedule (qs_key_schedule, qs.h:568-620). The input of
// S-box k is the byte keys[in[k]], and its output tmp[k].
func genKeySched(lambda int, prove bool, polys [2]Mem) {
	name := kernelName("qsKeySched", lambda, prove)
	g := openQS(name, lambda, prove, polys)
	in := loadGP(Param("in"))
	count := loadGP(Param("n"))
	conj := loadGP(Param("conj"))

	keys, yp, wp := GP64(), GP64(), GP64()
	LEAQ(stateBytes(g.sp, "keys"), keys)
	LEAQ(stateBytes(g.sp, "tmp"), yp)
	LEAQ(stateMem(g.sp, "weight").Offset(32), wp)

	var conjK [2][8]fk

	for j := range conjK {
		for b := 1; b < 8; b++ {
			conjK[j][b] = g.constFk(conj, 32*(8*j+b))
		}
	}

	kwa, kwb := g.fkSlot(), g.fkSlot()
	zeroes := []int{5, 6}
	g.zeroAcc(zeroes...)

	loop := name + "_loop"
	Label(loop)

	xp := GP64()
	MOVWQZX(at(in, 0), xp)
	IMUL3Q(imm32(257), xp, xp)
	ADDQ(keys, xp)

	g.keySchedSbox(xp, yp, wp, conj, conjK, kwa, kwb)

	ADDQ(imm32(2), in)
	ADDQ(imm32(257), yp)
	ADDQ(imm32(64), wp)
	DECQ(count)
	jcc(JNZ, loop, "the number of S-boxes is public")

	for _, j := range zeroes {
		g.flush(j)
	}

	RET()
}

// genLinKeys emits qsLinKeys<lambda>AESNI: for the n bytes at first, the sum
// of their tags times the conjugates of their bits, times the weights at w, in
// accumulator 6. It is the second loop of qs_encryption (qs.h:714-731) for an
// AES set, whose round keys are witness bytes.
func genLinKeys(lambda int, polys [2]Mem) {
	name := fmt.Sprintf("qsLinKeys%dAESNI", lambda)
	g := openQS(name, lambda, true, polys)
	bytes := loadGP(Param("first"))
	weights := loadGP(Param("w"))
	count := loadGP(Param("n"))
	conj := loadGP(Param("conj"))

	var conjK [2][8]fk

	for b := 1; b < 8; b++ {
		conjK[0][b] = g.constFk(conj, 32*b)
	}

	kw := g.fkSlot()
	g.zeroAcc(6)

	loop := name + "_loop"
	Label(loop)

	t := g.liftOne(g.memTags(bytes), 0, conjK, conj, false)

	fkPrepare(lambda, loadFull(lambda, at(weights, 0)), kw)
	g.absorb(6, t[0], kw)

	ADDQ(imm32(257), bytes)
	ADDQ(imm32(32), weights)
	DECQ(count)
	jcc(JNZ, loop, "the number of bytes is public")

	g.flush(6)

	RET()
}

// genLinEM emits qsLinEM<lambda>AESNI, which is the same for the verifier of an
// EM set, whose round keys are the n public bytes at rk: the sum of the
// conjugates of their set bits times the weights at w, in accumulator 7.
func genLinEM(lambda int, polys [2]Mem) {
	name := fmt.Sprintf("qsLinEM%dAESNI", lambda)
	g := openQS(name, lambda, true, polys)
	rk := loadGP(Param("rk"))
	weights := loadGP(Param("w"))
	count := loadGP(Param("n"))
	conj := loadGP(Param("conj"))

	kw := g.fkSlot()
	g.zeroAcc(7)

	loop := name + "_loop"
	Label(loop)

	v := GP32()
	MOVBLZX(at(rk, 0), v)
	g.masks(v)

	t := g.selectSum(at(conj, 0))
	fkPrepare(lambda, loadFull(lambda, at(weights, 0)), kw)
	g.absorb(7, t, kw)

	INCQ(rk)
	ADDQ(imm32(32), weights)
	DECQ(count)
	jcc(JNZ, loop, "the number of bytes is public")

	g.flush(7)

	RET()
}
