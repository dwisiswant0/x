//nolint:mnd,varnamelen // the generator is made of register numbers, offsets and short operand names
package main

// The field helpers port libfaest's fast/field.h for one lane (fast/neon.h):
// an element of GF(2^lambda) is a pair of vector registers, lo and hi, that
// hold its first 16 bytes and the rest. For lambda 128 the hi register is
// never touched, and for lambda 192 it holds 8 bytes and 8 zero bytes.
//
// A product is accumulated unreduced in the nine registers of an fw
// (l0 m0 h0 l1 m1 h1 l2 m2 h2), where the lo, hi and mid parts of Karatsuba on
// 64-bit limbs are kept apart, so that a sum of products costs one reduction.
// The operand that is multiplied again and again is prepared once into an
// fk: the element, and the XORs of its halves that the mid products need.

// Registers that the field helpers use. The helpers overwrite the temporaries,
// and a kernel sets the polynomial and zero registers once with setup.
const (
	fwBase   = 15 // V15-V23: the fw accumulator
	tmpBase  = 24 // V24-V29: temporaries
	regPoly  = 30 // both lanes of the field polynomial's low terms
	regZeroF = 31 // zero
)

// Offsets of the fields of an fk in memory: x.lo, x.hi, lo_f, hi_f, sum and
// sum_f, 16 bytes each.
const (
	fkLo      = 0
	fkHi      = 16
	fkLoF     = 32
	fkHiF     = 48
	fkSum     = 64
	fkSumF    = 80
	fkBytes   = 96
	fvBytes   = 32
	fwLimbs   = 9
	lambda128 = 128
)

// fieldGen emits the field operations of one field size.
type fieldGen struct {
	e      *emitter
	lambda int
}

// fw returns the register of part i of the accumulator.
func fw(i int) int { return fwBase + i }

// tmp returns the temporary i.
func tmp(i int) int { return tmpBase + i }

// polyLow returns the field polynomial without its leading term: x^7+x^2+x+1
// for 128 and 192 bits, x^10+x^5+x^2+1 for 256 (gf.h:58-74).
func (f *fieldGen) polyLow() uint64 {
	if f.lambda == 256 {
		return 0x425
	}

	return 0x87
}

// setup sets the polynomial and zero registers.
func (f *fieldGen) setup() {
	f.e.opf("VEOR %s, %s, %s", vb(regZeroF), vb(regZeroF), vb(regZeroF))
	f.e.opf("MOVD $0x%x, R9", f.polyLow())
	f.e.opf("VDUP R9, %s", vd(regPoly))
}

// zeroW clears the accumulator.
func (f *fieldGen) zeroW() {
	for i := range f.parts() {
		f.e.opf("VEOR %s, %s, %s", vb(fw(i)), vb(fw(i)), vb(fw(i)))
	}
}

// parts returns the number of registers of an fw that the field size uses.
func (f *fieldGen) parts() int {
	switch f.lambda {
	case 128:
		return 3
	case 192:
		return 7
	default:
		return fwLimbs
	}
}

// hasHi reports whether an element has a second register.
func (f *fieldGen) hasHi() bool { return f.lambda > lambda128 }

// load loads the lambda/8 bytes at off(base) into lo and hi. For 192 the
// hi register gets 8 bytes and 8 zeros.
func (f *fieldGen) load(lo, hi int, base string, off int) {
	f.e.opf("FMOVQ %d(%s), %s", off, base, fq(lo))

	switch f.lambda {
	case 192:
		f.e.opf("FMOVD %d(%s), %s", off+16, base, fq(hi))
	case 256:
		f.e.opf("FMOVQ %d(%s), %s", off+16, base, fq(hi))
	}
}

// store stores the lambda/8 bytes of lo and hi to off(base).
func (f *fieldGen) store(lo, hi int, base string, off int) {
	f.e.opf("FMOVQ %s, %d(%s)", fq(lo), off, base)

	switch f.lambda {
	case 192:
		f.e.opf("FMOVD %s, %d(%s)", fq(hi), off+16, base)
	case 256:
		f.e.opf("FMOVQ %s, %d(%s)", fq(hi), off+16, base)
	}
}

// load32 loads a 32-byte slot whose bytes past lambda/8 are zero.
func (f *fieldGen) load32(lo, hi int, base string, off int) {
	f.e.opf("FMOVQ %d(%s), %s", off, base, fq(lo))

	if f.hasHi() {
		f.e.opf("FMOVQ %d(%s), %s", off+16, base, fq(hi))
	}
}

// store32 stores a 32-byte slot.
//
// the slot's bytes past 16 stay zero.
//
//nolint:unparam // the QS kernels store through other registers The hi register of lambda 128 isn't stored:
func (f *fieldGen) store32(lo, hi int, base string, off int) {
	f.e.opf("FMOVQ %s, %d(%s)", fq(lo), off, base)

	if f.hasHi() {
		f.e.opf("FMOVQ %s, %d(%s)", fq(hi), off+16, base)
	}
}

// swap writes the two halves of src, swapped, to dst.
func (f *fieldGen) swap(dst, src int) {
	f.e.opf("VEXT $8, %s, %s, %s", vb(src), vb(src), vb(dst))
}

// fold writes src ^ swap(src) to dst, which may be src. It uses tmp.
func (f *fieldGen) fold(dst, src, tmp int) {
	f.swap(tmp, src)
	f.e.opf("VEOR %s, %s, %s", vb(src), vb(tmp), vb(dst))
}

// prepare writes the fk of the element in lo and hi to off(base) (fk_prepare).
func (f *fieldGen) prepare(lo, hi int, base string, off int) {
	t0, t1 := tmp(0), tmp(1)

	f.e.opf("FMOVQ %s, %d(%s)", fq(lo), off+fkLo, base)
	f.fold(t0, lo, t1)
	f.e.opf("FMOVQ %s, %d(%s)", fq(t0), off+fkLoF, base)

	if !f.hasHi() {
		return
	}

	f.e.opf("FMOVQ %s, %d(%s)", fq(hi), off+fkHi, base)
	f.fold(t0, hi, t1)
	f.e.opf("FMOVQ %s, %d(%s)", fq(t0), off+fkHiF, base)
	f.e.opf("VEOR %s, %s, %s", vb(lo), vb(hi), vb(t0))
	f.e.opf("FMOVQ %s, %d(%s)", fq(t0), off+fkSum, base)
	f.fold(t0, t0, t1)
	f.e.opf("FMOVQ %s, %d(%s)", fq(t0), off+fkSumF, base)
}

// xorInto writes dst ^= src.
func (f *fieldGen) xorInto(dst, src int) {
	f.e.opf("VEOR %s, %s, %s", vb(src), vb(dst), vb(dst))
}

// mulAdd adds the product of the element in aLo and aHi and the fk at
// off(base) to the accumulator (fw_mul_add). It overwrites tmp(0) to tmp(5).
func (f *fieldGen) mulAdd(aLo, aHi int, base string, off int) {
	e := f.e
	k, p, af := tmp(0), tmp(1), tmp(2)

	// clmulAcc adds the carry-less product of the lanes of a and k to w.
	clmulAcc := func(high bool, a, key, w int) {
		e.pmull(high, a, key, p)
		f.xorInto(w, p)
	}

	e.opf("FMOVQ %d(%s), %s", off+fkLo, base, fq(k))
	clmulAcc(false, aLo, k, fw(0))
	clmulAcc(true, aLo, k, fw(2))
	f.fold(af, aLo, tmp(3))
	e.opf("FMOVQ %d(%s), %s", off+fkLoF, base, fq(k))
	clmulAcc(false, af, k, fw(1))

	if f.lambda == lambda128 {
		return
	}

	s, sf := tmp(4), tmp(5)

	e.opf("FMOVQ %d(%s), %s", off+fkHi, base, fq(k))
	clmulAcc(false, aHi, k, fw(6))

	if f.lambda == 256 {
		clmulAcc(true, aHi, k, fw(8))
		f.fold(af, aHi, tmp(3))
		e.opf("FMOVQ %d(%s), %s", off+fkHiF, base, fq(k))
		clmulAcc(false, af, k, fw(7))
	}

	e.opf("VEOR %s, %s, %s", vb(aLo), vb(aHi), vb(s))
	f.fold(sf, s, tmp(3))
	e.opf("FMOVQ %d(%s), %s", off+fkSum, base, fq(k))
	clmulAcc(false, s, k, fw(3))
	clmulAcc(true, s, k, fw(5))
	e.opf("FMOVQ %d(%s), %s", off+fkSumF, base, fq(k))
	clmulAcc(false, sf, k, fw(4))
}

// bsll8 and bsrl8 shift a register by 8 bytes, to the left and the right.
func (f *fieldGen) bsll8(dst, src int) {
	f.e.opf("VEXT $8, %s, %s, %s", vb(src), vb(regZeroF), vb(dst))
}

func (f *fieldGen) bsrl8(dst, src int) {
	f.e.opf("VEXT $8, %s, %s, %s", vb(regZeroF), vb(src), vb(dst))
}

// combine writes the Karatsuba combination of l, m and h: lo to l and hi to h.
// It overwrites tmp(0) and tmp(1).
func (f *fieldGen) combine(l, m, h int) {
	mid, t := tmp(0), tmp(1)

	f.e.opf("VEOR %s, %s, %s", vb(m), vb(l), vb(mid))
	f.e.opf("VEOR %s, %s, %s", vb(mid), vb(h), vb(mid))
	f.bsll8(t, mid)
	f.xorInto(l, t)
	f.bsrl8(t, mid)
	f.xorInto(h, t)
}

// clmulPoly writes the product of the low lane of src and the polynomial to
// tmp(0), or the high lane if high is set.
func (f *fieldGen) clmulPoly(src int, high bool) {
	f.e.pmull(high, src, regPoly, tmp(0))
}

// reduce reduces the accumulator into the element dLo, dHi (fw_reduce). It
// overwrites the accumulator and tmp(0) and tmp(1). dLo is fw(0) at the end,
// so dLo and dHi must not be registers of the accumulator that the reduction
// still reads; a caller passes registers outside it.
func (f *fieldGen) reduce(dLo, dHi int) {
	switch f.lambda {
	case 128:
		f.reduce128(dLo)
	case 192:
		f.reduce192(dLo, dHi)
	default:
		f.reduce256(dLo, dHi)
	}
}

func (f *fieldGen) reduce128(dLo int) {
	e := f.e
	t1, t2, t3 := tmp(2), tmp(3), tmp(4)

	f.combine(fw(0), fw(1), fw(2))
	// fw(0) is lo and fw(2) is hi.
	f.clmulPoly(fw(2), false)
	e.opf("VEOR %s, %s, %s", vb(fw(0)), vb(tmp(0)), vb(fw(0)))
	e.pmull(true, fw(2), regPoly, t1)
	e.pmull(true, t1, regPoly, t2)
	f.bsll8(t3, t1)
	e.opf("VEOR %s, %s, %s", vb(t2), vb(t3), vb(t2))
	e.opf("VEOR %s, %s, %s", vb(fw(0)), vb(t2), vb(dLo))
}

func (f *fieldGen) reduce192(dLo, dHi int) {
	e := f.e

	f.combine(fw(0), fw(1), fw(2))
	f.combine(fw(3), fw(4), fw(5))
	f.xorInto(fw(3), fw(0))
	f.xorInto(fw(3), fw(6))
	f.xorInto(fw(5), fw(2))
	f.xorInto(fw(2), fw(3)) // r1
	f.xorInto(fw(5), fw(6)) // r2
	f.clmulPoly(fw(5), true)
	f.xorInto(fw(2), tmp(0))
	f.clmulPoly(fw(5), false)
	f.bsll8(tmp(1), tmp(0))
	f.xorInto(fw(0), tmp(1))
	f.bsrl8(tmp(1), tmp(0))
	f.xorInto(fw(2), tmp(1))
	f.clmulPoly(fw(2), true)
	f.xorInto(fw(0), tmp(0))
	e.opf("VMOV %s, %s", vb(fw(0)), vb(dLo)) // dLo = r0
	e.opf("VZIP1 %s, %s, %s", vd(regZeroF), vd(fw(2)), vd(dHi))
}

func (f *fieldGen) reduce256(dLo, dHi int) {
	e := f.e

	f.combine(fw(0), fw(1), fw(2))
	f.combine(fw(3), fw(4), fw(5))
	f.combine(fw(6), fw(7), fw(8))
	f.xorInto(fw(3), fw(0))
	f.xorInto(fw(3), fw(6))
	f.xorInto(fw(5), fw(2))
	f.xorInto(fw(5), fw(8))
	f.xorInto(fw(2), fw(3)) // r1
	f.xorInto(fw(5), fw(6)) // r2, r3 is fw(8)
	f.clmulPoly(fw(8), true)
	f.bsrl8(tmp(1), tmp(0))
	f.xorInto(fw(5), tmp(1))
	f.bsll8(tmp(1), tmp(0))
	f.xorInto(fw(2), tmp(1))
	f.clmulPoly(fw(8), false)
	f.xorInto(fw(2), tmp(0))
	f.clmulPoly(fw(5), true)
	f.bsrl8(tmp(1), tmp(0))
	f.xorInto(fw(2), tmp(1))
	f.bsll8(tmp(1), tmp(0))
	f.xorInto(fw(0), tmp(1))
	f.clmulPoly(fw(5), false)
	f.xorInto(fw(0), tmp(0))
	e.opf("VMOV %s, %s", vb(fw(0)), vb(dLo))
	e.opf("VMOV %s, %s", vb(fw(2)), vb(dHi))
}
