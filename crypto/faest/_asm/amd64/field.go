//nolint:depguard,ireturn,mnd,revive,varnamelen // avo registers are interfaces, and the names and numbers are the C's
package main

import (
	. "github.com/mmcloughlin/avo/build"
	. "github.com/mmcloughlin/avo/operand"
	. "github.com/mmcloughlin/avo/reg"
)

// The field helpers port fast/field.h for one lane: an element of GF(2^lambda)
// is an fv, a lo and a hi vector (hi is unused for lambda 128, and holds only 64
// bits for 192). A product accumulates unreduced in an fw, the three
// Karatsuba columns l, m and h of each 128-bit limb pair, and fwReduce
// folds it. An fk is an fv prepared as the second factor, with its Karatsuba
// sums, and lives in memory: the CLMUL instructions take it as an operand.

// fv is a field element in registers.
type fv struct{ lo, hi VecVirtual }

// fkSize is the bytes of an fk in memory: x.lo, x.hi, lo_f, hi_f, sum and
// sum_f, a vector each.
const (
	fkSize = 96
	fvSize = 32

	// The offsets of the parts of an fk.
	fkXLo  = 0
	fkXHi  = 16
	fkLoF  = 32
	fkHiF  = 48
	fkSum  = 64
	fkSumF = 80
)

// fk is a prepared field element in memory.
type fk struct{ at Mem }

func (k fk) part(off int) Mem { return k.at.Offset(off) }

// fw is the unreduced product of the limbs (fw in field.h:10-12). A nil vector
// is zero.
type fw struct{ l0, m0, h0, l1, m1, h1, l2, m2, h2 VecVirtual }

// accumulate XORs v into *acc.
func accumulate(acc *VecVirtual, v VecVirtual) {
	if *acc == nil {
		*acc = v

		return
	}

	VPXOR(v, *acc, *acc)
}

// swap64 returns v with its two quadwords swapped.
func swap64(v VecVirtual) VecVirtual {
	t := XMM()
	VPSHUFD(Imm(0x4e), v, t)

	return t
}

// clmul returns the carry-less product of a quadword of a and one of b. The
// immediate is Intel's: bit 0 picks the quadword of a, bit 4 that of b.
func clmul(imm uint8, b Op, a VecVirtual) VecVirtual {
	t := XMM()
	VPCLMULQDQ(Imm(uint64(imm)), b, a, t)

	return t
}

// halves returns v XOR the swap of its quadwords, the Karatsuba sum of its halves.
func halves(v VecVirtual) VecVirtual {
	t := XMM()
	VPXOR(swap64(v), v, t)

	return t
}

// fkPrepare writes the fk of a to memory (fk_prepare, field.h:46-61).
func fkPrepare(lambda int, a fv, dst fk) {
	VMOVDQU(a.lo, dst.part(fkXLo))
	VMOVDQU(halves(a.lo), dst.part(fkLoF))

	if lambda == 128 {
		return
	}

	sum := XMM()
	VPXOR(a.hi, a.lo, sum)
	VMOVDQU(a.hi, dst.part(fkXHi))
	VMOVDQU(halves(a.hi), dst.part(fkHiF))
	VMOVDQU(sum, dst.part(fkSum))
	VMOVDQU(halves(sum), dst.part(fkSumF))
}

// mulAdd adds the product of a and b to acc (fw_mul_add, field.h:63-98).
func mulAdd(lambda int, acc *fw, a fv, b fk) {
	accumulate(&acc.l0, clmul(0x00, b.part(fkXLo), a.lo))
	accumulate(&acc.h0, clmul(0x11, b.part(fkXLo), a.lo))
	accumulate(&acc.m0, clmul(0x00, b.part(fkLoF), halves(a.lo)))

	if lambda == 128 {
		return
	}

	sum := XMM()
	VPXOR(a.hi, a.lo, sum)

	accumulate(&acc.l2, clmul(0x00, b.part(fkXHi), a.hi))
	accumulate(&acc.l1, clmul(0x00, b.part(fkSum), sum))

	if lambda == 256 {
		accumulate(&acc.h2, clmul(0x11, b.part(fkXHi), a.hi))
		accumulate(&acc.m2, clmul(0x00, b.part(fkHiF), halves(a.hi)))
		accumulate(&acc.h1, clmul(0x11, b.part(fkSum), sum))
	} else {
		accumulate(&acc.h1, clmul(0x11, b.part(fkSum), sum))
	}

	accumulate(&acc.m1, clmul(0x00, b.part(fkSumF), halves(sum)))
}

// bsl8 and bsr8 shift a vector by 8 bytes.
func bsl8(v VecVirtual) VecVirtual {
	t := XMM()
	VPSLLDQ(Imm(8), v, t)

	return t
}

func bsr8(v VecVirtual) VecVirtual {
	t := XMM()
	VPSRLDQ(Imm(8), v, t)

	return t
}

// xor3 returns the XOR of up to three vectors, any of which may be nil.
func xorV(vs ...VecVirtual) VecVirtual {
	var out VecVirtual

	for _, v := range vs {
		if v != nil {
			accumulate(&out, v)
		}
	}

	if out == nil {
		out = XMM()
		VPXOR(out, out, out)
	}

	return out
}

// combine is karatsuba_combine (field.h:100-107): the 256-bit product of one
// limb pair from its l, m and h columns.
func combine(l, m, h VecVirtual) (VecVirtual, VecVirtual) {
	if l == nil {
		l = zeroV()
	}

	if m == nil {
		m = zeroV()
	}

	if h == nil {
		h = zeroV()
	}

	mid := XMM()
	VPXOR(l, m, mid)
	VPXOR(h, mid, mid)

	lo, hi := XMM(), XMM()
	VPXOR(bsl8(mid), l, lo)
	VPXOR(bsr8(mid), h, hi)

	return lo, hi
}

// zeroV returns a zero vector.
func zeroV() VecVirtual {
	z := XMM()
	VPXOR(z, z, z)

	return z
}

// storeFv writes a to memory, 32 bytes for lambda above 128 and 16 for 128.
func storeFv(lambda int, a fv, dst Mem) {
	VMOVDQU(a.lo, dst)

	if lambda > 128 {
		VMOVDQU(a.hi, dst.Offset(16))
	}
}

// loadFv reads the fv that storeFv wrote.
func loadFv(lambda int, src Mem) fv {
	a := fv{lo: load(src), hi: nil}

	if lambda > 128 {
		a.hi = load(src.Offset(16))
	}

	return a
}

// loadExact reads the lambda/8 bytes at src, and no more: the 24 bytes of
// 192 are a vector and a quadword. The bytes past lambda/8 of the result
// are zero.
func loadExact(lambda int, src Mem) fv {
	a := fv{lo: load(src), hi: nil}

	switch lambda {
	case 192:
		a.hi = XMM()
		VMOVQ(src.Offset(16), a.hi)
	case 256:
		a.hi = load(src.Offset(16))
	}

	return a
}

// storeExact writes the lambda/8 bytes of a to dst, and no more.
func storeExact(lambda int, a fv, dst Mem) {
	VMOVDQU(a.lo, dst)

	switch lambda {
	case 192:
		VMOVQ(a.hi, dst.Offset(16))
	case 256:
		VMOVDQU(a.hi, dst.Offset(16))
	}
}

// mulFv returns a*b for an fk b, reduced.
func mulFv(lambda int, a fv, b fk, poly128, poly256 Mem) fv {
	var acc fw

	mulAdd(lambda, &acc, a, b)

	return reduce(lambda, acc, poly128, poly256)
}

// reduce returns the reduced product of acc (fw_reduce, field.h:109-194, the
// CLMUL variants). poly128 and poly256 are the memory of (0x87, 0) and
// (0x425, 0).
func reduce(lambda int, acc fw, poly128, poly256 Mem) fv {
	switch lambda {
	case 128:
		return reduce128(acc, poly128)
	case 192:
		return reduce192(acc, poly128)
	default:
		return reduce256(acc, poly256)
	}
}

func reduce128(acc fw, polyMem Mem) fv {
	lo, hi := combine(acc.l0, acc.m0, acc.h0)
	t0 := clmul(0x00, polyMem, hi)
	t1 := clmul(0x01, polyMem, hi)
	t2 := clmul(0x01, polyMem, t1)

	r := XMM()
	VPXOR(bsl8(t1), t2, r)
	VPXOR(t0, r, r)
	VPXOR(lo, r, r)

	return fv{lo: r, hi: nil}
}

func reduce192(acc fw, polyMem Mem) fv {
	p0lo, p0hi := combine(acc.l0, acc.m0, acc.h0)
	p1lo, p1hi := combine(acc.l1, acc.m1, acc.h1)
	p1lo = xorV(p1lo, p0lo, acc.l2)
	p1hi = xorV(p1hi, p0hi)
	r0 := p0lo
	r1 := xorV(p0hi, p1lo)
	r2 := xorV(p1hi, acc.l2)

	t := clmul(0x01, polyMem, r2)
	r1 = xorV(r1, t)
	t = clmul(0x00, polyMem, r2)
	r0 = xorV(r0, bsl8(t))
	r1 = xorV(r1, bsr8(t))
	t = clmul(0x01, polyMem, r1)
	r0 = xorV(r0, t)

	hi := XMM()
	VMOVQ(r1, hi) // V_KEEP_LO64

	return fv{lo: r0, hi: hi}
}

func reduce256(acc fw, polyMem Mem) fv {
	p0lo, p0hi := combine(acc.l0, acc.m0, acc.h0)
	p1lo, p1hi := combine(acc.l1, acc.m1, acc.h1)
	p2lo, p2hi := combine(acc.l2, acc.m2, acc.h2)
	p1lo = xorV(p1lo, p0lo, p2lo)
	p1hi = xorV(p1hi, p0hi, p2hi)
	r0 := p0lo
	r1 := xorV(p0hi, p1lo)
	r2 := xorV(p1hi, p2lo)
	r3 := p2hi

	t := clmul(0x01, polyMem, r3)
	r2 = xorV(r2, bsr8(t))
	r1 = xorV(r1, bsl8(t))
	t = clmul(0x00, polyMem, r3)
	r1 = xorV(r1, t)
	t = clmul(0x01, polyMem, r2)
	r1 = xorV(r1, bsr8(t))
	r0 = xorV(r0, bsl8(t))
	t = clmul(0x00, polyMem, r2)
	r0 = xorV(r0, t)

	return fv{lo: r0, hi: r1}
}

// newPolys emits the constants (0x87, 0) of the reduction by x^128+x^7+x^2+x+1,
// which 192 bits use too, and (0x425, 0) of the reduction by
// x^256+x^10+x^5+x^2+1.
func newPolys() [2]Mem {
	var m [2]Mem

	m[0] = GLOBL("faestPoly128", RODATA|NOPTR)

	DATA(0, U64(0x87))
	DATA(8, U64(0))

	m[1] = GLOBL("faestPoly256", RODATA|NOPTR)

	DATA(0, U64(0x425))
	DATA(8, U64(0))

	return m
}

// storeFull writes the 32 bytes of a field element, with zeros above lambda
// bits: a is zero there, except that 128 bits have no hi.
func storeFull(lambda int, a fv, dst Mem) {
	VMOVDQU(a.lo, dst)

	if lambda == 128 {
		z := zeroV()
		VMOVDQU(z, dst.Offset(16))

		return
	}

	VMOVDQU(a.hi, dst.Offset(16))
}

// loadFull reads the 32 bytes of a field element that storeFull wrote, or the
// tags of a circuit byte, which are zero above lambda bits.
func loadFull(lambda int, src Mem) fv {
	a := fv{lo: load(src), hi: nil}

	if lambda > 128 {
		a.hi = load(src.Offset(16))
	}

	return a
}

// xorFv returns a^b.
func xorFv(lambda int, a, b fv) fv {
	r := fv{lo: XMM(), hi: nil}
	VPXOR(b.lo, a.lo, r.lo)

	if lambda > 128 {
		r.hi = XMM()
		VPXOR(b.hi, a.hi, r.hi)
	}

	return r
}

// zeroFv returns the zero element.
func zeroFv(lambda int) fv {
	r := fv{lo: zeroV(), hi: nil}
	if lambda > 128 {
		r.hi = zeroV()
	}

	return r
}

// assignFv copies src into the registers of dst, which a loop carries.
func assignFv(lambda int, dst, src fv) {
	VMOVDQA(src.lo, dst.lo)

	if lambda > 128 {
		VMOVDQA(src.hi, dst.hi)
	}
}
