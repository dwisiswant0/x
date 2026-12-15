//nolint:depguard,ireturn,mnd,revive,varnamelen // avo registers are interfaces, and the names and numbers are the C's
package main

import (
	. "github.com/mmcloughlin/avo/build"
	. "github.com/mmcloughlin/avo/operand"
	. "github.com/mmcloughlin/avo/reg"
)

// The z-prefixed helpers are the field helpers of field.go on zmm registers:
// four elements of GF(2^lambda), one in each 128-bit lane (the V of upstream's
// avx512 build, LANES 4). VPCLMULQDQ, the byte shifts and the shuffles work
// within a lane, so every formula of field.go carries over with the
// instruction swapped and a 64-byte operand in place of a 16-byte one.

// zfv is four field elements in registers, one per lane.
type zfv struct{ lo, hi VecVirtual }

// Sizes of the in-memory forms: a zfv is a lo and a hi vector of 64 bytes, and
// a zfk the six parts of fk, each a zmm.
const (
	zvSize  = 128
	zkSize  = 384
	zkXLo   = 0
	zkXHi   = 64
	zkLoF   = 128
	zkHiF   = 192
	zkSum   = 256
	zkSumF  = 320
	zmmSize = 64
)

// zfk is four prepared field elements in memory.
type zfk struct{ at Mem }

func (k zfk) part(off int) Mem { return k.at.Offset(off) }

// zfw is the unreduced product of the limbs, for four lanes (fw in field.h).
// A nil vector is zero.
type zfw struct{ l0, m0, h0, l1, m1, h1, l2, m2, h2 VecVirtual }

// asZ returns the zmm view of an xmm or ymm virtual register. Writing the
// narrow view with a VEX or EVEX instruction zeroes the upper bits, so a value
// loaded with VMOVDQU or VMOVQ is a zmm that has it in lane 0 and zeros above.
func asZ(v VecVirtual) VecVirtual {
	z, ok := v.AsZ().(VecVirtual)
	if !ok {
		panic("avo: a virtual vector register has no zmm view")
	}

	return z
}

// zzero returns a zero zmm.
func zzero() VecVirtual {
	z := ZMM()
	VPXORQ(z, z, z)

	return z
}

// zxorInto XORs v into *acc.
func zxorInto(acc *VecVirtual, v VecVirtual) {
	if *acc == nil {
		*acc = v

		return
	}

	VPXORQ(v, *acc, *acc)
}

// zxor returns the XOR of up to three vectors, any of which may be nil.
func zxor(vs ...VecVirtual) VecVirtual {
	var out VecVirtual

	for _, v := range vs {
		if v != nil {
			zxorInto(&out, v)
		}
	}

	if out == nil {
		out = zzero()
	}

	return out
}

// zswap64 returns v with the two quadwords of each lane swapped.
func zswap64(v VecVirtual) VecVirtual {
	t := ZMM()
	VPSHUFD(Imm(0x4e), v, t)

	return t
}

// zhalves returns v XOR the swap of its quadwords, in each lane.
func zhalves(v VecVirtual) VecVirtual {
	t := ZMM()
	VPXORQ(zswap64(v), v, t)

	return t
}

// zclmul returns the carry-less product of a quadword of each lane of a and
// of b. The immediate is Intel's, as in clmul.
func zclmul(imm uint8, b Op, a VecVirtual) VecVirtual {
	t := ZMM()
	VPCLMULQDQ(Imm(uint64(imm)), b, a, t)

	return t
}

// zbsl8 and zbsr8 shift each lane by 8 bytes.
func zbsl8(v VecVirtual) VecVirtual {
	t := ZMM()
	VPSLLDQ(Imm(8), v, t)

	return t
}

func zbsr8(v VecVirtual) VecVirtual {
	t := ZMM()
	VPSRLDQ(Imm(8), v, t)

	return t
}

// zbroadcast0 returns a with its lane 0 in every lane.
func zbroadcast0(a VecVirtual) VecVirtual {
	t := ZMM()
	VSHUFI64X2(Imm(0), a, a, t)

	return t
}

// zlane returns the element of lane i of a, as an fv of xmm registers.
func zlane(lambda int, a zfv, i int) fv {
	return fv{lo: laneOf(a.lo, i), hi: laneHi(lambda, a.hi, i)}
}

// laneOf returns lane i of v as an xmm register.
func laneOf(v VecVirtual, i int) VecVirtual {
	if i == 0 {
		x, ok := v.AsX().(VecVirtual)
		if !ok {
			panic("avo: a virtual vector register has no xmm view")
		}

		return x
	}

	x := XMM()
	VEXTRACTI32X4(imm(i), v, x)

	return x
}

// laneHi is laneOf for the hi vector, which 128 bits don't have.
func laneHi(lambda int, v VecVirtual, i int) VecVirtual {
	if lambda == 128 {
		return nil
	}

	return laneOf(v, i)
}

// zfkPrepare writes the zfk of a to memory (fk_prepare, field.h:46-61).
func zfkPrepare(lambda int, a zfv, dst zfk) {
	VMOVDQU64(a.lo, dst.part(zkXLo))
	VMOVDQU64(zhalves(a.lo), dst.part(zkLoF))

	if lambda == 128 {
		return
	}

	sum := ZMM()
	VPXORQ(a.hi, a.lo, sum)
	VMOVDQU64(a.hi, dst.part(zkXHi))
	VMOVDQU64(zhalves(a.hi), dst.part(zkHiF))
	VMOVDQU64(sum, dst.part(zkSum))
	VMOVDQU64(zhalves(sum), dst.part(zkSumF))
}

// zmulAdd adds the product of a and b to acc (fw_mul_add, field.h:63-98).
func zmulAdd(lambda int, acc *zfw, a zfv, b zfk) {
	zxorInto(&acc.l0, zclmul(0x00, b.part(zkXLo), a.lo))
	zxorInto(&acc.h0, zclmul(0x11, b.part(zkXLo), a.lo))
	zxorInto(&acc.m0, zclmul(0x00, b.part(zkLoF), zhalves(a.lo)))

	if lambda == 128 {
		return
	}

	sum := ZMM()
	VPXORQ(a.hi, a.lo, sum)

	zxorInto(&acc.l2, zclmul(0x00, b.part(zkXHi), a.hi))
	zxorInto(&acc.l1, zclmul(0x00, b.part(zkSum), sum))
	zxorInto(&acc.h1, zclmul(0x11, b.part(zkSum), sum))

	if lambda == 256 {
		zxorInto(&acc.h2, zclmul(0x11, b.part(zkXHi), a.hi))
		zxorInto(&acc.m2, zclmul(0x00, b.part(zkHiF), zhalves(a.hi)))
	}

	zxorInto(&acc.m1, zclmul(0x00, b.part(zkSumF), zhalves(sum)))
}

// zcombine is karatsuba_combine (field.h:100-107): the 512-bit product of one
// limb pair from its l, m and h columns, in each lane.
func zcombine(l, m, h VecVirtual) (VecVirtual, VecVirtual) {
	if l == nil {
		l = zzero()
	}

	if m == nil {
		m = zzero()
	}

	if h == nil {
		h = zzero()
	}

	mid := ZMM()
	VPXORQ(l, m, mid)
	VPXORQ(h, mid, mid)

	lo, hi := ZMM(), ZMM()
	VPXORQ(zbsl8(mid), l, lo)
	VPXORQ(zbsr8(mid), h, hi)

	return lo, hi
}

// zmulFv returns a*b for a zfk b, reduced.
func zmulFv(lambda int, a zfv, b zfk, poly128, poly256 Mem) zfv {
	var acc zfw

	zmulAdd(lambda, &acc, a, b)

	return zreduce(lambda, acc, poly128, poly256)
}

// zreduce returns the reduced product of acc (fw_reduce, field.h:109-194, the
// CLMUL variants). poly128 and poly256 are the memory of (0x87, 0) and
// (0x425, 0) in every lane.
func zreduce(lambda int, acc zfw, poly128, poly256 Mem) zfv {
	switch lambda {
	case 128:
		return zreduce128(acc, poly128)
	case 192:
		return zreduce192(acc, poly128)
	default:
		return zreduce256(acc, poly256)
	}
}

func zreduce128(acc zfw, polyMem Mem) zfv {
	lo, hi := zcombine(acc.l0, acc.m0, acc.h0)
	t0 := zclmul(0x00, polyMem, hi)
	t1 := zclmul(0x01, polyMem, hi)
	t2 := zclmul(0x01, polyMem, t1)

	r := ZMM()
	VPXORQ(zbsl8(t1), t2, r)
	VPXORQ(t0, r, r)
	VPXORQ(lo, r, r)

	return zfv{lo: r, hi: nil}
}

func zreduce192(acc zfw, polyMem Mem) zfv {
	p0lo, p0hi := zcombine(acc.l0, acc.m0, acc.h0)
	p1lo, p1hi := zcombine(acc.l1, acc.m1, acc.h1)
	p1lo = zxor(p1lo, p0lo, acc.l2)
	p1hi = zxor(p1hi, p0hi)
	r0 := p0lo
	r1 := zxor(p0hi, p1lo)
	r2 := zxor(p1hi, acc.l2)

	t := zclmul(0x01, polyMem, r2)
	r1 = zxor(r1, t)
	t = zclmul(0x00, polyMem, r2)
	r0 = zxor(r0, zbsl8(t))
	r1 = zxor(r1, zbsr8(t))
	t = zclmul(0x01, polyMem, r1)
	r0 = zxor(r0, t)

	// V_KEEP_LO64: the low quadword of each lane, with zero above.
	hi := ZMM()
	VPSLLDQ(Imm(8), r1, hi)
	VPSRLDQ(Imm(8), hi, hi)

	return zfv{lo: r0, hi: hi}
}

//nolint:dupl // reduce256 on zmm registers: the same formulas with the instructions of another width
func zreduce256(acc zfw, polyMem Mem) zfv {
	p0lo, p0hi := zcombine(acc.l0, acc.m0, acc.h0)
	p1lo, p1hi := zcombine(acc.l1, acc.m1, acc.h1)
	p2lo, p2hi := zcombine(acc.l2, acc.m2, acc.h2)
	p1lo = zxor(p1lo, p0lo, p2lo)
	p1hi = zxor(p1hi, p0hi, p2hi)
	r0 := p0lo
	r1 := zxor(p0hi, p1lo)
	r2 := zxor(p1hi, p2lo)
	r3 := p2hi

	t := zclmul(0x01, polyMem, r3)
	r2 = zxor(r2, zbsr8(t))
	r1 = zxor(r1, zbsl8(t))
	t = zclmul(0x00, polyMem, r3)
	r1 = zxor(r1, t)
	t = zclmul(0x01, polyMem, r2)
	r1 = zxor(r1, zbsr8(t))
	r0 = zxor(r0, zbsl8(t))
	t = zclmul(0x00, polyMem, r2)
	r0 = zxor(r0, t)

	return zfv{lo: r0, hi: r1}
}

// newZPolys emits the constants of the reduction, as newPolys does, with the
// pair (0x87, 0) or (0x425, 0) repeated for each of the four lanes.
func newZPolys() [2]Mem {
	var m [2]Mem

	for i, p := range []struct {
		name string
		poly uint64
	}{{"faestPoly128x4", 0x87}, {"faestPoly256x4", 0x425}} {
		m[i] = GLOBL(p.name, RODATA|NOPTR)

		for lane := range 4 {
			DATA(16*lane, U64(p.poly))
			DATA(16*lane+8, U64(0))
		}
	}

	return m
}

// zstoreFv writes a to memory: 64 bytes of lo, then for lambda above 128 64 of hi.
func zstoreFv(lambda int, a zfv, dst Mem) {
	VMOVDQU64(a.lo, dst)

	if lambda > 128 {
		VMOVDQU64(a.hi, dst.Offset(zmmSize))
	}
}

// zxorFv returns a^b.
func zxorFv(lambda int, a, b zfv) zfv {
	r := zfv{lo: ZMM(), hi: nil}
	VPXORQ(b.lo, a.lo, r.lo)

	if lambda > 128 {
		r.hi = ZMM()
		VPXORQ(b.hi, a.hi, r.hi)
	}

	return r
}

// zzeroFv returns four zero elements.
func zzeroFv(lambda int) zfv {
	r := zfv{lo: zzero(), hi: nil}
	if lambda > 128 {
		r.hi = zzero()
	}

	return r
}

// zassignFv copies src into the registers of dst, which a loop carries.
func zassignFv(lambda int, dst, src zfv) {
	VMOVDQA64(src.lo, dst.lo)

	if lambda > 128 {
		VMOVDQA64(src.hi, dst.hi)
	}
}

// zbroadcastFv returns the element in lane 0 of a in every lane.
func zbroadcastFv(lambda int, a zfv) zfv {
	r := zfv{lo: zbroadcast0(a.lo), hi: nil}
	if lambda > 128 {
		r.hi = zbroadcast0(a.hi)
	}

	return r
}

// zlane0 returns the element of x in lane 0, with zeros in the other lanes.
func zlane0(x fv) zfv {
	a := zfv{lo: asZ(x.lo), hi: nil}
	if x.hi != nil {
		a.hi = asZ(x.hi)
	}

	return a
}

// zbroadcastExact returns the lambda/8 bytes at src in every lane, with zeros
// above them, and reads no more than those bytes. The 24 bytes of 192 are a
// vector and a quadword: the quadword is the high half of the 16 bytes that
// end at the element, so that the load stays inside it.
func zbroadcastExact(lambda int, src Mem) zfv {
	a := zfv{lo: ZMM(), hi: nil}
	VBROADCASTI32X4(src, a.lo)

	switch lambda {
	case 192:
		h := ZMM()
		VBROADCASTI32X4(src.Offset(8), h)
		a.hi = zbsr8(h)
	case 256:
		a.hi = ZMM()
		VBROADCASTI32X4(src.Offset(16), a.hi)
	}

	return a
}

// zgather16 returns the vector whose lane q is the 16 bytes at m[q].
func zgather16(m [4]Mem) VecVirtual {
	z := ZMM()
	VMOVDQU64(m[0], z.AsX())

	for q := 1; q < 4; q++ {
		VINSERTI32X4(Imm(uint64(q)), m[q], z, z)
	}

	return z
}

// zgatherExact returns the elements at m[q] in lane q, as zbroadcastExact
// reads one.
func zgatherExact(lambda int, m [4]Mem) zfv {
	a := zfv{lo: zgather16(m), hi: nil}

	switch lambda {
	case 192:
		var h [4]Mem
		for q := range h {
			h[q] = m[q].Offset(8)
		}

		a.hi = zbsr8(zgather16(h))
	case 256:
		var h [4]Mem
		for q := range h {
			h[q] = m[q].Offset(16)
		}

		a.hi = zgather16(h)
	}

	return a
}

// zgatherFull returns the 32-byte elements at m[q] in lane q (the form that
// zstoreFv's lanes have in scratch).
func zgatherFull(lambda int, m [4]Mem) zfv {
	a := zfv{lo: zgather16(m), hi: nil}

	if lambda > 128 {
		var h [4]Mem
		for q := range h {
			h[q] = m[q].Offset(16)
		}

		a.hi = zgather16(h)
	}

	return a
}

// The x-prefixed helpers are the xmm helpers of field.go in EVEX encodings.
// The register allocator may place an xmm virtual register in X16 to X31, which
// the VEX encodings of VMOVDQU and VPXOR can't address.

// xload returns the vector that holds m.
func xload(m Op) VecVirtual {
	v := XMM()
	VMOVDQU64(m, v)

	return v
}

// xzero returns a zero vector.
func xzero() VecVirtual {
	z := XMM()
	VPXORQ(z, z, z)

	return z
}

// xloadExact is loadExact in EVEX encodings.
func xloadExact(lambda int, src Mem) fv {
	a := fv{lo: xload(src), hi: nil}

	switch lambda {
	case 192:
		a.hi = XMM()
		VMOVQ(src.Offset(16), a.hi)
	case 256:
		a.hi = xload(src.Offset(16))
	}

	return a
}

// xstoreExact is storeExact in EVEX encodings.
func xstoreExact(lambda int, a fv, dst Mem) {
	VMOVDQU64(a.lo, dst)

	switch lambda {
	case 192:
		VMOVQ(a.hi, dst.Offset(16))
	case 256:
		VMOVDQU64(a.hi, dst.Offset(16))
	}
}

// xxorFv is xorFv in EVEX encodings.
func xxorFv(lambda int, a, b fv) fv {
	r := fv{lo: XMM(), hi: nil}
	VPXORQ(b.lo, a.lo, r.lo)

	if lambda > 128 {
		r.hi = XMM()
		VPXORQ(b.hi, a.hi, r.hi)
	}

	return r
}
