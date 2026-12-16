//nolint:depguard,ireturn,mnd,revive,varnamelen // avo registers are interfaces, and the names and numbers are the C's
package main

import (
	"fmt"

	. "github.com/mmcloughlin/avo/build"
	. "github.com/mmcloughlin/avo/operand"
	. "github.com/mmcloughlin/avo/reg"
)

// The four-lane QS kernels run the algorithm of qs.go on 4 bytes of the circuit
// at a time, one in each 128-bit lane of a zmm register, as upstream's avx512
// build does with LANES 4 (qs_gather, qs.h:194-212, and qs_encryption,
// qs.h:652-672). qsGen with fourLanes has the primitives of this file for what
// differs from one lane: where the bytes and weights of the lanes are read from,
// how the masks of their values are built, and how the lanes add up.

// scratchQS512 is the scratch of the four-lane QS kernels: the most that any
// of them lays out, which is the prover's forward S-box at lambda 192 and 256.
// It must be that of core.scratchQS512.
const scratchQS512 = 40960

// laneAt returns the addresses of the byte of lane q at disp from p: the bytes
// of the circuit are 257 bytes apart.
func laneAt(p GPVirtual, disp int) [4]Mem {
	var m [4]Mem
	for q := range m {
		m[q] = at(p, 257*q+disp)
	}

	return m
}

// zgather returns the vector whose lane q is the 16 bytes at m[q]. Lane 0 comes
// from a broadcast, which writes the whole register: avo takes a write to
// the xmm view of a zmm register to leave the rest live, and a register that is
// live from the start of the kernel would stay allocated round its loop.
func zgather(m [4]Mem) VecVirtual {
	z := ZMM()

	for q := range m {
		zlaneIn(q, m[q], z)
	}

	return z
}

// zgatherElems is zgatherFull with zgather.
func zgatherElems(lambda int, m [4]Mem) zfv {
	a := zfv{lo: zgather(m), hi: nil}

	if lambda > 128 {
		var h [4]Mem
		for q := range h {
			h[q] = m[q].Offset(16)
		}

		a.hi = zgather(h)
	}

	return a
}

// zloadFull reads the elements that zstoreFv wrote.
func zloadFull(lambda int, src Mem) zfv {
	a := zfv{lo: ZMM(), hi: nil}
	VMOVDQU64(src, a.lo)

	if lambda > 128 {
		a.hi = ZMM()
		VMOVDQU64(src.Offset(zmmSize), a.hi)
	}

	return a
}

// zbroadcastFull returns the 32 bytes at src, which hold an element, in every
// lane.
func zbroadcastFull(lambda int, src Mem) zfv {
	a := zfv{lo: ZMM(), hi: nil}
	VBROADCASTI32X4(src, a.lo)

	if lambda > 128 {
		a.hi = ZMM()
		VBROADCASTI32X4(src.Offset(16), a.hi)
	}

	return a
}

// zmasksOf stores the masks of the bits of the values of the 4 bytes at p, and
// of the bytes that the affine map of the S-box takes them to if affine is set.
// Each value goes to every byte of its lane, so a dword of the lane holds it
// 4 times, and bitMask picks bit b of the lowest byte of the dwords. The values
// are secret, and only shifts and moves depend on them.
func (g *qsGen) zmasksOf(p GPVirtual, affine bool) {
	v := ZMM()

	for q := range fourLanes {
		// Lane 0 broadcasts to the whole register, as zgather does.
		dst := v
		if q > 0 {
			dst = XMM()
		}

		src := at(p, 257*q+256)

		if affine {
			b := GP32()
			MOVBLZX(src, b)
			VPBROADCASTB(affineValue(b), dst)
		} else {
			VPBROADCASTB(src, dst)
		}

		if q > 0 {
			VINSERTI32X4(imm(q), dst, v, v)
		}
	}

	for b := range 8 {
		VMOVDQU64(bitMask(v, b), at(g.scr, g.maskAt+zmmSize*b))
	}
}

// zselected is selected for four lanes: the masks of bit b are those of the 4
// bytes.
func (g *qsGen) zselected(m Mem, b int) zfv {
	x := zbroadcastFull(g.lambda, m)
	mask := at(g.scr, g.maskAt+zmmSize*b)

	VPANDQ(mask, x.lo, x.lo)

	if g.lambda > 128 {
		VPANDQ(mask, x.hi, x.hi)
	}

	return x
}

// zloadWeight returns the weights of the 4 lanes, whose indices are the 16-bit
// values at m(q). The indices are public.
func (g *qsGen) zloadWeight(m func(q int) Mem) zfv {
	base := GP64()
	LEAQ(stateMem(g.sp, "weight"), base)

	a := zfv{lo: ZMM(), hi: nil}
	if g.lambda > 128 {
		a.hi = ZMM()
	}

	for q := range fourLanes {
		idx := GP64()
		MOVWQZX(m(q), idx)
		SHLQ(imm(5), idx)

		w := atIdx(base, idx, 0)
		zlaneIn(q, w, a.lo)

		if g.lambda > 128 {
			zlaneIn(q, w.Offset(16), a.hi)
		}
	}

	return a
}

// zlaneIn puts the 16 bytes at m in lane q of z. Lane 0 broadcasts, which
// writes the whole register, as zgather explains.
func zlaneIn(q int, m Mem, z VecVirtual) {
	if q == 0 {
		VBROADCASTI32X4(m, z)

		return
	}

	VINSERTI32X4(imm(q), m, z, z)
}

// zflush reduces the accumulator w, adds up its 4 lanes and XORs the sum into
// the element at dst (fv_hsum_store after fw_reduce, qs.h:954-959). The bytes of
// dst above lambda/8 are zero, and stay so.
func (g *qsGen) zflush(w fw, dst Mem) {
	l := g.lambda
	r := hsum(l, zreduce(l, zfw(w), g.polys[0], g.polys[1]))
	old := fv{lo: xload(dst), hi: nil}

	if l > 128 {
		old.hi = xload(dst.Offset(16))
	}

	r = xxorFv(l, r, old)
	VMOVDQU64(r.lo, dst)

	if l > 128 {
		VMOVDQU64(r.hi, dst.Offset(16))
	}
}

// genQSHornerAVX512 emits qsHorner<lambda>AVX512: the evaluation of the ell rows
// at the 4 points of the proof by Horner's rule, with a point in each lane. It
// is the vole hash's walk over the rows without the fifth stream, which
// has the point of 64 bits that the lanes have no room for here. The points are
// the 32-byte elements at pts, and the sum of lane q goes to y[q], in its
// lambda/8 bytes.
func genQSHornerAVX512(lambda int, polys [2]Mem) {
	// The walk lays out the scratch of the vole hash, which the QS wrapper checks
	// for by scratchQS. The conversion to uint fails to compile if it is larger.
	const _ uint = scratchQS - scratchZVH

	name := fmt.Sprintf("qsHorner%dAVX512", lambda)
	Implement(name)
	Attributes(NOSPLIT)

	k := &zvoleKernel{
		lambda: lambda, lb: lambda / 8, scr: loadGP(Param("scratch").Base()), poly: polys,
		shifts: [2]Mem{}, one: nil, noFifth: true,
	}
	pts := loadGP(Param("pts"))
	rows := loadGP(Param("rows").Base())
	ell := loadGP(Param("ell"))
	out := loadGP(Param("y"))
	labels := newLabels(name)

	var points [4]Mem
	for q := range points {
		points[q] = at(pts, 32*q)
	}

	k.preparePoints(points)

	blocks, rem := GP64(), GP64()
	MOVQ(ell, blocks)
	SHRQ(Imm(3), blocks)
	MOVQ(ell, rem)
	ANDQ(imm32(7), rem)

	y, _ := k.walk(rows, blocks, rem, false, labels)

	for q := range fourLanes {
		xstoreExact(lambda, zlane(lambda, y, q), at(out, 32*q))
	}

	VZEROUPPER()
	RET()
}

// genQSAVX512 emits the kernels of the core-avx512 unit.
func genQSAVX512() {
	polys := newZPolys()

	for _, lambda := range []int{128, 192, 256} {
		genQSHornerAVX512(lambda, polys)

		for _, prove := range []bool{true, false} {
			genSboxFwd(lambda, fourLanes, prove, polys)
			genSboxInv(lambda, fourLanes, prove, polys)
		}
	}
}
