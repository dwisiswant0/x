//nolint:depguard,ireturn,mnd,revive,varnamelen // avo registers are interfaces, and the names and numbers are the C's
package main

import (
	"fmt"

	. "github.com/mmcloughlin/avo/build"
	. "github.com/mmcloughlin/avo/operand"
	. "github.com/mmcloughlin/avo/reg"
)

// The gf-avx512 kernels run four lanes of the gf kernels in one zmm
// register, as upstream's avx512 build does with LANES 4: leaf_hash_lanes
// (fast/leaves.h:48-122) hashes four leaves at a time, and vole_hash_impl
// (fast/universal.h:68-228) keeps the four points of the first four Horner
// streams in the four lanes of one register. The fifth stream, whose point has
// 64 bits, is split over the lanes instead: each lane takes two of the eight
// coefficients of a block, and the lanes add up at the end.

// Scratch layout of the leaf hash, in bytes. It overlays the vole hash's, as
// the two never run together.
const (
	zlfKeyOff  = 0                      // the 3*lambda-bit hash key, a vector per 128 bits, in every lane
	zlfKeyFOff = zlfKeyOff + 6*zmmSize  // each key vector XOR its swapped halves
	zlfProdOff = zlfKeyFOff + 6*zmmSize // the unreduced product, as 9 vectors
	scratchZLF = zlfProdOff + 9*zmmSize // the size of the leaf hash's scratch
	zlfGroup   = 4                      // leaves per group
)

// zleafGen is the state of one generated leaf hash kernel.
type zleafGen struct {
	lambda int
	n      int // limbs of lambda bits
	sp     int // vectors of the seed
	kp     int // vectors of the key
	scr    GPVirtual
}

func (g *zleafGen) key(k int) Mem  { return at(g.scr, zlfKeyOff+zmmSize*k) }
func (g *zleafGen) keyF(k int) Mem { return at(g.scr, zlfKeyFOff+zmmSize*k) }
func (g *zleafGen) prod(k int) Mem { return at(g.scr, zlfProdOff+zmmSize*k) }

// storeKey writes the key, which is 3*lambda/8 bytes with the rest of its last
// vector zero, to scratch in every lane, together with the swapped halves of
// each vector.
func (g *zleafGen) storeKey(uhash GPVirtual) {
	for k := range g.kp {
		v := ZMM()

		if g.lambda == 192 && k == g.kp-1 {
			x := XMM()
			VMOVQ(at(uhash, 16*k), x)
			v = zbroadcast0(asZ(x))
		} else {
			VBROADCASTI32X4(at(uhash, 16*k), v)
		}

		VMOVDQU64(v, g.key(k))
		VMOVDQU64(zhalves(v), g.keyF(k))
	}
}

// leafAt returns the addresses of the 16 bytes at disp in each of the 4 leaves.
func leafAt(p [4]GPVirtual, disp int) [4]Mem {
	var m [4]Mem
	for q := range m {
		m[q] = at(p[q], disp)
	}

	return m
}

// load8 returns the vector whose lane q has, in its low quadword, the 8 bytes
// at disp of leaf q, and zero above. It reads the 16 bytes that end with them,
// so that the load stays inside the leaf.
func (g *zleafGen) load8(p [4]GPVirtual, disp int) VecVirtual {
	return zbsr8(zgather16(leafAt(p, disp-8)))
}

// loadSeed loads the seed of each leaf, and the swapped halves.
func (g *zleafGen) loadSeed(p [4]GPVirtual) ([]VecVirtual, []VecVirtual) {
	seed, seedF := make([]VecVirtual, g.sp), make([]VecVirtual, g.sp)

	for i := range g.sp {
		var v VecVirtual

		if g.lambda == 192 && i == 1 {
			v = g.load8(p, 16*i)
		} else {
			v = zgather16(leafAt(p, 16*i))
		}

		seed[i], seedF[i] = v, zhalves(v)
	}

	return seed, seedF
}

// zcolumnTerms returns the lo, hi and mid sums of column k.
func zcolumnTerms(k, kp int, s, sf []VecVirtual, key, keyF func(int) Mem) (VecVirtual, VecVirtual, VecVirtual) {
	var lo, hi, mid VecVirtual

	for i := range s {
		j := k - i
		if j < 0 || j >= kp {
			continue
		}

		zxorInto(&lo, zclmul(0x00, key(j), s[i]))
		zxorInto(&hi, zclmul(0x11, key(j), s[i]))
		zxorInto(&mid, zclmul(0x00, keyF(j), sf[i]))
	}

	return lo, hi, mid
}

// multiply stores the product of the seed and the key to scratch, one column of
// 128 bits at a time: the column k, and the parts of the next that spill.
func (g *zleafGen) multiply(seed, seedF []VecVirtual) {
	var prevHi, prevMid VecVirtual

	cols := g.sp + g.kp - 1

	for k := range cols {
		lo, hi, mid := zcolumnTerms(k, g.kp, seed, seedF, g.key, g.keyF)

		VPTERNLOGQ(Imm(0x96), hi, lo, mid)

		t := ZMM()
		VPXORQ(zbsl8(mid), lo, t)

		if k > 0 {
			VPTERNLOGQ(Imm(0x96), zbsr8(prevMid), prevHi, t)
		}

		VMOVDQU64(t, g.prod(k))

		prevHi, prevMid = hi, mid
	}

	last := ZMM()
	VPXORQ(zbsr8(prevMid), prevHi, last)
	VMOVDQU64(last, g.prod(cols))
}

// fold folds the top n limbs of the product into the low 3n by the low terms
// of the field polynomial.
func (g *zleafGen) fold(poly VecVirtual) {
	targets := make(map[int]VecVirtual)
	order := []int{}

	target := func(idx int) VecVirtual {
		v, ok := targets[idx]
		if !ok {
			v = ZMM()
			VMOVDQU64(g.prod(idx), v)

			targets[idx] = v

			order = append(order, idx)
		}

		return v
	}

	for i := 3 * g.n; i < 4*g.n; i++ {
		t := ZMM()
		VPCLMULQDQ(imm(16*(i%2)), g.prod(i/2), poly, t)

		pos := i - 3*g.n
		if pos%2 == 0 {
			VPXORQ(t, target(pos/2), target(pos/2))

			continue
		}

		VPXORQ(zbsl8(t), target(pos/2), target(pos/2))
		VPXORQ(zbsr8(t), target(pos/2+1), target(pos/2+1))
	}

	for _, idx := range order {
		VMOVDQU64(targets[idx], g.prod(idx))
	}
}

// store writes the product plus the data after the seed to the outputs.
func (g *zleafGen) store(leaf, out [4]GPVirtual) {
	lb := g.lambda / 8

	for k := range g.kp {
		v := ZMM()
		VMOVDQU64(g.prod(k), v)

		last := g.lambda == 192 && k == g.kp-1

		var data VecVirtual

		if last {
			data = g.load8(leaf, lb+16*k)
		} else {
			data = zgather16(leafAt(leaf, lb+16*k))
		}

		VPXORQ(data, v, v)

		for q := range out {
			dst := at(out[q], 16*k)

			switch {
			case last:
				VMOVQ(laneOf(v, q), dst)
			case q == 0:
				VMOVDQU64(v.AsX(), dst)
			default:
				VEXTRACTI32X4(imm(q), v, dst)
			}
		}
	}
}

// genLeafHash512 emits leafHash<lambda>AVX512: leaf_hash_lanes for four leaves
// at a time, as genLeafHash does for one. The last group repeats its last
// leaf in the lanes it lacks, so they compute and store what that leaf does.
func genLeafHash512(lambda int) {
	n := lambda / 64
	g := &zleafGen{lambda: lambda, n: n, sp: (n + 1) / 2, kp: (3*n + 1) / 2, scr: nil}

	name := fmt.Sprintf("leafHash%dAVX512", lambda)
	Implement(name)
	Attributes(NOSPLIT)

	g.scr = loadGP(Param("scratch").Base())
	uhash := loadGP(Param("uhash"))
	leaves := loadGP(Param("leaves").Base())
	out := loadGP(Param("out").Base())
	rest := loadGP(Param("n"))

	g.storeKey(uhash)

	poly := ZMM()
	p := GP64()
	MOVQ(imm32(leafPoly(lambda)), p)
	VPBROADCASTQ(p, poly)

	// rest is the number of leaves after the first of the group.
	DECQ(rest)

	lb := lambda / 8

	loop := name + "_group"
	Label(loop)

	lp := lanePtrs(leaves, imm32(4*lb), rest)
	op := lanePtrs(out, imm32(3*lb), rest)

	seed, seedF := g.loadSeed(lp)
	g.multiply(seed, seedF)
	g.fold(poly)
	g.store(lp, op)

	ADDQ(imm32(zlfGroup*4*lb), leaves)
	ADDQ(imm32(zlfGroup*3*lb), out)
	SUBQ(imm32(zlfGroup), rest)
	jcc(JGE, loop, "the number of leaves is public")

	VZEROUPPER()
	RET()
}

// Scratch layout of the vole hash, in bytes. The kernels keep the secret
// powers of the points here, in the forms that the multiplications read.
const (
	zvPow4Off  = 0                    // z_4^0..z_4^8, as one element of 32 bytes each
	zvPowOff   = zvPow4Off + 9*32     // z_0..3^1..7, one per lane, as zfv
	zvWPowOff  = zvPowOff + 7*zvSize  // the two vectors of z_4's powers that the lanes take
	zvKeyOff   = zvWPowOff + 2*zvSize // z_0..3^1..8, as zfk
	zvKb1Off   = zvKeyOff + 8*zkSize  // z_4 in every lane, as zfk
	zvKb8Off   = zvKb1Off + zkSize    // z_4^8 in every lane, as zfk
	zvWKeyOff  = zvKb8Off + zkSize    // the two vectors of z_4's powers, as zfk
	zvRKeyOff  = zvWKeyOff + 2*zkSize // r_0..3, as zfk
	zvYLoOff   = zvRKeyOff + zkSize   // y_0..4: the lo parts, 16 bytes each
	zvYHiOff   = zvYLoOff + 5*16      // the hi parts
	scratchZVH = zvYHiOff + 5*16      // the size of the vole hash's scratch
	zvAbsorb   = 6                    // the masks that enter the streams
)

// scratchGFAVX512 is the scratch of the gf-avx512 kernels.
const scratchGFAVX512 = max(scratchZLF, scratchZVH)

// zvoleKernel is a vole hash function that is being emitted.
type zvoleKernel struct {
	lambda  int
	lb      int
	scr     GPVirtual
	poly    [2]Mem
	shifts  [2]Mem
	one     VecVirtual // (1, 0) in every lane
	noFifth bool       // the four streams of the lanes only, as the QS Horner kernel has
}

func (v *zvoleKernel) pow4(k int) Mem { return at(v.scr, zvPow4Off+32*k) }
func (v *zvoleKernel) pow(j int) Mem  { return at(v.scr, zvPowOff+zvSize*(j-1)) }
func (v *zvoleKernel) wpow(r int) Mem { return at(v.scr, zvWPowOff+zvSize*r) }
func (v *zvoleKernel) key(j int) zfk  { return zfk{at: at(v.scr, zvKeyOff+zkSize*(j-1))} }
func (v *zvoleKernel) kb1() zfk       { return zfk{at: at(v.scr, zvKb1Off)} }
func (v *zvoleKernel) kb8() zfk       { return zfk{at: at(v.scr, zvKb8Off)} }
func (v *zvoleKernel) wkey(r int) zfk { return zfk{at: at(v.scr, zvWKeyOff+zkSize*r)} }
func (v *zvoleKernel) rkey() zfk      { return zfk{at: at(v.scr, zvRKeyOff)} }

// mul returns a*b reduced.
func (v *zvoleKernel) mul(a zfv, b zfk) zfv { return zmulFv(v.lambda, a, b, v.poly[0], v.poly[1]) }

// genVoleHash512 emits voleHash<Bits|Rows><lambda>AVX512, the Horner
// evaluation of vole_hash_impl (universal.h:68-228).
func genVoleHash512(lambda int, fromBits bool, consts zconsts) {
	kind := "Rows"
	if fromBits {
		kind = "Bits"
	}

	name := fmt.Sprintf("voleHash%s%dAVX512", kind, lambda)
	Implement(name)
	Attributes(NOSPLIT)

	k := &zvoleKernel{
		lambda: lambda, lb: lambda / 8, scr: loadGP(Param("scratch").Base()),
		poly: consts.poly, shifts: consts.shifts, one: nil,
	}
	chall1 := loadGP(Param("chall1").Base())
	data := loadGP(Param("data").Base())
	ell := loadGP(Param("ell"))
	masks := loadGP(Param("masks"))
	out := loadGP(Param("out").Base())
	labels := newLabels(name)

	k.one = k.newOne()
	k.prepare(chall1)

	blocks, rem := GP64(), GP64()
	MOVQ(ell, blocks)
	SHRQ(Imm(3), blocks)
	MOVQ(ell, rem)
	ANDQ(imm32(7), rem)

	y, y4 := k.walk(data, blocks, rem, fromBits, labels)

	// The first 6 masks.
	for j := range zvAbsorb {
		k.absorb(&y, &y4, xloadExact(lambda, at(masks, 32*j)))
	}

	k.storeOutputs(chall1, masks, out, y, y4)

	VZEROUPPER()
	RET()
}

// newOne returns the element 1 in every lane.
func (v *zvoleKernel) newOne() VecVirtual {
	g := GP64()
	MOVQ(imm32(1), g)

	x := XMM()
	VMOVQ(g, x)

	return zbroadcast0(asZ(x))
}

// onesFv is the element 1 in every lane.
func (v *zvoleKernel) onesFv() zfv {
	a := zfv{lo: v.one, hi: nil}
	if v.lambda > 128 {
		a.hi = zzero()
	}

	return a
}

// prepare writes the powers of the points to scratch, in the forms that the
// loops read: z_0..z_3 one per lane, and z_4 in every lane.
func (v *zvoleKernel) prepare(chall1 GPVirtual) {
	var points [4]Mem
	for q := range points {
		points[q] = at(chall1, (4+q)*v.lb)
	}

	v.preparePoints(points)
	v.prepareLastPoint(chall1)
	v.prepareLanes()
}

// preparePoints writes the powers z^1..z^8 of z_0..z_3, one point per lane, from
// the points at the addresses.
func (v *zvoleKernel) preparePoints(points [4]Mem) {
	l := v.lambda

	p := zgatherExact(l, points)
	zstoreFv(l, p, v.pow(1))
	zfkPrepare(l, p, v.key(1))

	for j := 2; j <= 8; j++ {
		p = v.mul(p, v.key(1))

		if j <= 7 {
			zstoreFv(l, p, v.pow(j))
		}

		zfkPrepare(l, p, v.key(j))
	}
}

// prepareLastPoint writes the powers z_4^0..z_4^8 as elements, for the lanes
// to pick from, and z_4 and z_4^8 as zfk. z_4 has 64 bits, and its powers are
// computed in every lane.
func (v *zvoleKernel) prepareLastPoint(chall1 GPVirtual) {
	l := v.lambda

	x := fv{lo: XMM(), hi: nil}
	VMOVQ(at(chall1, 8*v.lb), x.lo)

	if l > 128 {
		x.hi = xzero()
	}

	z4 := zbroadcastFv(l, zlane0(x))
	zfkPrepare(l, z4, v.kb1())

	p4 := v.onesFv()

	for k := range 9 {
		if k == 1 {
			p4 = z4
		} else if k > 1 {
			p4 = v.mul(p4, v.kb1())
		}

		VMOVDQU64(p4.lo.AsX(), v.pow4(k))

		if l > 128 {
			VMOVDQU64(p4.hi.AsX(), v.pow4(k).Offset(16))
		}
	}

	zfkPrepare(l, p4, v.kb8())
}

// prepareLanes writes the two vectors of powers of z_4 that the lanes of the
// fifth stream multiply with. Lane g of the vector r takes the power 7-2g-r:
// the coefficient 2g+r of the 8 of a block.
func (v *zvoleKernel) prepareLanes() {
	l := v.lambda

	for r := range 2 {
		var m [4]Mem
		for g := range m {
			m[g] = v.pow4(7 - 2*g - r)
		}

		w := zgatherFull(l, m)
		zstoreFv(l, w, v.wpow(r))
		zfkPrepare(l, w, v.wkey(r))
	}
}

// walk returns the Horner sums of the coefficients at data under the points
// that prepare set up: blocks groups of 8, then rem single ones. Each is a row
// or, with fromBits, a bit. The first four streams are in the lanes of the
// first result, and the fifth is split over the lanes of the second, unless
// noFifth is set, which leaves the second empty.
func (v *zvoleKernel) walk(data, blocks, rem GPVirtual, fromBits bool, labels *labelGen) (zfv, zfv) {
	// The sums are carried round the loops, so their registers are fixed.
	y := zzeroFv(v.lambda)

	var y4 zfv
	if !v.noFifth {
		y4 = zzeroFv(v.lambda)
	}

	cur := GP64()
	MOVQ(data, cur)

	n := GP64()
	MOVQ(blocks, n)

	skip := labels.next("noblocks")

	TESTQ(n, n)
	jcc(JZ, skip, "the number of blocks is public")

	block := labels.next("block")
	Label(block)

	var ny, ny4 zfv
	if fromBits {
		ny, ny4 = v.bitsBlock(cur, y, y4)
	} else {
		ny, ny4 = v.rowsBlock(cur, y, y4)
	}

	zassignFv(v.lambda, y, ny)

	if !v.noFifth {
		zassignFv(v.lambda, y4, ny4)
	}

	DECQ(n)
	jcc(JNZ, block, "the number of blocks is public")
	Label(skip)

	// The rest of the data, one coefficient at a time.
	left := GP64()
	MOVQ(rem, left)

	noRest := labels.next("norest")

	TESTQ(left, left)
	jcc(JZ, noRest, "the number of coefficients is public")

	var bits GPVirtual
	if fromBits {
		bits = GP64()
		MOVBQZX(at(cur, 0), bits)
	}

	rest := labels.next("rest")
	Label(rest)

	v.absorb(&y, &y4, v.coefficient(fromBits, cur, bits))

	DECQ(left)
	jcc(JNZ, rest, "the number of coefficients is public")
	Label(noRest)

	return y, y4
}

// absorb sets the sums to y*z + x for each stream, in the registers that they
// are in. x is the coefficient in lane 0 of xmm registers.
func (v *zvoleKernel) absorb(y, y4 *zfv, x fv) {
	lane0 := zlane0(x)

	ny := zxorFv(v.lambda, v.mul(*y, v.key(1)), zbroadcastFv(v.lambda, lane0))

	if v.noFifth {
		zassignFv(v.lambda, *y, ny)

		return
	}

	ny4 := zxorFv(v.lambda, v.mul(*y4, v.kb1()), lane0)

	zassignFv(v.lambda, *y, ny)
	zassignFv(v.lambda, *y4, ny4)
}

// coefficient loads the next coefficient: a row, or the next bit of bits.
func (v *zvoleKernel) coefficient(fromBits bool, cur, bits GPVirtual) fv {
	if !fromBits {
		x := xloadExact(v.lambda, at(cur, 0))
		ADDQ(imm32(v.lb), cur)

		return x
	}

	b := GP64()
	MOVQ(bits, b)
	ANDQ(imm32(1), b)
	SHRQ(Imm(1), bits)

	x := fv{lo: XMM(), hi: nil}
	VMOVQ(b, x.lo)

	if v.lambda > 128 {
		x.hi = xzero()
	}

	return x
}

// rowsBlock returns, for the 8 rows at cur, the next sum of each of the first
// four streams, y*z^8 + x_0*z^7 + ... + x_7, and of the fifth, which the lanes
// split: lane g takes the rows 2g and 2g+1 with their powers of z_4. It moves
// cur past the rows (horner8_step, universal.h:50-59).
func (v *zvoleKernel) rowsBlock(cur GPVirtual, y, y4 zfv) (zfv, zfv) {
	l := v.lambda

	var acc zfw

	zmulAdd(l, &acc, y, v.key(8))

	for j := range 7 {
		zmulAdd(l, &acc, zbroadcastExact(l, at(cur, j*v.lb)), v.key(7-j))
	}

	ny := zxorFv(l, zreduce(l, acc, v.poly[0], v.poly[1]), zbroadcastExact(l, at(cur, 7*v.lb)))

	if v.noFifth {
		ADDQ(imm32(8*v.lb), cur)

		return ny, zfv{lo: nil, hi: nil}
	}

	var acc4 zfw

	zmulAdd(l, &acc4, y4, v.kb8())

	for r := range 2 {
		var m [4]Mem
		for g := range m {
			m[g] = at(cur, (2*g+r)*v.lb)
		}

		zmulAdd(l, &acc4, zgatherExact(l, m), v.wkey(r))
	}

	ny4 := zreduce(l, acc4, v.poly[0], v.poly[1])

	ADDQ(imm32(8*v.lb), cur)

	return ny, ny4
}

// bitMask returns the vector whose dwords are all ones if bit j of the dword
// of bits is set, and zero otherwise. The bit picks a mask by shifts, never a
// branch or an address.
func bitMask(bits VecVirtual, j int) VecVirtual {
	m := ZMM()
	VPSLLD(imm(31-j), bits, m)
	VPSRAD(Imm(31), m, m)

	return m
}

// bitMaskLanes is bitMask with a bit of its own for each dword, which the
// counts at shifts name as 31 minus the bit.
func bitMaskLanes(bits VecVirtual, shifts Mem) VecVirtual {
	m := ZMM()
	VPSLLVD(shifts, bits, m)
	VPSRAD(Imm(31), m, m)

	return m
}

// bitsBlock returns the same as rowsBlock for the 8 bits of the byte at cur,
// and moves cur past it. The bit of a coefficient picks a power of z by mask,
// so that the secret bit never picks an address or a branch (universal.h:176-186).
func (v *zvoleKernel) bitsBlock(cur GPVirtual, y, y4 zfv) (zfv, zfv) {
	b := GP32()
	MOVBLZX(at(cur, 0), b)
	ADDQ(imm32(1), cur)

	bits := ZMM()
	VPBROADCASTD(b, bits)

	return zxorFv(v.lambda, v.mul(y, v.key(8)), v.bitsSum(bits)),
		zxorFv(v.lambda, v.mul(y4, v.kb8()), v.bitsSumLanes(bits))
}

// bitsSum returns x_0*z^7 + ... + x_7 of the first four streams, for the bits
// x_j of the byte in every dword of bits.
func (v *zvoleKernel) bitsSum(bits VecVirtual) zfv {
	l := v.lambda

	// x_7 is the bit itself, as the element 0 or 1.
	s := zfv{lo: ZMM(), hi: nil}
	VPANDQ(v.one, bitMask(bits, 7), s.lo)

	// The coefficient j has the power z^(7-j), and the bit j of the byte.
	for j := range 7 {
		m := bitMask(bits, j)
		p := v.pow(7 - j)

		VPTERNLOGQ(Imm(0x78), p, m, s.lo)

		switch {
		case l == 128:
		case s.hi == nil:
			s.hi = ZMM()
			VPANDQ(p.Offset(zmmSize), m, s.hi)
		default:
			VPTERNLOGQ(Imm(0x78), p.Offset(zmmSize), m, s.hi)
		}
	}

	return s
}

// bitsSumLanes returns the same for the fifth stream, in which lane g takes
// the bits 2g and 2g+1.
func (v *zvoleKernel) bitsSumLanes(bits VecVirtual) zfv {
	l := v.lambda

	m := bitMaskLanes(bits, v.shifts[0])
	w := v.wpow(0)

	s := zfv{lo: ZMM(), hi: nil}
	VPANDQ(w, m, s.lo)

	if l > 128 {
		s.hi = ZMM()
		VPANDQ(w.Offset(zmmSize), m, s.hi)
	}

	m = bitMaskLanes(bits, v.shifts[1])
	w = v.wpow(1)

	VPTERNLOGQ(Imm(0x78), w, m, s.lo)

	if l > 128 {
		VPTERNLOGQ(Imm(0x78), w.Offset(zmmSize), m, s.hi)
	}

	return s
}

// hsum returns the XOR of the four lanes of a, as an fv of xmm registers.
func hsum(lambda int, a zfv) fv {
	fold := func(z VecVirtual) VecVirtual {
		upper, y := YMM(), YMM()
		VEXTRACTI64X4(Imm(1), z, upper)
		VPXORQ(upper, z.AsY(), y)

		h, x := XMM(), XMM()
		VEXTRACTI32X4(Imm(1), y, h)
		VPXORQ(h, y.AsX(), x)

		return x
	}

	r := fv{lo: fold(a.lo), hi: nil}
	if lambda > 128 {
		r.hi = fold(a.hi)
	}

	return r
}

// storeOutputs writes out_i = r_i * y_0 + y_{i+1} + masks[6+i], with the
// fifth sum y_4 added up over the lanes of y4.
func (v *zvoleKernel) storeOutputs(chall1, masks, out GPVirtual, y, y4 zfv) {
	l := v.lambda
	sum := hsum(l, y4)

	// y_0..y_3 are the lanes of y, and y_4 follows them.
	VMOVDQU64(y.lo, at(v.scr, zvYLoOff))
	VMOVDQU64(sum.lo, at(v.scr, zvYLoOff+4*16))

	if l > 128 {
		VMOVDQU64(y.hi, at(v.scr, zvYHiOff))
		VMOVDQU64(sum.hi, at(v.scr, zvYHiOff+4*16))
	}

	var points [4]Mem
	for q := range points {
		points[q] = at(chall1, q*v.lb)
	}

	zfkPrepare(l, zgatherExact(l, points), v.rkey())

	t := v.mul(zbroadcastFv(l, y), v.rkey())

	for i := range 4 {
		next := fv{lo: xload(at(v.scr, zvYLoOff+16*(i+1))), hi: nil}
		if l > 128 {
			next.hi = xload(at(v.scr, zvYHiOff+16*(i+1)))
		}

		res := xxorFv(l, zlane(l, t, i), next)
		res = xxorFv(l, res, xloadExact(l, at(masks, 32*(zvAbsorb+i))))
		xstoreExact(l, res, at(out, i*v.lb))
	}
}

// zconsts are the read-only tables of the gf-avx512 kernels.
type zconsts struct {
	poly   [2]Mem // the polynomials of the reduction, in every lane
	shifts [2]Mem // the shift counts that put the bits of a byte in the lanes of the fifth stream
}

// newZShifts emits the shift counts of bitMaskLanes. The counts of the vector
// r put bit 2g+r in the dwords of lane g: 31-(2g+r).
func newZShifts() [2]Mem {
	var m [2]Mem

	for r := range 2 {
		m[r] = GLOBL(fmt.Sprintf("faestBitShift%dx4", r), RODATA|NOPTR)

		for dword := range 16 {
			DATA(4*dword, U32(uint32(31-(2*(dword/4)+r))))
		}
	}

	return m
}

// genGFAVX512 emits the gf-avx512 kernels.
func genGFAVX512() {
	consts := zconsts{poly: newZPolys(), shifts: newZShifts()}

	for _, lambda := range []int{128, 192, 256} {
		genLeafHash512(lambda)
		genVoleHash512(lambda, true, consts)
		genVoleHash512(lambda, false, consts)
	}
}
