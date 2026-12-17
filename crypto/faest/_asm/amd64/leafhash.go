//nolint:depguard,ireturn,mnd,revive,varnamelen // avo registers are interfaces, and the names and numbers are the C's
package main

import (
	"fmt"

	. "github.com/mmcloughlin/avo/build"
	. "github.com/mmcloughlin/avo/operand"
	. "github.com/mmcloughlin/avo/reg"
)

// Scratch layout of the gf kernels, in bytes.
const (
	gfKeyOff  = 0   // the 3*lambda-bit hash key, as 6 vectors
	gfKeyFOff = 96  // each key vector XOR its swapped halves
	gfProdOff = 192 // the unreduced product, as 8 vectors
	scratchGF = 320
)

// leafGen is the state of one generated leaf hash kernel.
type leafGen struct {
	lambda int
	n      int // limbs of lambda bits
	sp     int // vectors of the seed
	kp     int // vectors of the key
	scr    GPVirtual
}

func (g *leafGen) key(k int) Mem  { return at(g.scr, gfKeyOff+16*k) }
func (g *leafGen) keyF(k int) Mem { return at(g.scr, gfKeyFOff+16*k) }
func (g *leafGen) prod(k int) Mem { return at(g.scr, gfProdOff+16*k) }

// storeKey writes the key, which is 3*lambda/8 bytes with the rest of its last
// vector zero, to scratch together with the swapped halves of each vector.
func (g *leafGen) storeKey(uhash GPVirtual) {
	for k := range g.kp {
		v := XMM()

		if g.lambda == 192 && k == g.kp-1 {
			VMOVQ(at(uhash, 16*k), v)
		} else {
			VMOVDQU(at(uhash, 16*k), v)
		}

		VMOVDQU(v, g.key(k))
		VMOVDQU(halves(v), g.keyF(k))
	}
}

// loadSeed loads the seed at leaf, and its swapped halves.
func (g *leafGen) loadSeed(leaf GPVirtual) ([]VecVirtual, []VecVirtual) {
	seed, seedF := make([]VecVirtual, g.sp), make([]VecVirtual, g.sp)

	for i := range g.sp {
		v := XMM()

		if g.lambda == 192 && i == 1 {
			VMOVQ(at(leaf, 16), v)
		} else {
			VMOVDQU(at(leaf, 16*i), v)
		}

		seed[i], seedF[i] = v, halves(v)
	}

	return seed, seedF
}

// multiply stores the product of the seed and the key to scratch, one column of
// 128 bits at a time: the column k, and the parts of the next that spill.
func (g *leafGen) multiply(seed, seedF []VecVirtual) {
	var prevHi, prevMid VecVirtual

	cols := g.sp + g.kp - 1

	for k := range cols {
		lo, hi, mid := columnTerms(k, g.kp, seed, seedF, g.key, g.keyF)

		VPXOR(lo, mid, mid)
		VPXOR(hi, mid, mid)

		t := XMM()
		VPXOR(bsl8(mid), lo, t)

		if k > 0 {
			VPXOR(prevHi, t, t)
			VPXOR(bsr8(prevMid), t, t)
		}

		VMOVDQU(t, g.prod(k))

		prevHi, prevMid = hi, mid
	}

	last := XMM()
	VPXOR(bsr8(prevMid), prevHi, last)
	VMOVDQU(last, g.prod(cols))
}

// fold folds the top n limbs of the product into the low 3n by the low terms
// of the field polynomial.
func (g *leafGen) fold(poly VecVirtual) {
	targets := make(map[int]VecVirtual)
	order := []int{}

	target := func(idx int) VecVirtual {
		v, ok := targets[idx]
		if !ok {
			v = load(g.prod(idx))
			targets[idx] = v

			order = append(order, idx)
		}

		return v
	}

	for i := 3 * g.n; i < 4*g.n; i++ {
		t := XMM()
		VPCLMULQDQ(imm(16*(i%2)), g.prod(i/2), poly, t)

		pos := i - 3*g.n
		if pos%2 == 0 {
			VPXOR(t, target(pos/2), target(pos/2))

			continue
		}

		VPXOR(bsl8(t), target(pos/2), target(pos/2))
		VPXOR(bsr8(t), target(pos/2+1), target(pos/2+1))
	}

	for _, idx := range order {
		VMOVDQU(targets[idx], g.prod(idx))
	}
}

// store writes the product plus the data after the seed to out.
func (g *leafGen) store(leaf, out GPVirtual) {
	lb := g.lambda / 8

	for k := range g.kp {
		v := XMM()

		if g.lambda == 192 && k == g.kp-1 {
			x := XMM()

			VMOVQ(g.prod(k), v)
			VMOVQ(at(leaf, lb+16*k), x)
			VPXOR(x, v, v)
			VMOVQ(v, at(out, 16*k))

			continue
		}

		VMOVDQU(g.prod(k), v)
		VPXOR(at(leaf, lb+16*k), v, v)
		VMOVDQU(v, at(out, 16*k))
	}
}

// genLeafHash emits leafHash<lambda>PCLMUL: leaf_hash_lanes (leaves.h:48-122)
// for one lane. Each leaf is a lambda-bit seed and 3 lambda bits that the
// product is added to. The product of the seed and the key has 4n limbs, with
// n = lambda/64. It is built one column of 128 bits at a time from three
// carry-less products each (the Karatsuba terms lo, hi and mid), and the top
// n limbs fold into the low 3n by the low terms of the field polynomial.
func genLeafHash(lambda int) {
	n := lambda / 64
	g := &leafGen{lambda: lambda, n: n, sp: (n + 1) / 2, kp: (3*n + 1) / 2, scr: nil}

	name := fmt.Sprintf("leafHash%dPCLMUL", lambda)
	Implement(name)
	Attributes(NOSPLIT)

	g.scr = loadGP(Param("scratch").Base())
	uhash := loadGP(Param("uhash"))
	leaf := loadGP(Param("leaves").Base())
	out := loadGP(Param("out").Base())
	count := loadGP(Param("n"))

	g.storeKey(uhash)

	poly := XMM()
	p := GP64()
	MOVQ(imm32(leafPoly(lambda)), p)
	VMOVQ(p, poly)

	loop := name + "_leaf"
	Label(loop)

	seed, seedF := g.loadSeed(leaf)
	g.multiply(seed, seedF)
	g.fold(poly)
	g.store(leaf, out)

	lb := lambda / 8

	ADDQ(imm32(4*lb), leaf)
	ADDQ(imm32(3*lb), out)
	DECQ(count)
	jcc(JNZ, loop, "the number of leaves is public")

	RET()
}

// leafPoly is the low part of the field polynomial of 3*lambda bits.
func leafPoly(lambda int) int {
	switch lambda {
	case 128:
		return 0x100d
	case 192:
		return 0x2019
	default:
		return 0xa0011
	}
}

// columnTerms returns the lo, hi and mid sums of column k.
func columnTerms(k, kp int, s, sf []VecVirtual, key, keyF func(int) Mem) (VecVirtual, VecVirtual, VecVirtual) {
	var lo, hi, mid VecVirtual

	for i := range s {
		j := k - i
		if j < 0 || j >= kp {
			continue
		}

		accumulate(&lo, clmul(0x00, key(j), s[i]))
		accumulate(&hi, clmul(0x11, key(j), s[i]))
		accumulate(&mid, clmul(0x00, keyF(j), sf[i]))
	}

	return lo, hi, mid
}

// genGF emits the gf kernels.
func genGF() {
	polys := newPolys()

	for _, lambda := range []int{128, 192, 256} {
		genLeafHash(lambda)
		genVoleHash(lambda, true, polys)
		genVoleHash(lambda, false, polys)
	}
}
