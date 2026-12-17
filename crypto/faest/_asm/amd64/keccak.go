//nolint:depguard,ireturn,mnd,revive,varnamelen // avo registers are interfaces, and the names and numbers are the C's
package main

import (
	. "github.com/mmcloughlin/avo/build"
	. "github.com/mmcloughlin/avo/operand"
	. "github.com/mmcloughlin/avo/reg"
)

// The Keccak kernels run 4 states at once, one in each 64-bit element of a ymm
// register: lane w of the 4 states is the vector at 32*w in scratch. The state
// lives in scratch, as upstream's does (x86_keccak_avx2.h:63-93), because 25
// lanes don't fit the 16 ymm registers.
const (
	kcStateOff = 0    // lanes of the state, the source of a round
	kcOtherOff = 800  // lanes of the state, the destination of a round
	scratchKC  = 1600 // the scratch of the Keccak kernels
	kcLaneSize = 32
)

// keccakRC are the iota constants (src/faest/keccak.c:5-12).
//
//nolint:gochecknoglobals // a read-only table
var keccakRC = [24]uint64{
	0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
	0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
	0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
	0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
	0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
	0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
}

// keccakRows describes the five groups of a round: for output lanes 5g to 5g+4,
// the source lane, the theta column and the rotation of each of the 5 rows
// (keccak.c:16-76).
//
//nolint:gochecknoglobals // a read-only table
var keccakRows = [5]struct{ src, theta, rot [5]int }{
	{[5]int{0, 6, 12, 18, 24}, [5]int{0, 1, 2, 3, 4}, [5]int{0, 44, 43, 21, 14}},
	{[5]int{3, 9, 10, 16, 22}, [5]int{3, 4, 0, 1, 2}, [5]int{28, 20, 3, 45, 61}},
	{[5]int{1, 7, 13, 19, 20}, [5]int{1, 2, 3, 4, 0}, [5]int{1, 6, 25, 8, 18}},
	{[5]int{4, 5, 11, 17, 23}, [5]int{4, 0, 1, 2, 3}, [5]int{27, 36, 10, 15, 56}},
	{[5]int{2, 8, 14, 15, 21}, [5]int{2, 3, 4, 0, 1}, [5]int{62, 55, 39, 41, 2}},
}

// genKeccak emits the Keccak kernels.
func genKeccak() {
	rc := GLOBL("keccakRC", RODATA|NOPTR)

	for i, c := range keccakRC {
		DATA(8*i, U64(c))
	}

	genKeccakAbsorb(rc)
	genKeccakPermute(rc)
}

// ymm returns a new ymm register.
func ymm() VecVirtual { return YMM() }

// rotl returns v rotated left by n bits in each 64-bit element.
func rotl(v VecVirtual, n int) VecVirtual {
	if n == 0 {
		return v
	}

	l, r := ymm(), ymm()
	VPSLLQ(imm(n), v, l)
	VPSRLQ(imm(64-n), v, r)
	VPOR(r, l, l)

	return l
}

// keccakRound emits one round from the lanes at src to those at dst
// (keccak.go round): theta, rho, pi and chi, with iota in lane 0.
func keccakRound(scr GPVirtual, src, dst int, rc Mem) {
	lane := func(base, w int) Mem { return at(scr, base+kcLaneSize*w) }

	var par [5]VecVirtual

	for x := range par {
		par[x] = ymm()
		VMOVDQU(lane(src, x), par[x])

		for y := 1; y < 5; y++ {
			VPXOR(lane(src, x+5*y), par[x], par[x])
		}
	}

	var theta [5]VecVirtual

	for x := range theta {
		t := rotl(par[(x+1)%5], 1)
		theta[x] = ymm()
		VPXOR(par[(x+4)%5], t, theta[x])
	}

	for g, row := range keccakRows {
		var r [5]VecVirtual

		for i := range r {
			v := ymm()
			VMOVDQU(lane(src, row.src[i]), v)
			VPXOR(theta[row.theta[i]], v, v)
			r[i] = rotl(v, row.rot[i])
		}

		for i := range r {
			t := ymm()
			VPANDN(r[(i+2)%5], r[(i+1)%5], t)
			VPXOR(r[i], t, t)

			if g == 0 && i == 0 {
				c := ymm()
				VPBROADCASTQ(rc, c)
				VPXOR(c, t, t)
			}

			VMOVDQU(t, lane(dst, 5*g+i))
		}
	}
}

// keccakF emits the 24 rounds on the state at kcStateOff, two at a time as
// keccak.go F1600 does, so that the result is back in kcStateOff.
func keccakF(scr GPVirtual, rcTable Mem, label string) {
	rc := GP64()
	LEAQ(rcTable, rc)

	n := GP64()
	MOVQ(imm32(12), n)

	Label(label)
	keccakRound(scr, kcStateOff, kcOtherOff, at(rc, 0))
	keccakRound(scr, kcOtherOff, kcStateOff, at(rc, 8))
	ADDQ(imm32(16), rc)
	DECQ(n)
	jcc(JNZ, label, "the round count is public")
}

// groupPtrs returns the pointers of the 4 states of the group that starts at
// first into the array at base, whose elements are stride bytes apart. A state
// past the last one repeats it, so it computes the same result and its stores
// rewrite the same bytes.
func groupPtrs(first, last GPVirtual, base GPVirtual, stride Op) [4]GPVirtual {
	var out [4]GPVirtual

	for q := range out {
		idx := GP64()
		MOVQ(first, idx)
		ADDQ(imm32(q), idx)
		CMPQ(idx, last)
		CMOVQGT(last, idx)

		p := GP64()
		MOVQ(stride, p)
		IMULQ(idx, p)
		ADDQ(base, p)

		out[q] = p
	}

	return out
}

// gatherLane builds the vector whose 4 elements are the 64-bit words at m.
func gatherLane(m [4]Mem) VecVirtual {
	lo, hi := XMM(), XMM()
	VMOVQ(m[0], lo)
	VPINSRQ(Imm(1), m[1], lo, lo)
	VMOVQ(m[2], hi)
	VPINSRQ(Imm(1), m[3], hi, hi)

	y := YMM()
	VINSERTI128(Imm(1), hi, lo.AsY(), y)

	return y
}

// scatterLane stores the 4 elements of v to the 64-bit words at m.
func scatterLane(v VecVirtual, m [4]Mem) {
	lo, hi := v.AsX(), XMM()
	VMOVQ(lo, m[0])
	VPEXTRQ(Imm(1), lo, m[1])
	VEXTRACTI128(Imm(1), v, hi)
	VMOVQ(hi, m[2])
	VPEXTRQ(Imm(1), hi, m[3])
}

// lanesAt returns the addresses of the word at disp in each of the 4 states.
func lanesAt(p [4]GPVirtual, disp int) [4]Mem {
	var m [4]Mem
	for q := range m {
		m[q] = at(p[q], disp)
	}

	return m
}

// loadStates reads the 25 lanes of the 4 states at p into the state in
// scratch, and storeStates writes them back.
func loadStates(scr GPVirtual, p [4]GPVirtual) {
	for w := range 25 {
		VMOVDQU(gatherLane(lanesAt(p, 8*w)), at(scr, kcStateOff+kcLaneSize*w))
	}
}

func storeStates(scr GPVirtual, p [4]GPVirtual) {
	for w := range 25 {
		scatterLane(load256(at(scr, kcStateOff+kcLaneSize*w)), lanesAt(p, 8*w))
	}
}

// load256 returns the ymm register that holds the 32 bytes at m.
func load256(m Op) VecVirtual {
	v := YMM()
	VMOVDQU(m, v)

	return v
}

// xorLanes XORs the rate bytes at each of the four data pointers into the
// first rate/8 lanes of the four states in scratch.
func xorLanes(scr GPVirtual, dp [4]GPVirtual) {
	lanes, off, so := loadGP(Param("rate")), GP64(), GP64()
	SHRQ(imm(3), lanes)
	XORQ(off, off)
	XORQ(so, so)

	lane := "absorb4_lane"
	Label(lane)

	var m [4]Mem
	for q := range m {
		m[q] = atIdx(dp[q], off, 0)
	}

	v := gatherLane(m)
	VPXOR(atIdx(scr, so, kcStateOff), v, v)
	VMOVDQU(v, atIdx(scr, so, kcStateOff))
	ADDQ(imm32(8), off)
	ADDQ(imm32(kcLaneSize), so)
	DECQ(lanes)
	jcc(JNZ, lane, "the rate is public")
}

// genKeccakAbsorb emits absorb4: for each state, nblocks blocks of rate bytes
// are XORed into the first rate/8 lanes, with F1600 after each (absorb_many,
// hash.h:38-153). Four states go through at a time.
func genKeccakAbsorb(rcTable Mem) {
	Implement("absorb4AESNI")
	Attributes(NOSPLIT)

	scr := loadGP(Param("scratch").Base())
	first := GP64()
	XORQ(first, first)

	group := "absorb4_group"
	Label(group)

	last := loadGP(Param("states").Len())
	DECQ(last)

	sp := groupPtrs(first, last, loadGP(Param("states").Base()), imm32(200))
	dp := groupPtrs(first, last, loadGP(Param("data").Base()), addrOf(Param("stride")))

	loadStates(scr, sp)

	blocks := loadGP(Param("nblocks"))

	block := "absorb4_block"
	Label(block)

	xorLanes(scr, dp)

	keccakF(scr, rcTable, "absorb4_f")

	rate := loadGP(Param("rate"))
	for q := range dp {
		ADDQ(rate, dp[q])
	}

	DECQ(blocks)
	jcc(JNZ, block, "the number of blocks is public")

	// The group's states again, as the loops used up the pointers.
	last = loadGP(Param("states").Len())
	DECQ(last)
	storeStates(scr, groupPtrs(first, last, loadGP(Param("states").Base()), imm32(200)))

	ADDQ(imm32(4), first)
	CMPQ(first, loadGP(Param("states").Len()))
	jcc(JB, group, "the number of states is public")

	VZEROUPPER()
	RET()
}

// genKeccakPermute emits permute4: F1600 on each state, four at a time.
func genKeccakPermute(rcTable Mem) {
	Implement("permute4AESNI")
	Attributes(NOSPLIT)

	scr := loadGP(Param("scratch").Base())
	first := GP64()
	XORQ(first, first)

	group := "permute4_group"
	Label(group)

	last := loadGP(Param("states").Len())
	DECQ(last)

	sp := groupPtrs(first, last, loadGP(Param("states").Base()), imm32(200))

	loadStates(scr, sp)
	keccakF(scr, rcTable, "permute4_f")
	storeStates(scr, sp)

	ADDQ(imm32(4), first)
	CMPQ(first, loadGP(Param("states").Len()))
	jcc(JB, group, "the number of states is public")

	VZEROUPPER()
	RET()
}
