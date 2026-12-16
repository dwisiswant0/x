//nolint:depguard,mnd,revive,varnamelen // avo registers are interfaces, and the names and numbers are the C's
package main

import (
	. "github.com/mmcloughlin/avo/build"
	. "github.com/mmcloughlin/avo/operand"
	. "github.com/mmcloughlin/avo/reg"
)

// The avx512 Keccak kernels run 8 states at once, one in each 64-bit element
// of a zmm register: element s of the vector of lane w is word w of state s.
// This is upstream's x8 kernel (keccak_x8_avx512.h, x86_keccak_avx512.h). The
// 25 lanes live in Z0-Z24 for the whole permutation, five registers hold the
// theta parities and two are temporaries of chi, so the kernel names physical
// registers: avo can't allocate 32 vectors without spilling.
//
// The states and the data go through scratch in lane-major order, which an
// 8x8 transpose of 64-bit words produces from the 8 rows (one per state):
//
//	stateT: the 25 lane vectors of the 8 states.
//	dataT:  a chunk of up to 4 blocks. Lane w of block b is at 256*w+64*b,
//	        and the lanes past the rate are zero, so that one kernel serves
//	        every rate that fills a transpose of 8 words.
//	ptrs:   the addresses of the 8 states and of the 8 data rows of a group.
//	        They aren't secret, but 16 pointers don't fit the registers.
//	wins:   where the three loads of a block start, see kc8GatherBlock.
//
// Every load and store reads or writes only bytes of the state or of the block
// that it belongs to: a masked-off lane of a vector access that runs past the
// end of a buffer into an unmapped page costs a microcode assist of about
// 2000 cycles on AMD CPUs, which the kernel benchmarks, whose buffers end at a
// guard page, show.
//
// The unit uses only AVX512F and the baseline of the aesni unit, so the
// aesni_avx512 tier of libfaest can take it over with a smaller predicate
// (faest.c:38-39).
const (
	kc8Vec       = 64 // bytes of a lane vector
	kc8Lanes     = 25 // lanes of a state
	kc8DataLanes = 24 // lanes that a block can fill: the largest rate is 192
	kc8Chunk     = 4  // blocks gathered before the rounds that absorb them
	kc8States    = 8  // states per group
	kc8StateSize = 200
	kc8LaneStep  = kc8Chunk * kc8Vec // bytes between the lanes of dataT
	kc8Windows   = 3                 // loads of a block: 3 windows of 8 words cover 24
	kc8Top       = 17                // the word of a state where its last window starts
	kc8TopMask   = 1 << 7            // the mask of the last word of that window

	kc8StateT   = 0                                       // 25 lane vectors
	kc8DataT    = kc8StateT + kc8Lanes*kc8Vec             // kc8DataLanes lanes of kc8Chunk blocks
	kc8StatePtr = kc8DataT + kc8Chunk*kc8DataLanes*kc8Vec // 8 pointers
	kc8DataPtr  = kc8StatePtr + kc8States*8               // 8 pointers
	kc8Win      = kc8DataPtr + kc8States*8                // 2 offsets for each window
	scratchKC8  = kc8Win + 2*kc8Windows*8                 // the scratch of the avx512 Keccak kernels

	kc8Public = "the numbers of states and blocks and the rate are public"
)

// kc8Zmm are Z0-Z31, which avo names but doesn't index.
//
//nolint:gochecknoglobals // a read-only table
var kc8Zmm = [32]Register{
	Z0, Z1, Z2, Z3, Z4, Z5, Z6, Z7, Z8, Z9, Z10, Z11, Z12, Z13, Z14, Z15,
	Z16, Z17, Z18, Z19, Z20, Z21, Z22, Z23, Z24, Z25, Z26, Z27, Z28, Z29, Z30, Z31,
}

// genKeccakAVX512 emits the avx512 Keccak kernels.
func genKeccakAVX512() {
	rc := GLOBL("keccakRC", RODATA|NOPTR)

	for i, c := range keccakRC {
		DATA(8*i, U64(c))
	}

	kc8GenAbsorb(rc)
	kc8GenPermute(rc)
}

// kc8Mask loads the mask register k from the 32-bit register r, whose value is
// public: a count of words, or a constant.
func kc8Mask(r, k Register, reason string) {
	Comment("public: " + reason)
	KMOVW(r, k)
}

// kc8MaskConst sets the mask register k to the constant n.
func kc8MaskConst(k Register, n int) {
	r := GP32()
	MOVL(imm32(n), r)
	kc8Mask(r, k, "a constant")
}

// kc8SetWindows stores the offsets of the three loads of a block of rate
// bytes at kc8Win. A load takes 8 words at word 8w, or at rate/8-8 if the
// block ends sooner, so that it ends within the block: the last two loads
// overlap the ones before them and store the same lanes again. rate/8 is at
// least 8. The first offset of window w is in bytes of a row, the second in
// bytes of dataT.
func kc8SetWindows(scr GPVirtual) {
	words := loadGP(Param("rate"))
	SHRQ(imm(3), words)

	for w := range kc8Windows {
		start, first := GP64(), GP64()
		LEAQ(at(words, -8), start)
		MOVQ(imm32(8*w), first)
		CMPQ(first, start)
		CMOVQLT(first, start)

		SHLQ(imm(3), start)
		MOVQ(start, at(scr, kc8Win+8*w))
		SHLQ(imm(5), start)
		MOVQ(start, at(scr, kc8Win+8*(kc8Windows+w)))
	}
}

// kc8ZeroLanes zeroes the lanes of dataT from word rate/8 on, which kc8GatherBlock
// never stores to and kc8XorBlock reads.
func kc8ZeroLanes(scr GPVirtual) {
	// 4*(24-rate/8) vectors from lane rate/8.
	count, p := loadGP(Param("rate")), GP64()
	SHRQ(imm(3), count)
	MOVQ(count, p)
	SHLQ(imm(8), p)
	ADDQ(scr, p)
	SHLQ(imm(2), count)
	NEGQ(count)
	ADDQ(imm32(kc8Chunk*kc8DataLanes), count)

	done := "absorb8_zeroed"
	jcc(JZ, done, kc8Public)

	VPXORQ(Z0, Z0, Z0)

	loop := "absorb8_zero"
	Label(loop)
	VMOVDQU64(Z0, at(p, kc8DataT))
	ADDQ(imm32(kc8Vec), p)
	DECQ(count)
	jcc(JNZ, loop, kc8Public)

	Label(done)
}

// kc8PtrTable stores at off in scratch the addresses of the 8 elements of the
// group that starts at first, in the array at base whose elements are stride
// bytes apart. An element past the last one repeats it, so the state of the
// group's last element is computed several times, with the same result.
func kc8PtrTable(scr GPVirtual, off int, first, last, base GPVirtual, stride Op) {
	for q := range kc8States {
		idx := GP64()
		MOVQ(first, idx)
		ADDQ(imm32(q), idx)
		CMPQ(idx, last)
		CMOVQGT(last, idx)

		p := GP64()
		MOVQ(stride, p)
		IMULQ(idx, p)
		ADDQ(base, p)
		MOVQ(p, at(scr, off+8*q))
	}
}

// kc8Transpose transposes the 8x8 matrix of 64-bit words whose rows are Z0-Z7
// into Z8-Z15. It is its own inverse.
func kc8Transpose() {
	transpose8x64((*[8]Register)(kc8Zmm[:8]), (*[8]Register)(kc8Zmm[8:16]))
}

// transpose8x64 transposes the 8x8 matrix of 64-bit words whose rows are the
// vectors rows into the vectors cols, which it also uses for the unpacks, and
// overwrites rows. It follows transpose8x64 of upstream's x86_keccak_avx512.h,
// with the operands in Go's order.
func transpose8x64[V Op](rows, cols *[8]V) {
	// t: the unpacks of the row pairs, in cols.
	for i := 0; i < 8; i += 2 {
		VPUNPCKLQDQ(rows[i+1], rows[i], cols[i])
		VPUNPCKHQDQ(rows[i+1], rows[i], cols[i+1])
	}

	// u: the 128-bit lanes of t that are even and odd, in rows.
	for h := 0; h < 8; h += 4 {
		t0, t1, t2, t3 := cols[h], cols[h+1], cols[h+2], cols[h+3]

		VSHUFI64X2(imm(0x88), t2, t0, rows[h])
		VSHUFI64X2(imm(0x88), t3, t1, rows[h+1])
		VSHUFI64X2(imm(0xdd), t2, t0, rows[h+2])
		VSHUFI64X2(imm(0xdd), t3, t1, rows[h+3])
	}

	// The columns, in cols.
	for i := range 4 {
		VSHUFI64X2(imm(0x88), rows[4+i], rows[i], cols[i])
		VSHUFI64X2(imm(0xdd), rows[4+i], rows[i], cols[4+i])
	}
}

// kc8GatherStates reads the 25 lanes of the 8 states, whose addresses are in the
// table at the state pointers, into the 25 lane vectors of stateT. Words 0-23
// are three windows of 8. The last word comes from a window of the last 8
// words, of which only its own lane is kept.
func kc8GatherStates(scr GPVirtual) {
	for g := range 4 {
		for l := range kc8States {
			p := GP64()
			MOVQ(at(scr, kc8StatePtr+8*l), p)

			if g < 3 {
				VMOVDQU64(at(p, kc8Vec*g), kc8Zmm[l])
			} else {
				VMOVDQU64(at(p, 8*kc8Top), kc8Zmm[l])
			}
		}

		kc8Transpose()

		if g < 3 {
			for l := range kc8States {
				VMOVDQU64(kc8Zmm[8+l], at(scr, kc8StateT+kc8Vec*(kc8States*g+l)))
			}
		} else {
			VMOVDQU64(kc8Zmm[15], at(scr, kc8StateT+kc8Vec*(kc8Lanes-1)))
		}
	}
}

// kc8ScatterStates is the reverse of kc8GatherStates. The last window has its lane
// in the last of its words and the mask selects it, so that the store ends at
// the end of the state.
func kc8ScatterStates(scr GPVirtual) {
	for g := range 4 {
		for l := range kc8States {
			switch {
			case g < 3:
				VMOVDQU64(at(scr, kc8StateT+kc8Vec*(kc8States*g+l)), kc8Zmm[l])
			case l == kc8States-1:
				VMOVDQU64(at(scr, kc8StateT+kc8Vec*(kc8Lanes-1)), kc8Zmm[l])
			default:
				VPXORQ(kc8Zmm[l], kc8Zmm[l], kc8Zmm[l])
			}
		}

		kc8Transpose()

		for l := range kc8States {
			p := GP64()
			MOVQ(at(scr, kc8StatePtr+8*l), p)

			if g < 3 {
				VMOVDQU64(kc8Zmm[8+l], at(p, kc8Vec*g))
			} else {
				VMOVDQU64(kc8Zmm[8+l], K4, at(p, 8*kc8Top))
			}
		}
	}
}

// kc8GatherBlock reads the block that starts boff bytes into each of the 8 data
// rows, whose addresses are in the table at the data pointers, into the lane
// vectors of the block at dt. Window w loads 8 words from the offset that
// windows stored, and its 8 lane vectors go to the lanes from the word that it
// starts at.
func kc8GatherBlock(scr, boff, dt GPVirtual) {
	for w := range kc8Windows {
		at8, at256 := GP64(), GP64()
		MOVQ(at(scr, kc8Win+8*w), at8)
		ADDQ(boff, at8)
		MOVQ(at(scr, kc8Win+8*(kc8Windows+w)), at256)

		for l := range kc8States {
			p := GP64()
			MOVQ(at(scr, kc8DataPtr+8*l), p)
			VMOVDQU64(atIdx(p, at8, 0), kc8Zmm[l])
		}

		kc8Transpose()

		for l := range kc8States {
			VMOVDQU64(kc8Zmm[8+l], atIdx(dt, at256, kc8LaneStep*l))
		}
	}
}

// kc8LoadLanes loads the 25 lane vectors of stateT into Z0-Z24, and kc8StoreLanes
// stores them back.
func kc8LoadLanes(scr GPVirtual) {
	for w := range kc8Lanes {
		VMOVDQU64(at(scr, kc8StateT+kc8Vec*w), kc8Zmm[w])
	}
}

func kc8StoreLanes(scr GPVirtual) {
	for w := range kc8Lanes {
		VMOVDQU64(kc8Zmm[w], at(scr, kc8StateT+kc8Vec*w))
	}
}

// kc8XorBlock XORs the 24 lane vectors of the block at dt into Z0-Z23. The lanes
// past the rate are zero.
func kc8XorBlock(dt GPVirtual) {
	for w := range kc8DataLanes {
		VPXORQ(at(dt, kc8LaneStep*w), kc8Zmm[w], kc8Zmm[w])
	}
}

// kc8GenAbsorb emits absorb8: for each state, nblocks blocks of rate
// bytes are XORed into the first rate/8 lanes, with F1600 after each, as
// genKeccakAbsorb does for 4 states. Eight states go through at a time, and
// the blocks in chunks of kc8Chunk, so that the state goes through scratch
// once per chunk.
func kc8GenAbsorb(rc Mem) {
	Implement("absorb8AVX512")
	Attributes(NOSPLIT)

	scr := loadGP(Param("scratch").Base())

	kc8SetWindows(scr)
	kc8ZeroLanes(scr)
	kc8MaskConst(K4, kc8TopMask)

	first := GP64()
	XORQ(first, first)

	group := "absorb8_group"
	Label(group)

	last := loadGP(Param("states").Len())
	DECQ(last)

	kc8PtrTable(scr, kc8StatePtr, first, last, loadGP(Param("states").Base()), imm32(kc8StateSize))
	kc8PtrTable(scr, kc8DataPtr, first, last, loadGP(Param("data").Base()), addrOf(Param("stride")))
	kc8GatherStates(scr)

	kc8AbsorbBlocks(rc, scr)

	kc8ScatterStates(scr)

	ADDQ(imm32(kc8States), first)
	CMPQ(first, loadGP(Param("states").Len()))
	jcc(JB, group, kc8Public)

	VZEROUPPER()
	RET()
}

// kc8AbsorbBlocks absorbs the nblocks blocks of the 8 states of the group whose
// state vectors are in stateT, in chunks of kc8Chunk blocks, and leaves the
// state vectors in stateT.
func kc8AbsorbBlocks(rc Mem, scr GPVirtual) {
	left, boff := loadGP(Param("nblocks")), GP64()
	XORQ(boff, boff)

	chunk := "absorb8_chunk"
	Label(chunk)

	// n is min(left, kc8Chunk).
	n, most := GP64(), GP64()
	MOVQ(left, n)
	MOVQ(imm32(kc8Chunk), most)
	CMPQ(n, most)
	CMOVQGT(most, n)

	dt, count, rate := GP64(), GP64(), loadGP(Param("rate"))
	LEAQ(at(scr, kc8DataT), dt)
	MOVQ(n, count)

	gather := "absorb8_gather"
	Label(gather)
	kc8GatherBlock(scr, boff, dt)
	ADDQ(rate, boff)
	ADDQ(imm32(kc8Vec), dt)
	DECQ(count)
	jcc(JNZ, gather, kc8Public)

	kc8LoadLanes(scr)
	LEAQ(at(scr, kc8DataT), dt)
	MOVQ(n, count)

	block := "absorb8_block"
	Label(block)
	kc8XorBlock(dt)
	kc8Rounds(rc)
	ADDQ(imm32(kc8Vec), dt)
	DECQ(count)
	jcc(JNZ, block, kc8Public)

	kc8StoreLanes(scr)

	SUBQ(n, left)
	jcc(JNZ, chunk, kc8Public)
}

// kc8GenPermute emits permute8: F1600 on each state, eight at a time.
func kc8GenPermute(rc Mem) {
	Implement("permute8AVX512")
	Attributes(NOSPLIT)

	scr := loadGP(Param("scratch").Base())

	kc8MaskConst(K4, kc8TopMask)

	first := GP64()
	XORQ(first, first)

	group := "permute8_group"
	Label(group)

	last := loadGP(Param("states").Len())
	DECQ(last)

	kc8PtrTable(scr, kc8StatePtr, first, last, loadGP(Param("states").Base()), imm32(kc8StateSize))
	kc8GatherStates(scr)
	kc8LoadLanes(scr)
	kc8Rounds(rc)
	kc8StoreLanes(scr)
	kc8ScatterStates(scr)

	ADDQ(imm32(kc8States), first)
	CMPQ(first, loadGP(Param("states").Len()))
	jcc(JB, group, kc8Public)

	VZEROUPPER()
	RET()
}
