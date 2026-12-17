//nolint:mnd,varnamelen // a generator is made of register numbers, offsets and short operand names
package main

import "fmt"

// Registers of the AES kernels. Round keys are addressed from the scratch
// pointer, so no register holds one for long.
const (
	rIV      = "R0"
	rKeys    = "R1"
	rKStride = "R2"
	rTweaks  = "R3"
	rRemain  = "R4"
	rOut     = "R5"
	rOStride = "R6"
	rOutLen  = "R7"
	rScratch = "R8"
	rTmp     = "R9"
	rNFull   = "R21"
	rPart    = "R22"
	rBlocks  = "R23"
	rSink    = "R24"
	rZeroPtr = "R25"
)

// lane returns the register of lane q's pointer, and adv those of its stride
// in the output.
func lane(q int) string { return fmt.Sprintf("R%d", 10+q) }

func adv(q int) string { return [4]string{"R14", "R15", "R19", "R20"}[q] }

// encrypt writes the AES rounds of the four states in V0-V3 with round keys
// that key q's slot of scratch holds at off[q]+16*r.
func (g *aesGen) encrypt(off [4]int) {
	e := g.e

	for r := range g.rounds {
		for q := range 4 {
			e.opf("FMOVQ %d(%s), %s", off[q]+16*r, rScratch, fq(regRk+q))
		}

		for q := range 4 {
			e.opf("AESE %s, %s", vb(regRk+q), vb(q))
		}

		if r < g.rounds-1 {
			for q := range 4 {
				e.opf("AESMC %s, %s", vb(q), vb(q))
			}
		}
	}

	for q := range 4 {
		e.opf("FMOVQ %d(%s), %s", off[q]+16*g.rounds, rScratch, fq(regRk+q))
	}

	for q := range 4 {
		e.opf("VEOR %s, %s, %s", vb(regRk+q), vb(q), vb(q))
	}
}

// storePartial writes the low n bytes of register v to the pointer in ptr,
// where n is the public value in the register n. It advances ptr and uses R9
// and R23.
func (g *aesGen) storePartial(v int, ptr, n string) {
	e := g.e

	e.opf("VMOV V%d.D[0], R9", v)
	e.opf("VMOV V%d.D[1], R23", v)

	for _, size := range []struct {
		bit  int
		move string
		bits int
	}{{3, "MOVD.P", 0}, {2, "MOVW.P", 32}, {1, "MOVH.P", 16}, {0, "MOVB.P", 8}} {
		skip := e.fresh("skip")

		e.tbz(n, size.bit, skip, "n is a public length")
		e.opf("%s R9, %d(%s)", size.move, 1<<size.bit, ptr)

		if size.bit == 3 {
			e.opf("MOVD R23, R9")
		} else if size.bit > 0 {
			e.opf("LSR $%d, R9, R9", size.bits)
		}

		e.label(skip)
	}
}

// prgMany emits prgMany<lambda>NEON.
//
//nolint:funlen // the straight-line text of one kernel
func (g *aesGen) prgMany() {
	e := g.e
	f := e.text(fmt.Sprintf("prgMany%dNEON", g.lambda),
		ptr("iv"), slc("keys"), num("keyStride"), slc("tweaks"), slc("out"), num("outStride"), num("outLen"),
		slc("scratch"))

	e.load(f, "iv", rIV)
	e.load(f, "keys", rKeys)
	e.load(f, "keyStride", rKStride)
	e.load(f, "tweaks", rTweaks)
	e.loadLen(f, "tweaks", rRemain)
	e.load(f, "out", rOut)
	e.load(f, "outStride", rOStride)
	e.load(f, "outLen", rOutLen)
	e.load(f, "scratch", rScratch)

	e.cbz(rRemain, "done", "the number of keys is public")

	// An unused lane reads its key from a block of zeros and writes to a sink.
	e.opf("VEOR %s, %s, %s", vb(29), vb(29), vb(29))
	e.opf("FSTPQ (%s, %s), %d(%s)", fq(29), fq(29), zeroOff, rScratch)
	e.opf("ADD $%d, %s, %s", zeroOff, rScratch, rZeroPtr)
	e.opf("ADD $%d, %s, %s", sinkOff, rScratch, rSink)
	e.opf("LSR $4, %s, %s", rOutLen, rNFull)
	e.opf("AND $15, %s, %s", rOutLen, rPart)

	e.label("group")

	kp := [4]string{lane(0), lane(1), lane(2), lane(3)}
	off := [4]int{0, rkStride, 2 * rkStride, 3 * rkStride}

	e.opf("MOVD %s, %s", rKeys, lane(0))

	for q := 1; q < 4; q++ {
		e.opf("ADD %s, %s, %s", rKStride, lane(q-1), lane(q))
	}

	g.selectLanes(kp, rZeroPtr)
	g.loadKeys(kp)
	g.expand(rScratch, off)

	// The counter blocks: the IV with the tweak added to its last word.
	e.opf("VLD1 (%s), [%s]", rIV, vb(30))

	for q := range 4 {
		e.opf("ADD $%d, %s, %s", 4*q, rTweaks, rTmp)
		e.opf("CMP $%d, %s", q+1, rRemain)
		e.opf("CSEL GE, %s, %s, %s", rTmp, rTweaks, rTmp)
		e.opf("MOVWU (%s), %s", rTmp, rTmp)
		e.opf("VEOR %s, %s, %s", vb(29), vb(29), vb(29))
		e.opf("VMOV %s, V29.S[3]", rTmp)
		e.opf("VADD %s, %s, %s", vs(30), vs(29), vs(regCtr+q))
	}

	e.opf("VEOR %s, %s, %s", vb(regOne), vb(regOne), vb(regOne))
	e.opf("MOVW $1, %s", rTmp)
	e.opf("VMOV %s, V%d.S[0]", rTmp, regOne)

	// The output pointers, and a stride of 0 for a lane that doesn't write.
	e.opf("MOVD %s, %s", rOut, lane(0))

	for q := 1; q < 4; q++ {
		e.opf("ADD %s, %s, %s", rOStride, lane(q-1), lane(q))
	}

	for q := range 4 {
		e.opf("CMP $%d, %s", q+1, rRemain)
		e.opf("CSEL GE, %s, %s, %s", lane(q), rSink, lane(q))
		e.opf("MOVD $16, %s", rTmp)
		e.opf("CSEL GE, %s, ZR, %s", rTmp, adv(q))
	}

	e.opf("MOVD %s, %s", rNFull, rBlocks)
	e.cbz(rBlocks, "tail", "the output length is public")

	e.label("blocks")
	g.counterToState()
	g.encrypt(off)

	for q := range 4 {
		e.opf("VST1 [%s], (%s)", vb(q), lane(q))
		e.opf("ADD %s, %s, %s", adv(q), lane(q), lane(q))
	}

	for q := range 4 {
		e.opf("VADD %s, %s, %s", vs(regOne), vs(regCtr+q), vs(regCtr+q))
	}

	e.opf("SUBS $1, %s, %s", rBlocks, rBlocks)
	e.b("NE", "blocks", "the block count is public")

	e.label("tail")
	e.cbz(rPart, "next", "the output length is public")
	g.counterToState()
	g.encrypt(off)

	for q := range 4 {
		g.storePartial(q, lane(q), rPart)
	}

	e.label("next")
	e.opf("ADD %s<<2, %s, %s", rKStride, rKeys, rKeys)
	e.opf("ADD $16, %s, %s", rTweaks, rTweaks)
	e.opf("ADD %s<<2, %s, %s", rOStride, rOut, rOut)
	e.opf("SUBS $4, %s, %s", rRemain, rRemain)
	e.b("GT", "group", "the key count is public")

	e.label("done")
	e.opf("RET")
}

// selectLanes replaces the pointer of every lane past the remaining count in
// R4 with the one in other.
func (g *aesGen) selectLanes(ptrs [4]string, other string) {
	for q := range 4 {
		g.e.opf("CMP $%d, %s", q+1, rRemain)
		g.e.opf("CSEL GE, %s, %s, %s", ptrs[q], other, ptrs[q])
	}
}

// counterToState copies the counter blocks to the states.
func (g *aesGen) counterToState() {
	for q := range 4 {
		g.e.opf("VMOV %s, %s", vb(regCtr+q), vb(q))
	}
}

// expandLevel emits expandLevel<lambda>NEON. It walks the groups of four nodes
// from the last, so that the children of a group never overwrite a parent that
// a later group still has to read, and loads the four parents of a group before
// it stores any child.
//
//nolint:funlen // the straight-line text of one kernel
func (g *aesGen) expandLevel() {
	e := g.e
	lb := g.lambda / 8
	f := e.text(fmt.Sprintf("expandLevel%dNEON", g.lambda),
		ptr("iv"), slc("nodes"), u32("first"), num("count"), slc("scratch"))

	// R1 and R5 point at the first parent and the first child of the group,
	// R3 holds the first tweak, R4 the nodes left from the group's first on,
	// and R7 the groups left.
	e.load(f, "iv", rIV)
	e.load(f, "nodes", rKeys)
	e.load(f, "first", rTweaks)
	e.load(f, "count", rRemain)
	e.load(f, "scratch", rScratch)
	e.cbz(rRemain, "done", "the node count is public")

	e.opf("ADD $3, %s, %s", rRemain, rOutLen)
	e.opf("LSR $2, %s, %s", rOutLen, rOutLen)
	e.opf("SUB $1, %s, %s", rOutLen, rTmp)
	e.opf("LSL $2, %s, %s", rTmp, rOStride)
	e.opf("SUB %s, %s, %s", rOStride, rRemain, rRemain)
	e.opf("ADDW %s, %s, %s", rOStride, rTweaks, rTweaks)
	e.opf("MOVD $%d, %s", 4*lb, rKStride)
	e.opf("MUL %s, %s, %s", rKStride, rTmp, rTmp)
	e.opf("ADD %s, %s, %s", rTmp, rKeys, rOut)
	e.opf("ADD %s, %s, %s", rTmp, rOut, rOut)
	e.opf("ADD %s, %s, %s", rTmp, rKeys, rKeys)

	e.opf("VEOR %s, %s, %s", vb(29), vb(29), vb(29))
	e.opf("FSTPQ (%s, %s), %d(%s)", fq(29), fq(29), zeroOff, rScratch)
	e.opf("ADD $%d, %s, %s", zeroOff, rScratch, rZeroPtr)
	e.opf("ADD $%d, %s, %s", sinkOff, rScratch, rSink)

	kp := [4]string{lane(0), lane(1), lane(2), lane(3)}
	off := [4]int{0, rkStride, 2 * rkStride, 3 * rkStride}

	e.label("group")
	e.opf("MOVD %s, %s", rKeys, lane(0))

	for q := 1; q < 4; q++ {
		e.opf("ADD $%d, %s, %s", lb, lane(q-1), lane(q))
	}

	g.selectLanes(kp, rZeroPtr)
	g.loadKeys(kp)
	g.expand(rScratch, off)

	e.opf("VLD1 (%s), [%s]", rIV, vb(30))

	for q := range 4 {
		e.opf("ADDW $%d, %s, %s", q, rTweaks, rTmp)
		e.opf("VEOR %s, %s, %s", vb(29), vb(29), vb(29))
		e.opf("VMOV %s, V29.S[3]", rTmp)
		e.opf("VADD %s, %s, %s", vs(30), vs(29), vs(regCtr+q))
	}

	e.opf("VEOR %s, %s, %s", vb(regOne), vb(regOne), vb(regOne))
	e.opf("MOVW $1, %s", rTmp)
	e.opf("VMOV %s, V%d.S[0]", rTmp, regOne)

	e.opf("MOVD %s, %s", rOut, lane(0))

	for q := 1; q < 4; q++ {
		e.opf("ADD $%d, %s, %s", 2*lb, lane(q-1), lane(q))
	}

	for q := range 4 {
		e.opf("CMP $%d, %s", q+1, rRemain)
		e.opf("CSEL GE, %s, %s, %s", lane(q), rSink, lane(q))
	}

	for b := range 2 * lb / 16 {
		g.counterToState()
		g.encrypt(off)

		for q := range 4 {
			e.opf("FMOVQ %s, %d(%s)", fq(q), 16*b, lane(q))
		}

		for q := range 4 {
			e.opf("VADD %s, %s, %s", vs(regOne), vs(regCtr+q), vs(regCtr+q))
		}
	}

	e.opf("SUB $%d, %s, %s", 4*lb, rKeys, rKeys)
	e.opf("SUB $%d, %s, %s", 8*lb, rOut, rOut)
	e.opf("SUBW $4, %s, %s", rTweaks, rTweaks)
	e.opf("ADD $4, %s, %s", rRemain, rRemain)
	e.opf("SUBS $1, %s, %s", rOutLen, rOutLen)
	e.b("NE", "group", "the group count is public")

	e.label("done")
	e.opf("RET")
}

// voleRows emits voleRows<lambda>NEON: it expands the round keys of the 16
// seeds into scratch, then for every block runs the 16 counter blocks through
// AES in four groups of four, and folds them as aes.VoleRows does: total is the
// XOR of the 16 rows, and acc row k the XOR of the rows whose index has bit k
// set. Of a group's rows x0..x3, the rows with bit 0 set are x1 and x3 and
// those with bit 1 set are x2 and x3, and the group's index supplies bits 2
// and 3.
//
//nolint:funlen // the straight-line text of one kernel
func (g *aesGen) voleRows() {
	e := g.e
	f := e.text(fmt.Sprintf("voleRows%dNEON", g.lambda),
		ptr("iv"), u32("tweak"), slc("seeds"), num("seedStride"), num("nb"), slc("acc"), num("stride"),
		slc("total"), slc("scratch"))

	const (
		rTweak  = "R3"
		rNB     = "R4"
		rAcc    = "R5"
		rStride = "R6"
		rTotal  = "R7"
		rBlock  = "R10" // the byte offset of the block
		rRK     = "R14" // the round keys of the group's seeds
		rGroups = "R15"
	)

	e.load(f, "iv", rIV)
	e.load(f, "tweak", rTweak)
	e.load(f, "seeds", rKeys)
	e.load(f, "seedStride", rKStride)
	e.load(f, "nb", rNB)
	e.load(f, "acc", rAcc)
	e.load(f, "stride", rStride)
	e.load(f, "total", rTotal)
	e.load(f, "scratch", rScratch)

	// The round keys of the seeds, four at a time.
	kp := [4]string{"R10", "R11", "R12", "R13"}
	off := [4]int{0, rkStride, 2 * rkStride, 3 * rkStride}

	e.opf("MOVD %s, %s", rScratch, rRK)
	e.opf("MOVD $4, %s", rGroups)
	e.label("expand")
	e.opf("MOVD %s, %s", rKeys, kp[0])

	for q := 1; q < 4; q++ {
		e.opf("ADD %s, %s, %s", rKStride, kp[q-1], kp[q])
	}

	g.loadKeys(kp)
	g.expand(rRK, off)
	e.opf("ADD %s<<2, %s, %s", rKStride, rKeys, rKeys)
	e.opf("ADD $%d, %s, %s", 4*rkStride, rRK, rRK)
	e.opf("SUBS $1, %s, %s", rGroups, rGroups)
	e.b("NE", "expand", "the group count is public")

	// total[16*nb:stride] is zero.
	e.opf("LSL $4, %s, %s", rNB, rBlock)
	e.opf("ADD %s, %s, %s", rBlock, rTotal, "R11")
	e.opf("SUB %s, %s, %s", rBlock, rStride, "R12")
	e.opf("VEOR %s, %s, %s", vb(29), vb(29), vb(29))
	e.label("zero16")
	e.opf("SUBS $16, R12, R12")
	e.b("LT", "zeroTail", "the stride is public")
	e.opf("VST1.P [%s], 16(R11)", vb(29))
	e.jmp("zero16")
	e.label("zeroTail")
	e.opf("ADD $16, R12, R12")
	e.cbz("R12", "zeroed", "the stride is public")
	e.opf("MOVD R12, R22")
	e.opf("MOVD R11, R13")
	g.storeZero("R13", "R22")
	e.label("zeroed")

	// The counter block of block 0: the IV with the tweak added to its last
	// word.
	e.opf("VLD1 (%s), [%s]", rIV, vb(30))
	e.opf("VEOR %s, %s, %s", vb(29), vb(29), vb(29))
	e.opf("VMOV %s, V29.S[3]", rTweak)
	e.opf("VADD %s, %s, %s", vs(30), vs(29), vs(regCtr))
	e.opf("VEOR %s, %s, %s", vb(regOne), vb(regOne), vb(regOne))
	e.opf("MOVW $1, %s", rTmp)
	e.opf("VMOV %s, V%d.S[0]", rTmp, regOne)

	e.cbz(rNB, "done", "the block count is public")

	const (
		accA0 = 16 // V16-V19: the new rows of acc
		accT  = 20 // total
		tmpT  = 21
		tmpU  = 22
		tmpW  = 25
	)

	e.label("block")

	for k := range 4 {
		e.opf("VEOR %s, %s, %s", vb(accA0+k), vb(accA0+k), vb(accA0+k))
	}

	e.opf("VEOR %s, %s, %s", vb(accT), vb(accT), vb(accT))

	for grp := range 4 {
		goff := [4]int{}
		for q := range 4 {
			goff[q] = (4*grp + q) * rkStride
		}

		for q := range 4 {
			e.opf("VMOV %s, %s", vb(regCtr), vb(q))
		}

		g.encrypt(goff)

		// T = x0^x1^x2^x3 and the rows of the group for bits 0 and 1.
		e.opf("VEOR %s, %s, %s", vb(1), vb(3), vb(tmpU))
		e.opf("VEOR %s, %s, %s", vb(accA0), vb(tmpU), vb(accA0))
		e.opf("VEOR %s, %s, %s", vb(2), vb(3), vb(tmpW))
		e.opf("VEOR %s, %s, %s", vb(accA0+1), vb(tmpW), vb(accA0+1))
		e.opf("VEOR %s, %s, %s", vb(0), vb(2), vb(tmpT))
		e.opf("VEOR %s, %s, %s", vb(tmpT), vb(tmpU), vb(tmpT))
		e.opf("VEOR %s, %s, %s", vb(accT), vb(tmpT), vb(accT))

		if grp&1 != 0 {
			e.opf("VEOR %s, %s, %s", vb(accA0+2), vb(tmpT), vb(accA0+2))
		}

		if grp&2 != 0 {
			e.opf("VEOR %s, %s, %s", vb(accA0+3), vb(tmpT), vb(accA0+3))
		}
	}

	e.opf("VST1 [%s], (R7)", vb(accT))

	// acc row k at 16*block.
	e.opf("MOVD %s, R11", rAcc)

	for k := range 4 {
		e.opf("VLD1 (R11), [%s]", vb(tmpT))
		e.opf("VEOR %s, %s, %s", vb(accA0+k), vb(tmpT), vb(tmpT))
		e.opf("VST1 [%s], (R11)", vb(tmpT))

		if k < 3 {
			e.opf("ADD %s, R11, R11", rStride)
		}
	}

	e.opf("ADD $16, %s, %s", rAcc, rAcc)
	e.opf("ADD $16, %s, %s", rTotal, rTotal)
	e.opf("VADD %s, %s, %s", vs(regOne), vs(regCtr), vs(regCtr))
	e.opf("SUBS $1, %s, %s", rNB, rNB)
	e.b("NE", "block", "the block count is public")

	e.label("done")
	e.opf("RET")
}

// storeZero writes n zero bytes to the pointer in ptr, for a public n below
// 16. It advances ptr.
func (g *aesGen) storeZero(ptr, n string) {
	e := g.e

	for _, size := range []struct {
		bit  int
		move string
	}{{3, "MOVD.P"}, {2, "MOVW.P"}, {1, "MOVH.P"}, {0, "MOVB.P"}} {
		skip := e.fresh("skip")

		e.tbz(n, size.bit, skip, "n is a public length")
		e.opf("%s ZR, %d(%s)", size.move, 1<<size.bit, ptr)
		e.label(skip)
	}
}
