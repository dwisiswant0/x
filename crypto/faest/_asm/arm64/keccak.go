//nolint:mnd,varnamelen // the generator is made of register numbers, offsets and short operand names
package main

// The Keccak kernels of the neon_sha3 tier. They run two states at once, one
// in each 64-bit element of a vector register: lane w of the first state is
// element 0 of Vw and lane w of the second is element 1. The 25 lanes stay in
// V0-V24 for the whole permutation, and V25-V31 are the temporaries of a
// round, so no state spills and the kernels need no scratch and no frame.
//
// A round is built from the SHA3 instructions. Theta takes two EOR3 and one
// RAX1 per column, rho and pi take one XAR per lane (a plain EOR for the lane
// without a rotation), and chi takes one BCAX per lane. The output of chi goes
// to the lane registers again, so a round needs no register move. The schedule
// that makes that possible is in the comments of round.

// keccakRC are the iota constants (src/faest/keccak.c:5-12), as in
// _asm/amd64/keccak.go.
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
// (keccak.c:16-76), as in _asm/amd64/keccak.go.
//
//nolint:gochecknoglobals // a read-only table
var keccakRows = [5]struct{ src, theta, rot [5]int }{
	{[5]int{0, 6, 12, 18, 24}, [5]int{0, 1, 2, 3, 4}, [5]int{0, 44, 43, 21, 14}},
	{[5]int{3, 9, 10, 16, 22}, [5]int{3, 4, 0, 1, 2}, [5]int{28, 20, 3, 45, 61}},
	{[5]int{1, 7, 13, 19, 20}, [5]int{1, 2, 3, 4, 0}, [5]int{1, 6, 25, 8, 18}},
	{[5]int{4, 5, 11, 17, 23}, [5]int{4, 0, 1, 2, 3}, [5]int{27, 36, 10, 15, 56}},
	{[5]int{2, 8, 14, 15, 21}, [5]int{2, 3, 4, 0, 1}, [5]int{62, 55, 39, 41, 2}},
}

const (
	kcLanes     = 25  // the lanes of a state, in V0-V24
	kcColumn    = 25  // V25-V29: the parities C of the five columns, while theta runs
	kcTemps     = 7   // V25-V31 are free between the end of a round and the next one
	kcStateSize = 200 // the bytes of a state in memory
	kcRounds    = 24
	kcMaxLanes  = 24 // the lanes of the largest rate, 192 bytes
)

// kcTheta is the register of the theta value D of each column. The order of
// the five RAX1 instructions overwrites a parity only after its last read, so
// D1 and D2 take the free V30 and V31 and the others take V27, V28 and V29.
//
//nolint:gochecknoglobals // a read-only table
var kcTheta = [5]int{29, 30, 31, 27, 28}

// kcPlace is the register of the lane B(q) of rho and pi, which is the lane
// that chi reads at position q = 5y+x. The B lanes take the registers of the
// lanes that are dead by then, so no round needs a move: B(5y+x) goes to
// 5y+{4, 5, 2, 3, 6}[x]. Row 4 puts B(21) and B(24) in V25 and V26, the
// parities that D has used up.
func kcPlace(q int) int {
	return 5*(q/5) + [5]int{4, 5, 2, 3, 6}[q%5]
}

// kcOrder returns the order of the 25 rho and pi instructions. B(q) writes the
// register kcPlace(q), which may still hold a lane that another instruction
// reads, so B(q) comes after the one that reads it. The order is the
// topological one of that rule, taking the lowest q that is ready.
func kcOrder() []int {
	reader := map[int]int{} // the q whose B reads the lane in a register

	for q := range kcLanes {
		reader[keccakRows[q/5].src[q%5]] = q
	}

	order := make([]int, 0, kcLanes)
	done := map[int]bool{}

	for len(order) < kcLanes {
		next := -1

		for q := range kcLanes {
			r, held := reader[kcPlace(q)]
			if !done[q] && (!held || r == q || done[r]) {
				next = q

				break
			}
		}

		if next < 0 {
			panic("keccak: the placement has a cycle")
		}

		order = append(order, next)
		done[next] = true
	}

	return order
}

// keccakGen emits the Keccak kernels.
type keccakGen struct {
	e *emitter
}

// genKeccak writes the kernels of internal/keccak.
func genKeccak(e *emitter) {
	for i, c := range keccakRC {
		e.rawf("DATA keccakRC<>+%d(SB)/8, $0x%016x", 8*i, c)
	}

	e.rawf("GLOBL keccakRC<>(SB), RODATA|NOPTR, $%d", 8*len(keccakRC))

	g := &keccakGen{e: e}
	g.permute()
	g.absorb()
}

// The kernels keep these in general registers.
const (
	regStates = "R0"  // the base of the states
	regCount  = "R1"  // the number of states
	regFirst  = "R2"  // the index of the first state of the group
	regLast   = "R3"  // the index of the last state
	regSecond = "R4"  // the index of the second state of the group
	regPtrA   = "R5"  // the first state of the group
	regPtrB   = "R6"  // the second state
	regLoadA  = "R7"  // the cursors of the loads
	regLoadB  = "R8"  // of the two states
	regSize   = "R9"  // kcStateSize
	regData   = "R10" // the base of the data
	regStride = "R11" // the distance between the data of two states
	regDataA  = "R12" // the cursors in the data of the two states
	regDataB  = "R13"
	regBlocks = "R14" // the blocks left to absorb
	regRate   = "R15" // the rate in bytes
	regSteps  = "R19" // the lanes left in the block
	regRounds = "R20" // the rounds left in the permutation
	regRC     = "R21" // the cursor in keccakRC
)

// permute emits permute2NEONSHA3(states): F1600 on each state, two at a time.
func (g *keccakGen) permute() {
	e := g.e
	f := e.text("permute2NEONSHA3", slc("states"))

	e.load(f, "states", regStates)
	e.loadLen(f, "states", regCount)
	g.start()

	e.label("group")
	g.pointers()
	g.loadStates()
	g.permutation()
	g.storeStates()
	g.next()
	e.opf("RET")
}

// absorb emits absorb2NEONSHA3(rate, states, data, stride, nblocks): for each
// state, nblocks blocks of rate bytes are XORed into the first rate/8 lanes,
// with F1600 after each (absorb_many, hash.h:38-153). It needs nblocks > 0.
func (g *keccakGen) absorb() {
	e := g.e
	f := e.text("absorb2NEONSHA3", num("rate"), slc("states"), slc("data"), num("stride"), num("nblocks"))

	e.load(f, "rate", regRate)
	e.load(f, "states", regStates)
	e.loadLen(f, "states", regCount)
	e.load(f, "data", regData)
	e.load(f, "stride", regStride)
	g.start()

	e.label("group")
	g.pointers()
	e.opf("MUL %s, %s, %s", regStride, regFirst, regDataA)
	e.opf("MUL %s, %s, %s", regStride, regSecond, regDataB)
	e.opf("ADD %s, %s, %s", regData, regDataA, regDataA)
	e.opf("ADD %s, %s, %s", regData, regDataB, regDataB)
	g.loadStates()
	e.load(f, "nblocks", regBlocks)

	e.label("block")
	e.opf("LSR $3, %s, %s", regRate, regSteps)
	g.xorBlock()
	g.permutation()
	e.opf("SUBS $1, %s, %s", regBlocks, regBlocks)
	e.b("NE", "block", "the number of blocks is public")

	g.storeStates()
	g.next()
	e.opf("RET")
}

// start sets the registers that the group loop keeps.
func (g *keccakGen) start() {
	e := g.e
	e.opf("SUB $1, %s, %s", regCount, regLast)
	e.opf("MOVD ZR, %s", regFirst)
	e.opf("MOVD $%d, %s", kcStateSize, regSize)
}

// pointers computes the indices and the addresses of the two states of a group.
// The second index is the first plus one, or the last state if that is past
// it, so that a group with one state computes it twice and stores the same
// bytes twice.
func (g *keccakGen) pointers() {
	e := g.e
	e.opf("ADD $1, %s, %s", regFirst, regSecond)
	e.opf("CMP %s, %s", regLast, regSecond)
	e.opf("CSEL GT, %s, %s, %s", regLast, regSecond, regSecond)
	e.opf("MUL %s, %s, %s", regSize, regFirst, regPtrA)
	e.opf("MUL %s, %s, %s", regSize, regSecond, regPtrB)
	e.opf("ADD %s, %s, %s", regStates, regPtrA, regPtrA)
	e.opf("ADD %s, %s, %s", regStates, regPtrB, regPtrB)
}

// next moves to the next group and loops while there is one.
func (g *keccakGen) next() {
	e := g.e
	e.opf("ADD $2, %s, %s", regFirst, regFirst)
	e.opf("CMP %s, %s", regCount, regFirst)
	e.b("LO", "group", "the number of states is public")
}

// loadStates reads the 25 lanes of the two states into V0-V24. The first state
// goes in with pairs of 8-byte loads into the low elements, and the second
// goes into the high elements one lane at a time. Neither reads past the 200
// bytes of its state. The cursors are copies, so the states' addresses are
// there for the stores.
func (g *keccakGen) loadStates() {
	e := g.e
	e.opf("MOVD %s, %s", regPtrA, regLoadA)
	e.opf("MOVD %s, %s", regPtrB, regLoadB)

	for w := 0; w < kcLanes-1; w += 2 {
		e.opf("VLD1.P 16(%s), [V%d.D1, V%d.D1]", regLoadA, w, w+1)
	}

	e.opf("VLD1 (%s), [V%d.D1]", regLoadA, kcLanes-1)

	for w := range kcLanes - 1 {
		e.opf("VLD1.P 8(%s), V%d.D[1]", regLoadB, w)
	}

	e.opf("VLD1 (%s), V%d.D[1]", regLoadB, kcLanes-1)
}

// storeStates writes V0-V24 back, mirroring loadStates.
func (g *keccakGen) storeStates() {
	e := g.e

	for w := 0; w < kcLanes-1; w += 2 {
		e.opf("VST1.P [V%d.D1, V%d.D1], 16(%s)", w, w+1, regPtrA)
	}

	e.opf("VST1 [V%d.D1], (%s)", kcLanes-1, regPtrA)

	for w := range kcLanes - 1 {
		e.opf("VST1.P V%d.D[1], 8(%s)", w, regPtrB)
	}

	e.opf("VST1 V%d.D[1], (%s)", kcLanes-1, regPtrB)
}

// xorBlock XORs the next rate/8 lanes of the data of both states into V0-V23,
// leaving the cursors at the start of the next block. It is a chain of 24
// steps that leaves after the last lane of the rate, so the loads never go past
// the block: a rate of 136 bytes has 17 lanes, and the data may end there. The
// number of lanes is regSteps on entry.
func (g *keccakGen) xorBlock() {
	e := g.e

	for w := range kcMaxLanes {
		t := kcColumn + w%kcTemps
		e.opf("VLD1.P 8(%s), [V%d.D1]", regDataA, t)
		e.opf("VLD1.P 8(%s), V%d.D[1]", regDataB, t)
		e.opf("VEOR %s, %s, %s", vb(t), vb(w), vb(w))

		if w < kcMaxLanes-1 {
			e.opf("SUBS $1, %s, %s", regSteps, regSteps)
			e.b("EQ", "xored", "the rate is public")
		}
	}

	e.label("xored")
}

// permutation emits the 24 rounds on V0-V24 as a loop of one round.
func (g *keccakGen) permutation() {
	e := g.e
	e.opf("MOVD $keccakRC<>(SB), %s", regRC)
	e.opf("MOVD $%d, %s", kcRounds, regRounds)

	round := e.fresh("round")
	e.label(round)
	g.round()
	e.opf("SUBS $1, %s, %s", regRounds, regRounds)
	e.b("NE", round, "the round count is public")
}

// round emits one round on V0-V24, with iota from the constant at regRC, which
// it advances. V25-V31 hold the temporaries and are free again when it ends.
func (g *keccakGen) round() {
	e := g.e

	// Theta: C(x) is the XOR of the column, in V25+x.
	for x := range 5 {
		c := kcColumn + x
		e.opf("VEOR3 %s, %s, %s, %s", vb(x+10), vb(x+5), vb(x), vb(c))
		e.opf("VEOR3 %s, %s, %s, %s", vb(x+20), vb(x+15), vb(c), vb(c))
	}

	// D(x) = C(x-1) ^ rol(C(x+1), 1). The order is the one in which a C is
	// overwritten only after its last read.
	for _, x := range [5]int{1, 2, 3, 4, 0} {
		e.opf("VRAX1 %s, %s, %s", vd(kcColumn+(x+1)%5), vd(kcColumn+(x+4)%5), vd(kcTheta[x]))
	}

	// Rho and pi: B(q) = rol(lane ^ D, rot).
	for _, q := range kcOrder() {
		row, i := keccakRows[q/5], q%5
		d, src, rot := kcTheta[row.theta[i]], row.src[i], row.rot[i]

		if rot == 0 {
			e.opf("VEOR %s, %s, %s", vb(d), vb(src), vb(kcPlace(q)))

			continue
		}

		e.opf("VXAR $%d, %s, %s, %s", 64-rot, vd(d), vd(src), vd(kcPlace(q)))
	}

	// Iota's constant goes in a register that D has finished with.
	rc := kcTheta[3]
	e.opf("VLD1R.P 8(%s), [V%d.D2]", regRC, rc)

	// Chi: lane h is B(h) ^ (B(h+2) &^ B(h+1)) within its group of five.
	for h := range kcLanes {
		g0, i := 5*(h/5), h%5
		e.opf("VBCAX %s, %s, %s, %s", vb(kcPlace(g0+(i+1)%5)), vb(kcPlace(g0+(i+2)%5)), vb(kcPlace(h)), vb(h))

		if h == 0 {
			e.opf("VEOR %s, %s, %s", vb(rc), vb(0), vb(0))
		}
	}
}
