//nolint:mnd,varnamelen // the generator is made of register numbers, offsets and short operand names
package main

import "fmt"

// The leaf hash and the VOLE hash. leafHash ports leaf_hash_lanes
// (fast/leaves.h:49-123), and voleHash the Horner evaluation of vole_hash_impl
// (fast/universal.h:68-228), with one lane.

// Scratch of voleHash: five stream records, then three staged blocks of eight
// 32-byte elements. A record holds the powers 0 to 7 of the stream's point as
// field elements, the powers 1 to 8 as fk, and the accumulator.
const (
	recSize    = 8*fvBytes + 8*fkBytes + fvBytes
	recFV      = 0
	recFK      = 8 * fvBytes
	recAcc     = recFK + 8*fkBytes
	stageOff   = 5 * recSize
	stageBytes = 3 * 8 * fvBytes
	streams    = 5
)

// gfGen emits the kernels of internal/gf for one field size.
type gfGen struct {
	e      *emitter
	f      *fieldGen
	lambda int
	lb     int
	// streams is the number of Horner streams that the kernels loop over.
	streams int
}

func newGFGen(e *emitter, lambda int) *gfGen {
	return &gfGen{e: e, f: &fieldGen{e: e, lambda: lambda}, lambda: lambda, lb: lambda / 8, streams: streams}
}

// leafPoly is the field polynomial of GF(2^(3*lambda)) without its leading
// term: x^12+x^3+x^2+1, x^13+x^4+x^3+1 and x^19+x^17+x^4+1 (gf.h:58-74).
func (g *gfGen) leafPoly() uint64 {
	switch g.lambda {
	case 128:
		return 0x100d
	case 192:
		return 0x2019
	default:
		return 0xa0011
	}
}

// leafHash emits leafHash<lambda>NEON(uhash, x, out, n): for each of n leaves it
// multiplies the first lambda/8 bytes by the hash key in GF(2^(3*lambda)) and
// adds the rest of the leaf. The product has 4n limbs for n = lambda/64, which
// the multiplication keeps in vectors of two limbs, with Karatsuba on each
// pair of vectors, as leaf_hash_lanes does.
//
//nolint:funlen,gocognit,cyclop // the straight-line text of one kernel
func (g *gfGen) leafHash() {
	e := g.e
	n := g.lambda / 64
	sp, kp := (n+1)/2, (3*n+1)/2
	f := e.text(fmt.Sprintf("leafHash%dNEON", g.lambda), ptr("uhash"), slc("x"), slc("out"), num("n"))

	const (
		regUH   = 0  // V0-V5: the hash key
		regUHF  = 6  // V6-V11: their folds
		regS    = 12 // V12, V13: the leaf's first element
		regSF   = 14 // V14, V15: their folds
		regL    = 16
		regH    = 17
		regM    = 18
		regProd = 19 // V19-V27
		regT    = 28
		regU    = 29
		poly    = 30
		zero    = 31
	)

	e.load(f, "uhash", "R0")
	e.load(f, "x", "R1")
	e.load(f, "out", "R2")
	e.load(f, "n", "R3")
	e.cbz("R3", "done", "the leaf count is public")

	e.opf("VEOR %s, %s, %s", vb(zero), vb(zero), vb(zero))
	e.opf("MOVD $0x%x, R9", g.leafPoly())
	e.opf("VDUP R9, %s", vd(poly))

	for k := range kp {
		if g.lambda == 192 && k == kp-1 {
			e.opf("FMOVD %d(R0), %s", 16*k, fq(regUH+k))
		} else {
			e.opf("FMOVQ %d(R0), %s", 16*k, fq(regUH+k))
		}

		e.opf("VEXT $8, %s, %s, %s", vb(regUH+k), vb(regUH+k), vb(regT))
		e.opf("VEOR %s, %s, %s", vb(regUH+k), vb(regT), vb(regUHF+k))
	}

	e.label("leaf")
	e.opf("FMOVQ 0(R1), %s", fq(regS))

	switch g.lambda {
	case 192:
		e.opf("FMOVD 16(R1), %s", fq(regS+1))
	case 256:
		e.opf("FMOVQ 16(R1), %s", fq(regS+1))
	}

	for i := range sp {
		e.opf("VEXT $8, %s, %s, %s", vb(regS+i), vb(regS+i), vb(regT))
		e.opf("VEOR %s, %s, %s", vb(regS+i), vb(regT), vb(regSF+i))
	}

	for m := range sp + kp - 1 {
		first := true

		for i := range sp {
			k := m - i
			if k < 0 || k >= kp {
				continue
			}

			if first {
				e.pmull(false, regS+i, regUH+k, regL)
				e.pmull(true, regS+i, regUH+k, regH)
				e.pmull(false, regSF+i, regUHF+k, regM)

				first = false

				continue
			}

			e.pmull(false, regS+i, regUH+k, regT)
			e.opf("VEOR %s, %s, %s", vb(regL), vb(regT), vb(regL))
			e.pmull(true, regS+i, regUH+k, regT)
			e.opf("VEOR %s, %s, %s", vb(regH), vb(regT), vb(regH))
			e.pmull(false, regSF+i, regUHF+k, regT)
			e.opf("VEOR %s, %s, %s", vb(regM), vb(regT), vb(regM))
		}

		// mid = m ^ l ^ h; prod[m] gets l and mid<<64, prod[m+1] gets h and mid>>64.
		e.opf("VEOR %s, %s, %s", vb(regM), vb(regL), vb(regM))
		e.opf("VEOR %s, %s, %s", vb(regM), vb(regH), vb(regM))
		e.opf("VEXT $8, %s, %s, %s", vb(regM), vb(zero), vb(regT))
		e.opf("VEOR %s, %s, %s", vb(regL), vb(regT), vb(regL))
		e.opf("VEXT $8, %s, %s, %s", vb(zero), vb(regM), vb(regT))
		e.opf("VEOR %s, %s, %s", vb(regH), vb(regT), vb(regH))

		if m == 0 {
			e.opf("VMOV %s, %s", vb(regL), vb(regProd))
		} else {
			e.opf("VEOR %s, %s, %s", vb(regProd+m), vb(regL), vb(regProd+m))
		}

		e.opf("VMOV %s, %s", vb(regH), vb(regProd+m+1))
	}

	// Fold the top n limbs into the low 3n: x^(192n) is the polynomial.
	for limb := 3 * n; limb < 4*n; limb++ {
		src := regProd + limb/2

		if limb%2 == 1 {
			e.pmull(true, src, poly, regT)
		} else {
			e.pmull(false, src, poly, regT)
		}

		at := limb - 3*n
		dst := regProd + at/2

		if at%2 == 0 {
			e.opf("VEOR %s, %s, %s", vb(dst), vb(regT), vb(dst))

			continue
		}

		e.opf("VEXT $8, %s, %s, %s", vb(regT), vb(zero), vb(regU))
		e.opf("VEOR %s, %s, %s", vb(dst), vb(regU), vb(dst))
		e.opf("VEXT $8, %s, %s, %s", vb(zero), vb(regT), vb(regU))
		e.opf("VEOR %s, %s, %s", vb(dst+1), vb(regU), vb(dst+1))
	}

	// out = prod ^ the leaf's tail, which starts at byte lambda/8.
	for k := range (3*n + 1) / 2 {
		half := g.lambda == 192 && k == kp-1

		if half {
			e.opf("FMOVD %d(R1), %s", g.lb+16*k, fq(regT))
		} else {
			e.opf("FMOVQ %d(R1), %s", g.lb+16*k, fq(regT))
		}

		e.opf("VEOR %s, %s, %s", vb(regProd+k), vb(regT), vb(regT))

		if half {
			e.opf("FMOVD %s, %d(R2)", fq(regT), 16*k)
		} else {
			e.opf("FMOVQ %s, %d(R2)", fq(regT), 16*k)
		}
	}

	e.opf("ADD $%d, R1, R1", 4*g.lb)
	e.opf("ADD $%d, R2, R2", 3*g.lb)
	e.opf("SUBS $1, R3, R3")
	e.b("NE", "leaf", "the leaf count is public")

	e.label("done")
	e.opf("RET")
}

// voleHash emits voleHash{Rows,Bits}<lambda>NEON. It evaluates the five Horner
// streams of vole_hash in blocks of eight elements, y = y*z^8 + x0*z^7 + ... +
// x7, with one reduction per block. A stream's powers of its point are
// computed first and kept in its record in scratch.
//
// The elements go through three phases: the staged blocks at the start, which
// the wrapper builds in scratch from the zeros, bits or rows, and masks that
// don't fill a block; the pure blocks, eight elements each, straight from the
// rows or the bits; and the staged blocks at the end.
//
//nolint:funlen // the straight-line text of one kernel
func (g *gfGen) voleHash(bits bool) {
	e, f := g.e, g.f
	kind := "Rows"

	if bits {
		kind = "Bits"
	}

	fn := e.text(fmt.Sprintf("voleHash%s%dNEON", kind, g.lambda),
		slc("chall1"), slc("data"), ptr("masks"), slc("out"), slc("scratch"),
		num("head"), num("pure"), num("tail"), num("shift"))

	e.load(fn, "chall1", "R0")
	e.load(fn, "data", "R1")
	e.load(fn, "masks", "R2")
	e.load(fn, "out", "R3")
	e.load(fn, "scratch", "R4")
	e.load(fn, "head", "R5")
	e.load(fn, "pure", "R6")
	e.load(fn, "tail", "R7")
	e.load(fn, "shift", "R8")

	f.setup()

	// The powers of each point, and the zeroed accumulator.
	e.opf("MOVD R4, R10")
	e.opf("ADD $%d, R0, R13", 4*g.lb)
	e.opf("MOVD $0, R11")
	e.label("powers")
	e.opf("VEOR %s, %s, %s", vb(0), vb(0), vb(0))
	e.opf("VEOR %s, %s, %s", vb(1), vb(1), vb(1))
	e.opf("CMP $4, R11")
	e.b("EQ", "point64", "stream 4 has a 64-bit point")
	f.load(0, 1, "R13", 0)
	e.jmp("havePoint")
	e.label("point64")
	e.opf("FMOVD (R13), %s", fq(0))
	e.label("havePoint")

	e.opf("VEOR %s, %s, %s", vb(4), vb(4), vb(4))
	e.opf("VEOR %s, %s, %s", vb(5), vb(5), vb(5))
	e.opf("MOVD $1, R9")
	e.opf("VMOV R9, V4.D[0]")
	f.store32(4, 5, "R10", recFV)
	f.store32(0, 1, "R10", fvBytes)
	f.prepare(0, 1, "R10", recFK)
	e.opf("VMOV %s, %s", vb(0), vb(2))
	e.opf("VMOV %s, %s", vb(1), vb(3))

	for k := 2; k <= 8; k++ {
		f.zeroW()
		f.mulAdd(2, 3, "R10", recFK)
		f.reduce(2, 3)

		if k <= 7 {
			f.store32(2, 3, "R10", k*fvBytes)
		}

		f.prepare(2, 3, "R10", recFK+(k-1)*fkBytes)
	}

	e.opf("FSTPQ (%s, %s), %d(R10)", fq(regZeroF), fq(regZeroF), recAcc)
	e.opf("ADD $%d, R10, R10", recSize)
	e.opf("ADD $%d, R13, R13", g.lb)
	e.opf("ADD $1, R11, R11")
	e.opf("CMP $%d, R11", streams)
	e.b("LT", "powers", "the stream count is public")

	// The staged blocks at the start.
	e.opf("ADD $%d, R4, R12", stageOff)
	g.stagedPhase("R5", "stHead")

	// The pure blocks.
	e.cbz("R6", "tailPhase", "the block count is public")
	e.label("pureLoop")

	if bits {
		g.bitsBlock()
	} else {
		g.rowsBlock("R1", g.lb)
		e.opf("ADD $%d, R1, R1", 8*g.lb)
	}

	e.opf("SUBS $1, R6, R6")
	e.b("NE", "pureLoop", "the block count is public")

	// The staged blocks at the end.
	e.label("tailPhase")
	g.stagedPhase("R7", "stEnd")

	// out_i = r_i * y_0 + y_(i+1) + mask_(6+i), with y_0 prepared in record 1.
	f.load32(0, 1, "R4", recAcc)
	f.prepare(0, 1, "R4", recSize)

	for i := range 4 {
		f.load(2, 3, "R0", i*g.lb)
		f.zeroW()
		f.mulAdd(2, 3, "R4", recSize)
		f.reduce(4, 5)
		f.load32(6, 7, "R4", (i+1)*recSize+recAcc)
		f.load(8, 9, "R2", (6+i)*fvBytes)
		e.opf("VEOR %s, %s, %s", vb(4), vb(6), vb(4))
		e.opf("VEOR %s, %s, %s", vb(4), vb(8), vb(4))

		if f.hasHi() {
			e.opf("VEOR %s, %s, %s", vb(5), vb(7), vb(5))
			e.opf("VEOR %s, %s, %s", vb(5), vb(9), vb(5))
		}

		f.store(4, 5, "R3", i*g.lb)
	}

	e.opf("RET")
}

// stagedPhase emits the blocks of the staged elements, the number in count,
// from the pointer in R12, which it advances.
func (g *gfGen) stagedPhase(count, name string) {
	e := g.e
	skip := "skip" + name

	e.cbz(count, skip, "the block count is public")
	e.label(name)
	g.rowsBlock("R12", fvBytes)
	e.opf("ADD $%d, R12, R12", 8*fvBytes)
	e.opf("SUBS $1, %s, %s", count, count)
	e.b("NE", name, "the block count is public")
	e.label(skip)
}

// streamLoop emits body once for each of the streams, with the record in
// R10, under the label name.
func (g *gfGen) streamLoop(name string, body func()) {
	e := g.e

	e.opf("MOVD R4, R10")
	e.opf("MOVD $%d, R11", g.streams)
	e.label(name)
	body()
	e.opf("ADD $%d, R10, R10", recSize)
	e.opf("SUBS $1, R11, R11")
	e.b("NE", name, "the stream count is public")
}

// rowsBlock emits one block of eight elements for every stream, the element k
// at k*stride(base). The elements of the pure rows are lambda/8 bytes apart and
// are read exactly; the staged ones are 32 bytes apart and zero past lambda/8.
func (g *gfGen) rowsBlock(base string, stride int) {
	e, f := g.e, g.f
	load := f.load

	if stride == fvBytes {
		load = f.load32
	}

	g.streamLoop(e.fresh("streams"), func() {
		f.load32(0, 1, "R10", recAcc)
		f.zeroW()
		f.mulAdd(0, 1, "R10", recFK+7*fkBytes)

		for k := range 7 {
			load(2, 3, base, k*stride)
			f.mulAdd(2, 3, "R10", recFK+(6-k)*fkBytes)
		}

		f.reduce(4, 5)
		load(2, 3, base, 7*stride)
		e.opf("VEOR %s, %s, %s", vb(4), vb(2), vb(4))

		if f.hasHi() {
			e.opf("VEOR %s, %s, %s", vb(5), vb(3), vb(5))
		}

		f.store32(4, 5, "R10", recAcc)
	})
}

// bitsBlock emits one block of eight bits for every stream. The bits are the
// witness, so they select by masks: element k adds the power z^(7-k) of the
// stream under mask k, and no bit picks an address or a branch. The group of
// eight bits starts shift bits into the byte in R1, so it spans two bytes,
// unless shift is 0.
func (g *gfGen) bitsBlock() {
	e, f := g.e, g.f

	e.opf("MOVBU (R1), R13")
	e.opf("ADD $1, R1, R14")
	e.opf("CMP $0, R8")
	e.opf("CSEL NE, R14, R1, R14")
	e.opf("MOVBU (R14), R14")
	e.opf("LSR R8, R13, R13")
	e.opf("MOVD $8, R15")
	e.opf("SUB R8, R15, R15")
	e.opf("LSL R15, R14, R14")
	e.opf("ORR R14, R13, R13")

	for k := range 8 {
		e.opf("SBFX $%d, R13, $1, R9", k)
		e.opf("VDUP R9, %s", vd(k))
	}

	g.streamLoop(e.fresh("streams"), func() {
		e.opf("VEOR %s, %s, %s", vb(8), vb(8), vb(8))
		e.opf("VEOR %s, %s, %s", vb(9), vb(9), vb(9))

		for k := range 8 {
			f.load32(10, 11, "R10", recFV+(7-k)*fvBytes)
			e.opf("VAND %s, %s, %s", vb(k), vb(10), vb(10))
			e.opf("VEOR %s, %s, %s", vb(10), vb(8), vb(8))

			if f.hasHi() {
				e.opf("VAND %s, %s, %s", vb(k), vb(11), vb(11))
				e.opf("VEOR %s, %s, %s", vb(11), vb(9), vb(9))
			}
		}

		f.load32(12, 13, "R10", recAcc)
		f.zeroW()
		f.mulAdd(12, 13, "R10", recFK+7*fkBytes)
		f.reduce(12, 13)
		e.opf("VEOR %s, %s, %s", vb(12), vb(8), vb(12))

		if f.hasHi() {
			e.opf("VEOR %s, %s, %s", vb(13), vb(9), vb(13))
		}

		f.store32(12, 13, "R10", recAcc)
	})

	e.opf("ADD $1, R1, R1")
}
