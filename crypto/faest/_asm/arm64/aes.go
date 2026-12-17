//nolint:mnd,varnamelen // a generator is made of register numbers, offsets and short operand names
package main

import "strconv"

// The AES kernels expand four keys at a time, with AESE as the S-box of the
// key schedule, and run their counter blocks through AESE and AESMC. They port
// the aes_ctr_otf and aes_ctr_rk of libfaest's fast/aes.h (lines 157-216) with
// one lane (fast/neon.h), but each round key goes to scratch, so that a key
// schedule is expanded once however many blocks follow.
//
// Everything secret is a register or a byte of scratch. The loop counts, the
// strides and the counter blocks are public.

const (
	// rkStride is the bytes of scratch that one key's round keys take: 15
	// round keys of 16 bytes, which AES-256 needs.
	rkStride = 240

	// zeroOff and sinkOff are the offsets in scratch of the 32 bytes of zeros
	// that an unused lane loads its key from, and of the 64 bytes that its
	// stores go to.
	zeroOff = 4 * rkStride
	sinkOff = zeroOff + 32
)

// Vector registers of the key schedule and the rounds.
const (
	regA     = 0  // V0-V3: the newest round key of each key, or its first four words
	regB     = 4  // V4-V7: the one before it (AES-256) or the tail words (AES-192)
	regT     = 8  // V8-V11: the substituted word
	regX     = 12 // V12-V15: the prefix XOR
	regZero  = 16
	regRot   = 17 // TBL mask: rotate the last word and broadcast it
	regPlain = 18 // TBL mask: broadcast the last word
	regRcon  = 19
	regRot1  = 20 // TBL mask: rotate word 1 and broadcast it (AES-192)
	regY     = 21 // V21-V24: a temporary
	regBn    = 25 // V25-V28: the next B (AES-192)
	regOne   = 23
	regCtr   = 24 // V24-V27: the counter blocks
	regRk    = 28 // V28-V31: round keys in flight
)

// aesGen emits the AES kernels of one key size.
type aesGen struct {
	e      *emitter
	lambda int
	rounds int
}

func newAESGen(e *emitter, lambda int) *aesGen {
	return &aesGen{e: e, lambda: lambda, rounds: lambda/32 + 6}
}

// loadKeys loads the four keys that the registers in kp point to into the
// A and B registers. It reads exactly lambda/8 bytes of each.
func (g *aesGen) loadKeys(kp [4]string) {
	for q := range 4 {
		g.e.opf("FMOVQ (%s), %s", kp[q], fq(regA+q))

		switch g.lambda {
		case 192:
			g.e.opf("FMOVD 16(%s), %s", kp[q], fq(regB+q))
		case 256:
			g.e.opf("FMOVQ 16(%s), %s", kp[q], fq(regB+q))
		}
	}
}

// dupConst broadcasts a 64-bit constant to both lanes of a vector register.
func (g *aesGen) dupConst(reg int, value uint64) {
	g.e.opf("MOVD $0x%016x, R9", value)
	g.e.opf("VDUP R9, %s", vd(reg))
}

// rcon is the round constant n of the AES key schedule, 0 for the first.
func rcon(n int) uint32 {
	c := uint32(1)

	for range n {
		c <<= 1
		if c&0x100 != 0 {
			c ^= 0x11b
		}
	}

	return c
}

// setRcon writes the round constant n into every word of regRcon.
func (g *aesGen) setRcon(n int) {
	g.e.opf("MOVW $%d, R9", rcon(n))
	g.e.opf("VDUP R9, %s", vs(regRcon))
}

// subWord writes SubWord of the word of src that mask picks, rotated if mask
// says so, into every word of dst. The word is broadcast first, so that
// ShiftRows of AESE leaves the columns alone and AESE with a zero key is
// SubBytes.
func (g *aesGen) subWord(dst, src, mask int) {
	g.e.opf("VTBL %s, [%s], %s", vb(mask), vb(src), vb(dst))
	g.e.opf("AESE %s, %s", vb(regZero), vb(dst))
}

// prefix writes dst = src with every word XORed with the ones before it. tmp
// is a register the call may overwrite, and not src or dst.
func (g *aesGen) prefix(dst, src, tmp int) {
	g.e.opf("VEXT $12, %s, %s, %s", vb(src), vb(regZero), vb(tmp))
	g.e.opf("VEOR %s, %s, %s", vb(src), vb(tmp), vb(dst))
	g.e.opf("VEXT $8, %s, %s, %s", vb(dst), vb(regZero), vb(tmp))
	g.e.opf("VEOR %s, %s, %s", vb(dst), vb(tmp), vb(dst))
}

// expand writes the round keys of the four keys in the A and B registers to
// scratch: round key r of key q goes to off[q]+16*r(base).
func (g *aesGen) expand(base string, off [4]int) {
	g.e.opf("VEOR %s, %s, %s", vb(regZero), vb(regZero), vb(regZero))

	switch g.lambda {
	case 128:
		g.expand128(base, off)
	case 192:
		g.expand192(base, off)
	default:
		g.expand256(base, off)
	}
}

// store writes round key r of key q.
func (g *aesGen) store(base string, off [4]int, reg, q, r int) {
	g.e.opf("FMOVQ %s, %d(%s)", fq(reg), off[q]+16*r, base)
}

func (g *aesGen) expand128(base string, off [4]int) {
	e := g.e

	g.dupConst(regRot, 0x0c0f0e0d0c0f0e0d)

	for q := range 4 {
		g.store(base, off, regA+q, q, 0)
	}

	for r := 1; r <= 10; r++ {
		g.setRcon(r - 1)

		for q := range 4 {
			g.subWord(regT+q, regA+q, regRot)
		}

		for q := range 4 {
			g.prefix(regX+q, regA+q, regB+q)
			e.opf("VEOR %s, %s, %s", vb(regRcon), vb(regX+q), vb(regX+q))
			e.opf("VEOR %s, %s, %s", vb(regT+q), vb(regX+q), vb(regA+q))
			g.store(base, off, regA+q, q, r)
		}
	}
}

func (g *aesGen) expand256(base string, off [4]int) {
	g.dupConst(regRot, 0x0c0f0e0d0c0f0e0d)
	g.dupConst(regPlain, 0x0f0e0d0c0f0e0d0c)

	for q := range 4 {
		g.store(base, off, regA+q, q, 0)
		g.store(base, off, regB+q, q, 1)
	}

	// Round key r replaces the one two before it, which is in A for even r
	// and in B for odd r.
	for r := 2; r <= 14; r++ {
		cur, prev := regA, regB // the registers of round keys r-2 and r-1

		if r%2 == 1 {
			cur, prev = regB, regA
		}

		mask := regPlain

		if r%2 == 0 {
			mask = regRot

			g.setRcon(r/2 - 1)
		}

		for q := range 4 {
			g.subWord(regT+q, prev+q, mask)
		}

		for q := range 4 {
			g.prefix(regX+q, cur+q, regY+q)

			if r%2 == 0 {
				g.e.opf("VEOR %s, %s, %s", vb(regRcon), vb(regX+q), vb(regX+q))
			}

			g.e.opf("VEOR %s, %s, %s", vb(regT+q), vb(regX+q), vb(cur+q))
			g.store(base, off, cur+q, q, r)
		}
	}
}

// expand192 follows the schedule in groups of six words: A holds four words
// and B the next two, and each group gives the next A and B. Round keys 3k,
// 3k+1 and 3k+2 are A(2k), the low halves of B(2k) and A(2k+1), and the high
// half of A(2k+1) with the low half of B(2k+1).
//
//nolint:cyclop // one schedule, unrolled
func (g *aesGen) expand192(base string, off [4]int) {
	e := g.e

	g.dupConst(regRot1, 0x0407060504070605)

	for q := range 4 {
		g.store(base, off, regA+q, q, 0)
	}

	for i := range 8 {
		g.setRcon(i)

		for q := range 4 {
			g.subWord(regT+q, regB+q, regRot1)
		}

		if i%2 == 1 {
			// Round key 3k+2: the high half of A(i), the low half of B(i).
			for q := range 4 {
				e.opf("VEXT $8, %s, %s, %s", vb(regB+q), vb(regA+q), vb(regX+q))
				g.store(base, off, regX+q, q, 3*(i/2)+2)
			}
		}

		// The next A: the prefix of A, the round constant and the substituted word.
		for q := range 4 {
			g.prefix(regX+q, regA+q, regBn+q)
			e.opf("VEOR %s, %s, %s", vb(regRcon), vb(regX+q), vb(regX+q))
			e.opf("VEOR %s, %s, %s", vb(regT+q), vb(regX+q), vb(regY+q))
		}

		if i%2 == 0 {
			// Round key 3k+1: the low half of B(i), the low half of A(i+1).
			for q := range 4 {
				e.opf("VZIP1 %s, %s, %s", vd(regY+q), vd(regB+q), vd(regX+q))
				g.store(base, off, regX+q, q, 3*(i/2)+1)
			}
		} else {
			for q := range 4 {
				g.store(base, off, regY+q, q, 3*(i/2)+3)
			}
		}

		if i == 7 {
			break // the last A is the last round key, and no B follows
		}

		// The next B: the words 4 and 5 of the group, from the last word of the
		// next A.
		for q := range 4 {
			e.opf("VEXT $12, %s, %s, %s", vb(regB+q), vb(regZero), vb(regT+q))
			e.opf("VEOR %s, %s, %s", vb(regB+q), vb(regT+q), vb(regBn+q))
			e.opf("VDUP %s.S[3], %s", "V"+strconv.Itoa(regY+q), vs(regX+q))
			e.opf("VEOR %s, %s, %s", vb(regX+q), vb(regBn+q), vb(regB+q))
			e.opf("VMOV %s, %s", vb(regY+q), vb(regA+q))
		}
	}
}
