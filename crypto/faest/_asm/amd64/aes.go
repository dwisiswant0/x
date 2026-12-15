//nolint:depguard,ireturn,mnd,revive,varnamelen // avo registers are interfaces, and the names and numbers are the C's
package main

import (
	"fmt"

	. "github.com/mmcloughlin/avo/build"
	. "github.com/mmcloughlin/avo/operand"
	. "github.com/mmcloughlin/avo/reg"
)

// The AES kernels port fast/aes.h and its callers (leaves.h, tree.h) with
// one lane of 4 keys per group (LANES=1, BATCH=4). The key schedule of a group
// runs on all 4 keys at once, transposed so that a vector holds one word of
// each key (ks_init, ks_round_key). The schedule goes to scratch round by round
// and the encryption then reads the round keys from there: the generator has
// no way to spill registers, and the scratch is where the secrets of a signing
// run belong anyway.

// The layout of the scratch that the AES kernels use. scratchAES is the number
// of bytes. The Go side (aes.ScratchAESNI) must say the same; the test in
// aes_test.go checks that it does.
const (
	zOff       = 0                 // the z chain of the key schedule: 8+15 vectors (KS_CHAIN0 + 15)
	wOff       = 384               // the 56 words of the 192-bit schedule
	stageOff   = 1280              // 8 vectors of block output for the partial store
	rkOff      = 1408              // 4 groups of 15 round keys of 4 vectors
	rkGroup    = 15 * 64           // the bytes of one group of round keys
	scratchAES = rkOff + 4*rkGroup // 5248

	ksChain0 = 8 // the z index that is stored first (KS_CHAIN0, aes.h:19)
)

// aesData holds the constants of the AES kernels.
type aesData struct {
	shufRot   Mem // sub_words' byte shuffle with RotWord (aes.h:12-13)
	shufPlain Mem // the same without it
	rcon      Mem // V_SET1_32(aes_rcon[i]) at 16 bytes each
	inc       Mem // (k,0,0,0) for k = 0..3 at 16 bytes each
}

func (d aesData) rconAt(i int) Mem { return d.rcon.Offset(16 * i) }
func (d aesData) incAt(k int) Mem  { return d.inc.Offset(16 * k) }

func newAESData() aesData {
	var d aesData

	d.shufRot = GLOBL("aesShufRot", RODATA|NOPTR)

	for i, b := range []byte{1, 14, 11, 4, 5, 2, 15, 8, 9, 6, 3, 12, 13, 10, 7, 0} {
		DATA(i, U8(b))
	}

	d.shufPlain = GLOBL("aesShufPlain", RODATA|NOPTR)

	for i, b := range []byte{0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3} {
		DATA(i, U8(b))
	}

	d.rcon = GLOBL("aesRcon", RODATA|NOPTR)

	for i, c := range []uint32{0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36} {
		for w := range 4 {
			DATA(16*i+4*w, U32(c))
		}
	}

	d.inc = GLOBL("aesInc", RODATA|NOPTR)

	for k := range 4 {
		for w := range 4 {
			DATA(16*k+4*w, U32(uint32(k)*uint32(1-min(w, 1))))
		}
	}

	return d
}

// ksGen emits the key schedule of one group of 4 keys.
type ksGen struct {
	lambda, rounds int
	scr            GPVirtual
	rkBase         int // the displacement of the group's round keys in scratch
	data           aesData
	rot, plain     VecVirtual // the shuffle masks, loaded once per schedule
}

func roundsOf(lambda int) int { return lambda/32 + 6 }

func (k *ksGen) z(i int) Mem {
	return at(k.scr, zOff+16*(ksChain0+i))
}

func (k *ksGen) w(i int) Mem { return at(k.scr, wOff+16*i) }

func rkMem(scr GPVirtual, base, r, q int) Mem {
	return at(scr, base+64*r+16*q)
}

// transpose4x32 is aes.h:1-12.
func transpose4x32(a, b, c, d VecVirtual) (VecVirtual, VecVirtual, VecVirtual, VecVirtual) {
	t0, t1, t2, t3 := XMM(), XMM(), XMM(), XMM()
	VPUNPCKLDQ(b, a, t0)
	VPUNPCKHDQ(b, a, t1)
	VPUNPCKLDQ(d, c, t2)
	VPUNPCKHDQ(d, c, t3)

	ra, rb, rc, rd := XMM(), XMM(), XMM(), XMM()
	VPUNPCKLQDQ(t2, t0, ra)
	VPUNPCKHQDQ(t2, t0, rb)
	VPUNPCKLQDQ(t3, t1, rc)
	VPUNPCKHQDQ(t3, t1, rd)

	return ra, rb, rc, rd
}

// subWords is sub_words (aes.h:14-20): the S-box of every byte of t through
// AESENCLAST, after a shuffle that cancels ShiftRows, then XOR k. k is
// consumed.
func (k *ksGen) subWords(t VecVirtual, rot bool, key Op) VecVirtual {
	mask := k.plain
	if rot {
		mask = k.rot
	}

	s := XMM()
	VPSHUFB(mask, t, s)
	VAESENCLAST(key, s, s)

	return s
}

// load returns the vector that holds m.
func load(m Op) VecVirtual {
	v := XMM()
	VMOVDQU(m, v)

	return v
}

// xorOf returns the XOR of the vectors.
func xorOf(first VecVirtual, rest ...Op) VecVirtual {
	v := XMM()
	VMOVDQA(first, v)

	for _, r := range rest {
		VPXOR(r, v, v)
	}

	return v
}

// storeRK writes round key r of the 4 keys after transposing a, b, c, d,
// which hold its words.
func (k *ksGen) storeRK(r int, a, b, c, d VecVirtual) {
	a, b, c, d = transpose4x32(a, b, c, d)

	for q, v := range []VecVirtual{a, b, c, d} {
		VMOVDQU(v, rkMem(k.scr, k.rkBase, r, q))
	}
}

// expand writes the round keys of the 4 keys at kp[0..3], each of lambda/8
// bytes, to scratch. It is ks_init and ks_round_key (aes.h:22-135).
func (k *ksGen) expand(kp [4]GPVirtual) {
	k.rot = load(k.data.shufRot)
	k.plain = load(k.data.shufPlain)

	var klo, khi [4]VecVirtual

	for q := range 4 {
		klo[q] = XMM()
		VMOVDQU(at(kp[q], 0), klo[q])
		VMOVDQU(klo[q], rkMem(k.scr, k.rkBase, 0, q))

		khi[q] = XMM()

		switch k.lambda {
		case 192:
			VMOVQ(at(kp[q], 16), khi[q])
		case 256:
			VMOVDQU(at(kp[q], 16), khi[q])
			VMOVDQU(khi[q], rkMem(k.scr, k.rkBase, 1, q))
		}
	}

	k.initZ(klo, khi)

	for r := 1; r <= k.rounds; r++ {
		if r == 1 && k.lambda == 256 {
			continue
		}

		k.roundKey(r)
	}
}

// initZ is ks_init (aes.h:22-61): it transposes the key words and sets the
// first values of the z chain, and for 192 bits also the first words.
func (k *ksGen) initZ(klo, khi [4]VecVirtual) {
	a, b, c, d := transpose4x32(klo[0], klo[1], klo[2], klo[3])

	switch k.lambda {
	case 128:
		k.storeZ(0, d)
		k.storeZ(-1, xorOf(c, d))
		k.storeZ(-2, xorOf(b, d))
		k.storeZ(-3, xorOf(xorOf(a, b), c, d))
	case 256:
		e, f, g, h := transpose4x32(khi[0], khi[1], khi[2], khi[3])

		k.storeZ(0, d)
		k.storeZ(-2, xorOf(c, d))
		k.storeZ(-4, xorOf(b, d))
		k.storeZ(-6, xorOf(xorOf(a, b), c, d))
		k.storeZ(1, h)
		k.storeZ(-1, xorOf(g, h))
		k.storeZ(-3, xorOf(f, h))
		k.storeZ(-5, xorOf(xorOf(e, f), g, h))
	default:
		e, f, _, _ := transpose4x32(khi[0], khi[1], khi[2], khi[3])

		for i, v := range []VecVirtual{a, b, c, d, e, f} {
			VMOVDQU(v, k.w(i))
		}

		k.storeZ(0, f)
		k.storeZ(-1, xorOf(e, f))
		k.storeZ(-2, xorOf(d, f))
		k.storeZ(-3, xorOf(xorOf(c, d), e, f))
		k.storeZ(-4, xorOf(b, f))
		k.storeZ(-5, xorOf(xorOf(a, b), e, f))
	}
}

func (k *ksGen) storeZ(i int, v VecVirtual) { VMOVDQU(v, k.z(i)) }

// roundKey is ks_round_key for r >= 1 (aes.h:87-135).
func (k *ksGen) roundKey(r int) {
	var a, b, c, d VecVirtual

	switch k.lambda {
	case 128:
		z := k.subWords(load(k.z(r-1)), true, xorOf(load(k.z(r-4)), k.data.rconAt(r-1)))
		k.storeZ(r, z)
		a = xorOf(xorOf(z, k.z(r-1)), k.z(r-2), k.z(r-3))
		b = xorOf(z, k.z(r-2))
		c = xorOf(z, k.z(r-1))
		d = z
	case 256:
		var z VecVirtual
		if r%2 == 0 {
			z = k.subWords(load(k.z(r-1)), true, xorOf(load(k.z(r-8)), k.data.rconAt(r/2-1)))
		} else {
			z = k.subWords(load(k.z(r-1)), false, load(k.z(r-8)))
		}

		k.storeZ(r, z)
		c = xorOf(z, k.z(r-2))
		a = xorOf(c, k.z(r-4), k.z(r-6))
		b = xorOf(z, k.z(r-4))
		d = z
	default:
		for n := (4*r-1)/6 + 1; n <= (4*r+3)/6; n++ {
			k.group192(n)
		}

		a, b, c, d = load(k.w(4*r)), load(k.w(4*r+1)), load(k.w(4*r+2)), load(k.w(4*r+3))
	}

	k.storeRK(r, a, b, c, d)
}

// group192 is ks192_group (aes.h:77-95).
func (k *ksGen) group192(n int) {
	y := k.subWords(load(k.z(n-1)), true,
		xorOf(xorOf(load(k.z(n-2)), k.z(n-4)), k.z(n-6), k.data.rconAt(n-1)))
	y1 := xorOf(y, k.z(n-1))

	k.storeZ(n, y)
	VMOVDQU(y, k.w(6*n+5))
	VMOVDQU(y1, k.w(6*n+4))
	VMOVDQU(xorOf(y, k.z(n-2)), k.w(6*n+3))
	VMOVDQU(xorOf(y1, k.z(n-2), k.z(n-3)), k.w(6*n+2))
	VMOVDQU(xorOf(y, k.z(n-4)), k.w(6*n+1))
	VMOVDQU(xorOf(y1, k.z(n-4), k.z(n-5)), k.w(6*n))
}

// encrypt runs the rounds after the first on the states. rk gives the round
// key of state i and round r. The first round, the XOR of the key, is the
// caller's.
func encrypt(states []VecVirtual, rounds int, rk func(i, r int) Mem) {
	for r := 1; r < rounds; r++ {
		for i, s := range states {
			VAESENC(rk(i, r), s, s)
		}
	}

	for i, s := range states {
		VAESENCLAST(rk(i, rounds), s, s)
	}
}

// labelGen makes the labels of one function unique.
type labelGen struct {
	prefix string
	n      int
}

func newLabels(prefix string) *labelGen { return &labelGen{prefix: prefix, n: 0} }

func (l *labelGen) next(name string) string {
	l.n++

	return fmt.Sprintf("%s_%s%d", l.prefix, name, l.n)
}

// lanePtrs computes the pointers of the 4 lanes of a group: lane q is at
// base + q*step, except that a lane past the last valid one takes the pointer
// of the last valid lane. rest is the number of valid lanes after the first,
// and it is public. A lane that repeats the last valid one computes the same
// result, so its stores only write what the real lane wrote.
func lanePtrs(base GPVirtual, step Op, rest GPVirtual) [4]GPVirtual {
	var out [4]GPVirtual

	out[0] = GP64()
	MOVQ(base, out[0])

	stride := GP64()
	MOVQ(step, stride)

	for q := 1; q < 4; q++ {
		t := GP64()
		out[q] = GP64()
		MOVQ(out[q-1], out[q])
		LEAQ(atIdx(out[q], stride, 0), t)
		CMPQ(rest, imm(q))
		CMOVQGE(t, out[q])
	}

	return out
}

// tailCopy stores the first n bytes of the stage vector at stage+srcDisp to
// dst, where n in 1..15 is in the register length. It reads the bits of n, so n
// is public.
func tailCopy(l *labelGen, scr, dst, length GPVirtual, srcDisp int) {
	src := GP64()
	d := GP64()
	t := GP64()

	LEAQ(at(scr, srcDisp), src)
	MOVQ(dst, d)

	for _, w := range []struct {
		bit  int
		mov  func(Op, Op)
		reg  Register
		size int
	}{
		{8, func(a, b Op) { MOVQ(a, b) }, t, 8},
		{4, func(a, b Op) { MOVL(a, b) }, t.As32(), 4},
		{2, func(a, b Op) { MOVW(a, b) }, t.As16(), 2},
		{1, func(a, b Op) { MOVB(a, b) }, t.As8(), 1},
	} {
		skip := l.next("tail")

		TESTQ(imm32(w.bit), length)
		jcc(JZ, skip, "the length of the output is public")
		w.mov(at(src, 0), w.reg)
		w.mov(w.reg, at(d, 0))
		ADDQ(imm(w.size), src)
		ADDQ(imm(w.size), d)
		Label(skip)
	}
}

// laneCtr returns the counter block of a lane: iv with tw added to its last
// word (aes.h counter_block, leaves.h:310-316). tw is a 32-bit register or a
// memory operand.
func laneCtr(iv VecVirtual, tw Op) VecVirtual {
	t := XMM()
	VPXOR(t, t, t)
	VPINSRD(Imm(3), tw, t, t)
	VPADDD(iv, t, t)

	return t
}

// aesKernel is the state that the emitters of one AES kernel share.
type aesKernel struct {
	lambda, rounds int
	data           aesData
	labels         *labelGen
	scr            GPVirtual
	iv             VecVirtual
}

// newAESKernel starts the function of the kernel with the given name and
// loads the parameters that every AES kernel has.
func newAESKernel(kind string, lambda int, data aesData) *aesKernel {
	name := fmt.Sprintf("%s%dAESNI", kind, lambda)
	Implement(name)
	Attributes(NOSPLIT)

	return &aesKernel{
		lambda: lambda, rounds: roundsOf(lambda), data: data, labels: newLabels(name),
		scr: loadGP(Param("scratch").Base()), iv: load(at(loadGP(Param("iv")), 0)),
	}
}

// schedule writes the round keys of the group of 4 keys at kp to the group's
// place in scratch.
func (k *aesKernel) schedule(kp [4]GPVirtual, group int) {
	ks := &ksGen{
		lambda: k.lambda, rounds: k.rounds, scr: k.scr, rkBase: rkOff + group*rkGroup, data: k.data,
		rot: nil, plain: nil,
	}
	ks.expand(kp)
}

// rk is the round key r of lane q of the first group.
func (k *aesKernel) rk(q, r int) Mem { return rkMem(k.scr, rkOff, r, q) }

// genAES emits the AES kernels.
func genAES() {
	data := newAESData()

	for _, lambda := range []int{128, 192, 256} {
		genPRGMany(lambda, data)
		genExpandLevel(lambda, data)
		genVoleRows(lambda, data)
	}
}

// genPRGMany emits prgMany<lambda>AESNI: prg_many (leaves.h:279-333).
func genPRGMany(lambda int, data aesData) {
	k := newAESKernel("prgMany", lambda, data)

	keys := loadGP(Param("keys").Base())
	tweaks := loadGP(Param("tweaks").Base())
	out := loadGP(Param("out").Base())
	first := GP64()
	XORQ(first, first)

	group := k.labels.next("group")
	Label(group)

	rest := GP64()
	MOVQ(addrOf(Param("tweaks").Len()), rest)
	SUBQ(first, rest)
	DECQ(rest)

	kp := lanePtrs(keys, addrOf(Param("keyStride")), rest)
	tp := lanePtrs(tweaks, imm32(4), rest)

	k.schedule(kp, 0)

	var ctr [4]VecVirtual
	for q := range ctr {
		ctr[q] = laneCtr(k.iv, at(tp[q], 0))
	}

	k.prgBlocks(ctr, lanePtrs(out, addrOf(Param("outStride")), rest))

	ADDQ(Imm(4), first)
	advance4(keys, addrOf(Param("keyStride")))
	ADDQ(Imm(16), tweaks)
	advance4(out, addrOf(Param("outStride")))

	CMPQ(first, addrOf(Param("tweaks").Len()))
	jcc(JB, group, "the number of keys is public")

	RET()
}

// prgBlocks encrypts the counter blocks of a group, 2 blocks of 4 lanes at a
// time, and stores them at the lanes' outputs op.
func (k *aesKernel) prgBlocks(ctr [4]VecVirtual, op [4]GPVirtual) {
	off := GP64()
	XORQ(off, off)

	blocks := k.labels.next("blocks")
	slow := k.labels.next("slow")
	done := k.labels.next("done")

	Label(blocks)

	var states [8]VecVirtual

	for b := range 2 {
		for q := range 4 {
			states[4*b+q] = k.start(ctr[q], b, q)
		}
	}

	encrypt(states[:], k.rounds, func(i, r int) Mem { return k.rk(i%4, r) })

	end := GP64()
	LEAQ(at(off, 32), end)
	CMPQ(end, addrOf(Param("outLen")))
	jcc(JA, slow, "the output length is public")

	for b := range 2 {
		for q := range 4 {
			VMOVDQU(states[4*b+q], atIdx(op[q], off, 16*b))
		}
	}

	for q := range ctr {
		VPADDD(k.data.incAt(2), ctr[q], ctr[q])
	}

	MOVQ(end, off)
	CMPQ(off, addrOf(Param("outLen")))
	jcc(JB, blocks, "the output length is public")
	JMP(LabelRef(done))

	// The last pair of blocks is short: it has one or two blocks, and the
	// last one may be partial. Stage them in scratch and copy the bytes.
	Label(slow)

	for i, s := range states {
		VMOVDQU(s, at(k.scr, stageOff+16*i))
	}

	remain := GP64()
	MOVQ(addrOf(Param("outLen")), remain)
	SUBQ(off, remain)

	for q := range 4 {
		dst := GP64()
		LEAQ(atIdx(op[q], off, 0), dst)
		k.partialBlocks(dst, remain, stageOff+16*q, stageOff+16*(4+q))
	}

	Label(done)
}

// start returns the state of block b after the counter block ctr and the
// first round key of lane q.
func (k *aesKernel) start(ctr VecVirtual, b, q int) VecVirtual {
	s := XMM()
	VPADDD(k.data.incAt(b), ctr, s)
	VPXOR(k.rk(q, 0), s, s)

	return s
}

// advance4 advances ptr by 4*step, the width of a group of lanes.
func advance4(ptr GPVirtual, step Op) {
	t := GP64()
	MOVQ(step, t)
	SHLQ(Imm(2), t)
	ADDQ(t, ptr)
}

// partialBlocks stores the one or two blocks of the staged output that
// remain: remain bytes, from 1 to 31, at dst. Block 0 is staged at disp0 and
// block 1 at disp1.
func (k *aesKernel) partialBlocks(dst, remain GPVirtual, disp0, disp1 int) {
	short := k.labels.next("short")
	fin := k.labels.next("fin")

	CMPQ(remain, Imm(16))
	jcc(JB, short, "the output length is public")

	v := XMM()
	VMOVDQU(at(k.scr, disp0), v)
	VMOVDQU(v, at(dst, 0))
	CMPQ(remain, Imm(16))
	jcc(JE, fin, "the output length is public")

	n := GP64()
	MOVQ(remain, n)
	SUBQ(Imm(16), n)

	d := GP64()
	LEAQ(at(dst, 16), d)
	tailCopy(k.labels, k.scr, d, n, disp1)
	JMP(LabelRef(fin))

	Label(short)
	tailCopy(k.labels, k.scr, dst, remain, disp0)
	Label(fin)
}

// genExpandLevel emits expandLevel<lambda>AESNI: expand_level and expand_batch
// (tree.h:57-100). It runs from the last batch of 4 nodes down to the first,
// and a batch that goes past the last node repeats it.
func genExpandLevel(lambda int, data aesData) {
	k := newAESKernel("expandLevel", lambda, data)
	lb := lambda / 8
	nodes := loadGP(Param("nodes").Base())
	count := loadGP(Param("count"))
	first := loadGP32(Param("first"))

	// base is the first node of the batch: the last multiple of 4 below count.
	base := GP64()
	LEAQ(at(count, -1), base)
	ANDQ(I32(-4), base)

	batch := k.labels.next("batch")
	Label(batch)

	rest := GP64()
	MOVQ(count, rest)
	SUBQ(base, rest)
	DECQ(rest)

	parents := GP64()
	IMUL3Q(imm32(lb), base, parents)
	ADDQ(nodes, parents)

	pp := lanePtrs(parents, imm32(lb), rest)
	cbase := GP64()
	IMUL3Q(imm32(2*lb), base, cbase)
	ADDQ(nodes, cbase)
	cp := lanePtrs(cbase, imm32(2*lb), rest)

	k.schedule(pp, 0)
	k.expandBlocks(laneTweaks(first, base, rest), cp)

	SUBQ(Imm(4), base)
	jcc(JGE, batch, "the node count is public")

	RET()
}

// laneTweaks returns the tweak of each lane of a batch: the index of its
// node, which repeats the last node's for a lane past it.
func laneTweaks(first, base, rest GPVirtual) [4]GPVirtual {
	var tw [4]GPVirtual
	for q := range tw {
		tw[q] = GP32()
	}

	MOVL(first, tw[0])
	ADDL(base.As32(), tw[0])

	for q := 1; q < 4; q++ {
		t := GP32()

		MOVL(tw[q-1], tw[q])
		LEAL(at(tw[q], 1), t)
		CMPQ(rest, imm(q))
		CMOVLGE(t, tw[q])
	}

	return tw
}

// expandBlocks encrypts the counter blocks of the lanes' tweaks, 2 blocks of
// 4 lanes at a time, and stores the children of each lane at cp[q].
func (k *aesKernel) expandBlocks(tw [4]GPVirtual, cp [4]GPVirtual) {
	nblocks := 2 * k.lambda / 8 / 16

	var ctr [4]VecVirtual
	for q := range ctr {
		ctr[q] = laneCtr(k.iv, tw[q])
	}

	for chunk := 0; 2*chunk < nblocks; chunk++ {
		n := min(2, nblocks-2*chunk)
		states := make([]VecVirtual, 0, 8)

		for b := range n {
			for q := range 4 {
				states = append(states, k.start(ctr[q], 2*chunk+b, q))
			}
		}

		encrypt(states, k.rounds, func(i, r int) Mem { return k.rk(i%4, r) })

		for b := range n {
			for q := range 4 {
				VMOVDQU(states[4*b+q], at(cp[q], 16*(2*chunk+b)))
			}
		}
	}
}

// foldGroup folds the 4 blocks x of a group of 4 seeds as fold_group does
// (one_lane.h:31-41, with rows grouped as the generic kernel does): p0 is
// the sum of the rows with bit 0 of the index set, p1 of those with bit 1, and
// t of all 4.
type fold struct{ p0, p1, t VecVirtual }

func foldGroup(x []VecVirtual) fold {
	f := fold{p0: XMM(), p1: XMM(), t: XMM()}
	VPXOR(x[3], x[1], f.p0)
	VPXOR(x[3], x[2], f.p1)
	VPXOR(x[1], x[0], f.t)
	VPXOR(f.p1, f.t, f.t)

	return f
}

// genVoleRows emits voleRows<lambda>AESNI: leaf_vole with the 4-row
// accumulators of aes.VoleRows (leaves.h:224-259). The 16 seeds are 4 groups,
// each with its own round keys in scratch. A pass encrypts 2 groups, 8 blocks
// at a time.
func genVoleRows(lambda int, data aesData) {
	k := newAESKernel("voleRows", lambda, data)

	seed := loadGP(Param("seeds").Base())
	stride := GP64()
	MOVQ(addrOf(Param("seedStride")), stride)

	for g := range 4 {
		var kp [4]GPVirtual
		for q := range kp {
			kp[q] = GP64()
			MOVQ(seed, kp[q])
			ADDQ(stride, seed)
		}

		k.schedule(kp, g)
	}

	ctr := laneCtr(k.iv, loadGP32(Param("tweak")))
	total := loadGP(Param("total").Base())
	acc := [4]GPVirtual{GP64(), GP64(), GP64(), GP64()}
	MOVQ(loadGP(Param("acc").Base()), acc[0])

	rowStride := GP64()
	MOVQ(addrOf(Param("stride")), rowStride)

	for r := 1; r < 4; r++ {
		MOVQ(acc[r-1], acc[r])
		ADDQ(rowStride, acc[r])
	}

	off := GP64()
	end := GP64()

	XORQ(off, off)
	MOVQ(addrOf(Param("nb")), end)
	SHLQ(Imm(4), end)

	loop := k.labels.next("block")
	Label(loop)

	k.voleBlock(ctr, acc, total, off)

	VPADDD(k.data.incAt(1), ctr, ctr)
	ADDQ(Imm(16), off)
	CMPQ(off, end)
	jcc(JB, loop, "the block count is public")

	RET()
}

// voleBlock folds block off/16 of the 16 seeds into the accumulators and the
// total. The first pass encrypts the groups 0 and 1 and parks what it
// folded in scratch, and the second the groups 2 and 3. acc0 collects the
// rows whose index has bit 0 set, acc1 bit 1, acc2 bit 2 and acc3 bit 3.
func (k *aesKernel) voleBlock(ctr VecVirtual, acc [4]GPVirtual, total, off GPVirtual) {
	spill := func(i int) Mem { return at(k.scr, stageOff+16*i) }

	a := k.volePass(ctr, 0)
	VPXOR(a[1].p0, a[0].p0, a[0].p0)
	VPXOR(a[1].p1, a[0].p1, a[0].p1)
	VPXOR(a[1].t, a[0].t, a[0].t)
	VMOVDQU(a[0].p0, spill(0))
	VMOVDQU(a[0].p1, spill(1))
	VMOVDQU(a[1].t, spill(2))
	VMOVDQU(a[0].t, spill(3))

	b := k.volePass(ctr, 2)

	rowAdd := func(row int, v ...Op) {
		x := load(atIdx(acc[row], off, 0))
		for _, o := range v {
			VPXOR(o, x, x)
		}

		VMOVDQU(x, atIdx(acc[row], off, 0))
	}

	rowAdd(0, spill(0), b[0].p0, b[1].p0)
	rowAdd(1, spill(1), b[0].p1, b[1].p1)
	rowAdd(2, spill(2), b[1].t)
	rowAdd(3, b[0].t, b[1].t)

	sum := load(spill(3))
	VPXOR(b[0].t, sum, sum)
	VPXOR(b[1].t, sum, sum)
	VMOVDQU(sum, atIdx(total, off, 0))
}

// volePass encrypts the block of ctr for the groups g0 and g0+1 and folds
// each group.
func (k *aesKernel) volePass(ctr VecVirtual, g0 int) [2]fold {
	states := make([]VecVirtual, 0, 8)

	for g := g0; g < g0+2; g++ {
		for q := range 4 {
			s := XMM()
			VPXOR(rkMem(k.scr, rkOff+g*rkGroup, 0, q), ctr, s)
			states = append(states, s)
		}
	}

	encrypt(states, k.rounds, func(i, r int) Mem { return rkMem(k.scr, rkOff+(g0+i/4)*rkGroup, r, i%4) })

	return [2]fold{foldGroup(states[0:4]), foldGroup(states[4:8])}
}
