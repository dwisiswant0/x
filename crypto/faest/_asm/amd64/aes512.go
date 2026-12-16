//nolint:depguard,ireturn,mnd,revive,varnamelen // avo registers are interfaces, and the names and numbers are the C's
package main

import (
	"fmt"

	. "github.com/mmcloughlin/avo/build"
	. "github.com/mmcloughlin/avo/operand"
	. "github.com/mmcloughlin/avo/reg"
)

// The avx512 AES kernels port fast/aes.h, fast/leaves.h and fast/tree.h with
// 4 lanes per vector (LANES=4, BATCH=16). Every round key is a vector of 4
// 128-bit lanes: the 16 keys of a batch are 4 groups of 4 keys, and lane l of
// group g holds key 4g+l. The key schedule runs on all 16 keys at once,
// transposed so that dword p of lane l of a vector holds one word of key 4p+l
// (ks_init and ks_round_key, with the vectors 4 times wider). It goes to
// scratch round by round and the encryption then reads the round keys from
// there: the generator has no way to spill registers, and the scratch is where
// the secrets of a signing run belong anyway.
//
// A chunk encrypts up to 4 counter blocks of each of the 4 groups: 16 vectors,
// which the lane transpose turns into one 64-byte run of the 4 blocks per key.

// a512Pkg is the package of the avx512 AES unit.
const a512Pkg = "aes"

// The layout of the scratch that the avx512 AES kernels use. scratchAES512 is
// the number of bytes. The Go side (aes.ScratchAVX512) must say the same; the
// test in public_test.go checks that it does.
const (
	a512ZOff   = 0                         // the z chain of the key schedule: 24 vectors
	a512WOff   = 24 * 64                   // the 56 words of the 192-bit schedule
	a512RKOff  = a512WOff + 56*64          // 15 round keys of 4 group vectors
	a512RKSize = 4 * 64                    // the bytes of one round of round keys
	a512PtrOff = a512RKOff + 15*a512RKSize // the 16 output pointers of a batch

	scratchAES512 = a512PtrOff + 16*8 // 9088

	a512Keys = 16 // the keys of a batch
)

// a512Data holds the constants of the avx512 AES kernels.
type a512Data struct {
	shufRot   Mem // sub_words' byte shuffle with RotWord (aes.h:12-13), 16 bytes
	shufPlain Mem // the same without it, 16 bytes
	rcon      Mem // aes_rcon[i] at 4 bytes each, for a broadcast
	inc       Mem // (k,0,0,0) in each lane for k = 0..4, at 64 bytes each
	iota      Mem // for group g, dword 4l+3 of lane l is 4g+l, at 64 bytes each
	lane3     Mem // dword 3 of every lane set, the rest clear
}

func (d a512Data) rconAt(i int) Mem { return d.rcon.Offset(4 * i) }
func (d a512Data) incAt(k int) Mem  { return d.inc.Offset(64 * k) }
func (d a512Data) iotaAt(g int) Mem { return d.iota.Offset(64 * g) }

func newA512Data() a512Data {
	return a512Data{
		shufRot:   a512Bytes("aes512ShufRot", []byte{1, 14, 11, 4, 5, 2, 15, 8, 9, 6, 3, 12, 13, 10, 7, 0}),
		shufPlain: a512Bytes("aes512ShufPlain", []byte{0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3}),
		rcon:      a512Dwords("aes512Rcon", []uint32{0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36}),
		inc: a512Dwords("aes512Inc", a512Vectors(5, func(k, _, w uint32) uint32 {
			return k * (1 - min(w, 1))
		})),
		iota: a512Dwords("aes512Iota", a512Vectors(4, func(g, l, w uint32) uint32 {
			return (4*g + l) * (w / 3)
		})),
		lane3: a512Dwords("aes512Lane3", a512Vectors(1, func(_, _, w uint32) uint32 {
			return (w / 3) * 0xffffffff
		})),
	}
}

// a512Bytes defines the read-only symbol name that holds b.
func a512Bytes(name string, b []byte) Mem {
	m := GLOBL(name, RODATA|NOPTR)

	for i, v := range b {
		DATA(i, U8(v))
	}

	return m
}

// a512Dwords defines the read-only symbol name that holds the dwords v.
func a512Dwords(name string, v []uint32) Mem {
	m := GLOBL(name, RODATA|NOPTR)

	for i, x := range v {
		DATA(4*i, U32(x))
	}

	return m
}

// a512Vectors returns n vectors of 4 lanes of 4 dwords, where dword w of lane
// l of vector i is f(i, l, w).
func a512Vectors(n uint32, f func(i, l, w uint32) uint32) []uint32 {
	out := make([]uint32, 0, 16*n)

	for i := range n {
		for l := range uint32(4) {
			for w := range uint32(4) {
				out = append(out, f(i, l, w))
			}
		}
	}

	return out
}

// a512Load returns the vector that holds m.
func a512Load(m Op) VecVirtual {
	v := ZMM()
	VMOVDQU64(m, v)

	return v
}

// a512Xor returns the XOR of the vectors, and leaves them alone. At most one
// operand of a three-way XOR can be in memory, so it loads the other.
func a512Xor(first VecVirtual, rest ...Op) VecVirtual {
	v := ZMM()
	VMOVDQA64(first, v)

	for ; len(rest) >= 2; rest = rest[2:] {
		a, b := rest[0], rest[1]

		_, aMem := a.(Mem)
		_, bMem := b.(Mem)

		switch {
		case aMem && bMem:
			b = a512Load(b)
		case bMem:
			a, b = b, a
		}

		VPTERNLOGQ(Imm(0x96), a, b, v)
	}

	if len(rest) == 1 {
		VPXORQ(rest[0], v, v)
	}

	return v
}

// a512Transpose4x32 is aes.h:1-12 on the 4 lanes of the vectors: it transposes
// the 4x4 dwords of each lane.
func a512Transpose4x32(a, b, c, d VecVirtual) (VecVirtual, VecVirtual, VecVirtual, VecVirtual) {
	t0, t1, t2, t3 := ZMM(), ZMM(), ZMM(), ZMM()
	VPUNPCKLDQ(b, a, t0)
	VPUNPCKHDQ(b, a, t1)
	VPUNPCKLDQ(d, c, t2)
	VPUNPCKHDQ(d, c, t3)

	ra, rb, rc, rd := ZMM(), ZMM(), ZMM(), ZMM()
	VPUNPCKLQDQ(t2, t0, ra)
	VPUNPCKHQDQ(t2, t0, rb)
	VPUNPCKLQDQ(t3, t1, rc)
	VPUNPCKHQDQ(t3, t1, rd)

	return ra, rb, rc, rd
}

// a512TransposeLanes is transpose_lanes (src/faest/avx512.c:96): it transposes the
// 4x4 lanes of the 4 vectors, so that lane l of output g is lane g of input l.
func a512TransposeLanes(r [4]VecVirtual) [4]VecVirtual {
	var t, o [4]VecVirtual
	for i := range t {
		t[i], o[i] = ZMM(), ZMM()
	}

	VSHUFI64X2(Imm(0x44), r[1], r[0], t[0])
	VSHUFI64X2(Imm(0xee), r[1], r[0], t[1])
	VSHUFI64X2(Imm(0x44), r[3], r[2], t[2])
	VSHUFI64X2(Imm(0xee), r[3], r[2], t[3])
	VSHUFI64X2(Imm(0x88), t[2], t[0], o[0])
	VSHUFI64X2(Imm(0xdd), t[2], t[0], o[1])
	VSHUFI64X2(Imm(0x88), t[3], t[1], o[2])
	VSHUFI64X2(Imm(0xdd), t[3], t[1], o[3])

	return o
}

// a512Mask returns the opmask whose low n bits are set, for 0 <= n <= 64. n is
// a public count.
func a512Mask(n GPVirtual, why string) OpmaskVirtual {
	ones := GP64()
	MOVQ(I32(-1), ones)
	BZHIQ(n, ones, ones)

	k := K()

	Comment("public: " + why)
	KMOVQ(ones, k)

	return k
}

// a512Kernel is the state that the emitters of one avx512 AES kernel share.
type a512Kernel struct {
	lambda, rounds int
	data           a512Data
	labels         *labelGen
	scr            GPVirtual
	iv             VecVirtual // the IV in every lane
	rot, plain     VecVirtual // the shuffle masks of sub_words
	zTop           int        // the index of the newest z stored
	zHot           VecVirtual // its register, nil before the first store
}

// newA512Kernel starts the function of the kernel with the given name and
// loads the parameters that every avx512 AES kernel has.
func newA512Kernel(kind string, lambda int, data a512Data) *a512Kernel {
	name := fmt.Sprintf("%s%dAVX512", kind, lambda)
	Implement(name)
	Attributes(NOSPLIT)

	k := &a512Kernel{
		lambda: lambda, rounds: roundsOf(lambda), data: data, labels: newLabels(name),
		scr: loadGP(Param("scratch").Base()), iv: ZMM(), rot: nil, plain: nil, zTop: 0, zHot: nil,
	}

	VBROADCASTI32X4(at(loadGP(Param("iv")), 0), k.iv)

	return k
}

func (k *a512Kernel) z(i int) Mem { return at(k.scr, a512ZOff+64*(ksChain0+i)) }
func (k *a512Kernel) w(i int) Mem { return at(k.scr, a512WOff+64*i) }

// rk is the round key r of group g.
func (k *a512Kernel) rk(r, g int) Mem { return at(k.scr, a512RKOff+a512RKSize*r+64*g) }

// ptrSlot is the scratch slot that holds the output pointer of key i.
func (k *a512Kernel) ptrSlot(i int) Mem { return at(k.scr, a512PtrOff+8*i) }

// subWords is sub_words (aes.h:14-20): the S-box of every byte of t through
// AESENCLAST, after a shuffle that cancels ShiftRows, then XOR key.
func (k *a512Kernel) subWords(t VecVirtual, rot bool, key VecVirtual) VecVirtual {
	mask := k.plain
	if rot {
		mask = k.rot
	}

	s := ZMM()
	VPSHUFB(mask, t, s)
	VAESENCLAST(key, s, s)

	return s
}

// withRcon XORs the round constant i into the fresh vector v, which it returns.
func (k *a512Kernel) withRcon(v VecVirtual, i int) VecVirtual {
	VPXORD_BCST(k.data.rconAt(i), v, v)

	return v
}

// storeRK writes round key r of the 16 keys after transposing a, b, c, d,
// which hold its words.
func (k *a512Kernel) storeRK(r int, a, b, c, d VecVirtual) {
	a, b, c, d = a512Transpose4x32(a, b, c, d)

	for g, v := range []VecVirtual{a, b, c, d} {
		VMOVDQU64(v, k.rk(r, g))
	}
}

// expand writes the round keys of the 16 keys to scratch. next(i) returns the
// register that holds the address of key i, which it may change when called
// again. It is ks_init and ks_round_key (aes.h:22-135).
func (k *a512Kernel) expand(next func(i int) GPVirtual) {
	k.rot, k.plain = ZMM(), ZMM()
	VBROADCASTI32X4(k.data.shufRot, k.rot)
	VBROADCASTI32X4(k.data.shufPlain, k.plain)

	klo, khi := k.loadKeys(next)

	for g := range 4 {
		VMOVDQU64(klo[g], k.rk(0, g))

		if k.lambda == 256 {
			VMOVDQU64(khi[g], k.rk(1, g))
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

// loadKeys loads key 4g+l into lane l of klo[g], and for lambda above 128 the
// bytes of the key after the first 16 into lane l of khi[g].
func (k *a512Kernel) loadKeys(next func(i int) GPVirtual) ([4]VecVirtual, [4]VecVirtual) {
	var klo, khi [4]VecVirtual

	for g := range 4 {
		klo[g], khi[g] = ZMM(), ZMM()
	}

	for i := range a512Keys {
		g, l := i/4, i%4
		p := next(i)

		a512Lane(klo[g], l, at(p, 0), 16)

		switch k.lambda {
		case 192:
			a512Lane(khi[g], l, at(p, 16), 8)
		case 256:
			a512Lane(khi[g], l, at(p, 16), 16)
		}
	}

	return klo, khi
}

// a512Lane loads the n bytes at m, where n is 8 or 16, into lane l of v. Lane
// 0 clears the rest of v, so the loads of a vector go in order.
func a512Lane(v VecVirtual, l int, m Mem, n int) {
	switch {
	case l == 0 && n == 8:
		VMOVQ(m, v.AsX())
	case l == 0:
		VMOVDQU64(m, v.AsX())
	case n == 8:
		t := ZMM()
		VMOVQ(m, t.AsX())
		VINSERTI32X4(imm(l), t.AsX(), v, v)
	default:
		VINSERTI32X4(imm(l), m, v, v)
	}
}

// initZ is ks_init (aes.h:22-61): it transposes the key words and sets the
// first values of the z chain, and for 192 bits also the first words.
func (k *a512Kernel) initZ(klo, khi [4]VecVirtual) {
	a, b, c, d := a512Transpose4x32(klo[0], klo[1], klo[2], klo[3])

	switch k.lambda {
	case 128:
		k.storeZ(0, d)
		k.storeZ(-1, a512Xor(c, d))
		k.storeZ(-2, a512Xor(b, d))
		k.storeZ(-3, a512Xor(a, b, c, d))
	case 256:
		e, f, g, h := a512Transpose4x32(khi[0], khi[1], khi[2], khi[3])

		k.storeZ(0, d)
		k.storeZ(-2, a512Xor(c, d))
		k.storeZ(-4, a512Xor(b, d))
		k.storeZ(-6, a512Xor(a, b, c, d))
		k.storeZ(1, h)
		k.storeZ(-1, a512Xor(g, h))
		k.storeZ(-3, a512Xor(f, h))
		k.storeZ(-5, a512Xor(e, f, g, h))
	default:
		e, f, _, _ := a512Transpose4x32(khi[0], khi[1], khi[2], khi[3])

		for i, v := range []VecVirtual{a, b, c, d, e, f} {
			VMOVDQU64(v, k.w(i))
		}

		k.storeZ(0, f)
		k.storeZ(-1, a512Xor(e, f))
		k.storeZ(-2, a512Xor(d, f))
		k.storeZ(-3, a512Xor(c, d, e, f))
		k.storeZ(-4, a512Xor(b, f))
		k.storeZ(-5, a512Xor(a, b, e, f))
	}
}

// storeZ stores z(i) to scratch. It also keeps the register of the newest
// element, which the next round reads: the z chain is the critical path of the
// key schedule, and a reload would wait for the store to forward.
func (k *a512Kernel) storeZ(i int, v VecVirtual) {
	VMOVDQU64(v, k.z(i))

	if k.zHot == nil || i > k.zTop {
		k.zTop, k.zHot = i, v
	}
}

// zOp returns the operand that holds z(i): the register of the newest element,
// or its place in scratch.
func (k *a512Kernel) zOp(i int) Op {
	if k.zHot != nil && i == k.zTop {
		return k.zHot
	}

	return k.z(i)
}

// zVec returns a vector that holds z(i), which the caller must not change.
func (k *a512Kernel) zVec(i int) VecVirtual {
	if k.zHot != nil && i == k.zTop {
		return k.zHot
	}

	return a512Load(k.z(i))
}

// roundKey is ks_round_key for r >= 1 (aes.h:87-135).
func (k *a512Kernel) roundKey(r int) {
	var a, b, c, d VecVirtual

	switch k.lambda {
	case 128:
		z := k.subWords(k.zVec(r-1), true, k.withRcon(a512Load(k.z(r-4)), r-1))
		k.storeZ(r, z)
		a = a512Xor(z, k.zOp(r-1), k.zOp(r-2), k.zOp(r-3))
		b = a512Xor(z, k.zOp(r-2))
		c = a512Xor(z, k.zOp(r-1))
		d = z
	case 256:
		var z VecVirtual
		if r%2 == 0 {
			z = k.subWords(k.zVec(r-1), true, k.withRcon(a512Load(k.z(r-8)), r/2-1))
		} else {
			z = k.subWords(k.zVec(r-1), false, a512Load(k.z(r-8)))
		}

		k.storeZ(r, z)
		c = a512Xor(z, k.zOp(r-2))
		a = a512Xor(c, k.zOp(r-4), k.zOp(r-6))
		b = a512Xor(z, k.zOp(r-4))
		d = z
	default:
		for n := (4*r-1)/6 + 1; n <= (4*r+3)/6; n++ {
			k.group192(n)
		}

		a, b, c, d = a512Load(k.w(4*r)), a512Load(k.w(4*r+1)), a512Load(k.w(4*r+2)), a512Load(k.w(4*r+3))
	}

	k.storeRK(r, a, b, c, d)
}

// group192 is ks192_group (aes.h:77-95).
func (k *a512Kernel) group192(n int) {
	y := k.subWords(k.zVec(n-1), true,
		k.withRcon(a512Xor(a512Load(k.z(n-2)), k.zOp(n-4), k.zOp(n-6)), n-1))
	y1 := a512Xor(y, k.zOp(n-1))

	k.storeZ(n, y)
	VMOVDQU64(y, k.w(6*n+5))
	VMOVDQU64(y1, k.w(6*n+4))
	VMOVDQU64(a512Xor(y, k.zOp(n-2)), k.w(6*n+3))
	VMOVDQU64(a512Xor(y1, k.zOp(n-2), k.zOp(n-3)), k.w(6*n+2))
	VMOVDQU64(a512Xor(y, k.zOp(n-4)), k.w(6*n+1))
	VMOVDQU64(a512Xor(y1, k.zOp(n-4), k.zOp(n-5)), k.w(6*n))
}

// start returns the states of the counter blocks 0..n-1 after ctr, indexed by
// block and group, with the first round key XORed in. ctr[g] is the counter
// block of group g, and it is the IV in every lane plus the tweak of the lane.
func (k *a512Kernel) start(ctr [4]VecVirtual, n int) [][4]VecVirtual {
	states := make([][4]VecVirtual, n)

	for g := range 4 {
		rk0 := a512Load(k.rk(0, g))

		for c := range n {
			s := ZMM()

			if c == 0 {
				VPXORQ(rk0, ctr[g], s)
			} else {
				VPADDD(k.data.incAt(c), ctr[g], s)
				VPXORQ(rk0, s, s)
			}

			states[c][g] = s
		}
	}

	return states
}

// encrypt runs the rounds after the first on the states.
func (k *a512Kernel) encrypt(states [][4]VecVirtual) {
	for r := 1; r <= k.rounds; r++ {
		for g := range 4 {
			rk := a512Load(k.rk(r, g))

			for c := range states {
				if r < k.rounds {
					VAESENC(rk, states[c][g], states[c][g])
				} else {
					VAESENCLAST(rk, states[c][g], states[c][g])
				}
			}
		}
	}
}

// a512KeyRuns returns, for each key 4g+l, its blocks 0..3 in one vector: the
// states of the 4 counter blocks of group g, with the lanes and the blocks
// transposed. A chunk of fewer blocks repeats its first, and the caller
// doesn't store the rest.
func a512KeyRuns(states [][4]VecVirtual) [4][4]VecVirtual {
	var runs [4][4]VecVirtual

	for g := range 4 {
		var rows [4]VecVirtual

		for c := range rows {
			rows[c] = states[min(c, len(states)-1)][g]
		}

		runs[g] = a512TransposeLanes(rows)
	}

	return runs
}

// a512ClampedPtrs returns the function next(i) of expand for the items at base +
// i*step, where i = 0..rest are valid and the others repeat the last valid
// item. rest is the number of the valid items after the first, and it is
// public. A lane that repeats the last valid item computes the same result,
// so its stores only write what the real lane wrote.
func a512ClampedPtrs(base GPVirtual, step Op, rest GPVirtual) func(i int) GPVirtual {
	cur, stride := GP64(), GP64()
	MOVQ(base, cur)
	MOVQ(step, stride)

	return func(i int) GPVirtual {
		if i > 0 {
			t := GP64()
			LEAQ(atIdx(cur, stride, 0), t)
			CMPQ(rest, imm(i))
			CMOVQGE(t, cur)
		}

		return cur
	}
}

// a512PlainPtrs is a512ClampedPtrs with every item valid.
func a512PlainPtrs(base GPVirtual, step Op) func(i int) GPVirtual {
	cur, stride := GP64(), GP64()
	MOVQ(base, cur)
	MOVQ(step, stride)

	return func(i int) GPVirtual {
		if i > 0 {
			ADDQ(stride, cur)
		}

		return cur
	}
}

// saveOut stores the output address of each of the 16 keys of a batch to
// scratch, and the stores of the chunks read them from there.
func (k *a512Kernel) saveOut(next func(i int) GPVirtual) {
	for i := range a512Keys {
		MOVQ(next(i), k.ptrSlot(i))
	}
}

// ctrs returns the counter block of each group: the IV with the tweak of the
// lane added to its last word. tw returns the vector of tweaks of group g,
// with the tweak of lane l in dword 4l+3.
func (k *a512Kernel) ctrs(tw func(g int) VecVirtual) [4]VecVirtual {
	var ctr [4]VecVirtual

	for g := range ctr {
		t := tw(g)
		VPANDD(k.data.lane3, t, t)

		ctr[g] = ZMM()
		VPADDD(k.iv, t, ctr[g])
	}

	return ctr
}

// a512Broadcast returns the vector that holds rest in every dword.
func a512Broadcast(rest GPVirtual) VecVirtual {
	v := ZMM()
	VPBROADCASTD(rest.As32(), v)

	return v
}

// storeRuns stores the 64 bytes of the keys' first blocks at out[i] + off for
// every key, with the opmask kk selecting the bytes if it isn't nil.
func (k *a512Kernel) storeRuns(runs [4][4]VecVirtual, off GPVirtual, kk OpmaskVirtual) {
	for g := range 4 {
		for l := range 4 {
			p := GP64()
			MOVQ(k.ptrSlot(4*g+l), p)

			if kk == nil {
				VMOVDQU64(runs[g][l], atIdx(p, off, 0))
			} else {
				VMOVDQU8(runs[g][l], kk, atIdx(p, off, 0))
			}
		}
	}
}

// storeChildren stores the first 2*lambda/8 bytes of the run of each key, the
// children of its node, at the saved address. It stores exactly that many
// bytes, in 64, 32 and 16 byte parts, because a masked store whose masked-off
// bytes reach an unmapped page costs a microcode assist on every store, which
// the guarded buffers of the tests make a common case.
func (k *a512Kernel) storeChildren(runs [4][4]VecVirtual) {
	for g := range 4 {
		for l := range 4 {
			p := GP64()
			MOVQ(k.ptrSlot(4*g+l), p)

			run := runs[g][l]

			switch k.lambda {
			case 128:
				VMOVDQU64(run.AsY(), at(p, 0))
			case 192:
				VMOVDQU64(run.AsY(), at(p, 0))
				VEXTRACTI32X4(imm(2), run, at(p, 32))
			default:
				VMOVDQU64(run, at(p, 0))
			}
		}
	}
}

// genAES512 emits the avx512 AES kernels.
func genAES512() {
	data := newA512Data()

	for _, lambda := range []int{128, 192, 256} {
		genPRGMany512(lambda, data)
		genExpandLevel512(lambda, data)
		genVoleRows512(lambda, data)
	}
}

// genPRGMany512 emits prgMany<lambda>AVX512: prg_many (leaves.h:279-333). A
// batch is 16 keys, and a chunk 4 blocks of each.
func genPRGMany512(lambda int, data a512Data) {
	k := newA512Kernel("prgMany", lambda, data)

	keys := loadGP(Param("keys").Base())
	tweaks := loadGP(Param("tweaks").Base())
	out := loadGP(Param("out").Base())
	first := GP64()
	XORQ(first, first)

	batch := k.labels.next("batch")
	Label(batch)

	k.prgChunks(k.prgBatch(first, keys, tweaks, out))

	ADDQ(Imm(a512Keys), first)
	a512Advance(keys, addrOf(Param("keyStride")))
	ADDQ(Imm(4*a512Keys), tweaks)
	a512Advance(out, addrOf(Param("outStride")))

	CMPQ(first, addrOf(Param("tweaks").Len()))
	jcc(JB, batch, "the number of keys is public")

	VZEROUPPER()
	RET()
}

// prgBatch runs the key schedule of the batch of keys that starts at first,
// saves the output addresses, and returns the counter blocks of the groups.
func (k *a512Kernel) prgBatch(first, keys, tweaks, out GPVirtual) [4]VecVirtual {
	// rest is the number of valid keys after the first: at most 15.
	rest, limit := GP64(), GP64()

	MOVQ(addrOf(Param("tweaks").Len()), rest)
	SUBQ(first, rest)
	MOVQ(imm32(a512Keys), limit)
	CMPQ(rest, limit)
	CMOVQGT(limit, rest)
	DECQ(rest)

	k.expand(a512ClampedPtrs(keys, addrOf(Param("keyStride")), rest))
	k.saveOut(a512ClampedPtrs(out, addrOf(Param("outStride")), rest))

	// The tweaks of the valid keys, and the last one for the others.
	count := GP64()
	LEAQ(at(rest, 1), count)

	tw16 := ZMM()
	VMOVDQU32_Z(at(tweaks, 0), a512Mask(count, "the number of keys is public"), tw16)

	restB := a512Broadcast(rest)

	return k.ctrs(func(g int) VecVirtual {
		idx, t := ZMM(), ZMM()
		VPMINUD(k.data.iotaAt(g), restB, idx)
		VPERMD(tw16, idx, t)

		return t
	})
}

// prgChunks encrypts the chunks of 4 blocks of the batch and stores them at
// the saved addresses, until outLen bytes are out.
func (k *a512Kernel) prgChunks(ctr [4]VecVirtual) {
	off := GP64()
	XORQ(off, off)

	chunk := k.labels.next("chunk")
	tail := k.labels.next("tail")
	done := k.labels.next("done")

	Label(chunk)

	states := k.start(ctr, 4)
	k.encrypt(states)

	runs := a512KeyRuns(states)

	for g := range ctr {
		VPADDD(k.data.incAt(4), ctr[g], ctr[g])
	}

	end := GP64()
	LEAQ(at(off, 64), end)
	CMPQ(end, addrOf(Param("outLen")))
	jcc(JA, tail, "the output length is public")

	k.storeRuns(runs, off, nil)

	MOVQ(end, off)
	CMPQ(off, addrOf(Param("outLen")))
	jcc(JB, chunk, "the output length is public")
	JMP(LabelRef(done))

	// The last chunk is short: 1 to 63 bytes remain for each key.
	Label(tail)

	remain := GP64()
	MOVQ(addrOf(Param("outLen")), remain)
	SUBQ(off, remain)
	k.storeRuns(runs, off, a512Mask(remain, "the output length is public"))

	Label(done)
}

// a512Advance advances ptr by 16*step, the width of a batch of keys.
func a512Advance(ptr GPVirtual, step Op) {
	t := GP64()
	MOVQ(step, t)
	SHLQ(Imm(4), t)
	ADDQ(t, ptr)
}

// genExpandLevel512 emits expandLevel<lambda>AVX512: expand_level and
// expand_batch (tree.h:57-100). It runs from the last batch of 16 nodes down
// to the first, and a batch that goes past the last node repeats it. All the
// parents of a batch are in the key schedule before any child is stored, so
// the children may overwrite them.
func genExpandLevel512(lambda int, data a512Data) {
	k := newA512Kernel("expandLevel", lambda, data)
	nblocks := 2 * lambda / 8 / 16

	nodes := loadGP(Param("nodes").Base())
	count := loadGP(Param("count"))
	first := loadGP32(Param("first"))

	// base is the first node of the batch: the last multiple of 16 below count.
	base := GP64()
	LEAQ(at(count, -1), base)
	ANDQ(I32(-a512Keys), base)

	batch := k.labels.next("batch")
	Label(batch)

	// rest is the number of nodes of the batch after the first, at most 15.
	rest := GP64()
	MOVQ(count, rest)
	SUBQ(base, rest)
	DECQ(rest)

	states := k.start(k.nodeBatch(nodes, base, rest, first), nblocks)
	k.encrypt(states)

	k.storeChildren(a512KeyRuns(states))

	SUBQ(Imm(a512Keys), base)
	jcc(JGE, batch, "the node count is public")

	VZEROUPPER()
	RET()
}

// nodeBatch runs the key schedule of the 16 nodes that start at node base,
// saves the addresses of their children, and returns the counter blocks of the
// groups. The tweak of a node is its index, first+base+l for lane l, which
// repeats the last node's for a lane past it.
func (k *a512Kernel) nodeBatch(nodes, base, rest, first GPVirtual) [4]VecVirtual {
	lb := k.lambda / 8

	parents := GP64()
	IMUL3Q(imm32(lb), base, parents)
	ADDQ(nodes, parents)

	k.expand(a512ClampedPtrs(parents, imm32(lb), rest))

	children := GP64()
	IMUL3Q(imm32(2*lb), base, children)
	ADDQ(nodes, children)

	k.saveOut(a512ClampedPtrs(children, imm32(2*lb), rest))

	tweak := GP32()
	MOVL(first, tweak)
	ADDL(base.As32(), tweak)

	tweakB := ZMM()
	VPBROADCASTD(tweak, tweakB)

	restB := a512Broadcast(rest)

	return k.ctrs(func(g int) VecVirtual {
		idx, t := ZMM(), ZMM()
		VPMINUD(k.data.iotaAt(g), restB, idx)
		VPADDD(tweakB, idx, t)

		return t
	})
}

// genVoleRows512 emits voleRows<lambda>AVX512: leaf_vole with the 4-row
// accumulators of aes.VoleRows (leaves.h:224-259). The 16 seeds are 4 groups
// of 4 lanes. A chunk encrypts 4 blocks of every seed, and folds them into the
// rows (see fold).
func genVoleRows512(lambda int, data a512Data) {
	k := newA512Kernel("voleRows", lambda, data)

	k.expand(a512PlainPtrs(loadGP(Param("seeds").Base()), addrOf(Param("seedStride"))))

	tw := ZMM()
	VPBROADCASTD(loadGP32(Param("tweak")), tw)
	VPANDD(data.lane3, tw, tw)

	cnt := ZMM()
	VPADDD(k.iv, tw, cnt)

	total := loadGP(Param("total").Base())
	acc := a512AccPtrs()

	off, end := GP64(), GP64()

	XORQ(off, off)
	MOVQ(addrOf(Param("nb")), end)
	SHLQ(Imm(4), end)

	chunk := k.labels.next("chunk")
	tail := k.labels.next("tail")
	done := k.labels.next("done")

	Label(chunk)

	states := k.start([4]VecVirtual{cnt, cnt, cnt, cnt}, 4)
	k.encrypt(states)

	rows := k.fold(states)

	VPADDD(data.incAt(4), cnt, cnt)

	remain := GP64()
	MOVQ(end, remain)
	SUBQ(off, remain)
	CMPQ(remain, Imm(64))
	jcc(JB, tail, "the block count is public")

	rows.update(acc, total, off, nil)

	ADDQ(Imm(64), off)
	CMPQ(off, end)
	jcc(JB, chunk, "the block count is public")
	JMP(LabelRef(done))

	// The last chunk is short: 16 to 48 bytes of each row remain.
	Label(tail)
	rows.update(acc, total, off, a512Mask(remain, "the block count is public"))

	Label(done)

	VZEROUPPER()
	RET()
}

// a512AccPtrs returns the addresses of the 4 rows of the accumulator.
func a512AccPtrs() [4]GPVirtual {
	acc := [4]GPVirtual{GP64(), GP64(), GP64(), GP64()}
	MOVQ(loadGP(Param("acc").Base()), acc[0])

	rowStride := GP64()
	MOVQ(addrOf(Param("stride")), rowStride)

	for r := 1; r < 4; r++ {
		MOVQ(acc[r-1], acc[r])
		ADDQ(rowStride, acc[r])
	}

	return acc
}

// a512Rows are the vectors of a chunk of 4 blocks that voleRows adds to its
// rows: the total, and the rows of bit 0 to bit 3.
type a512Rows struct {
	total VecVirtual
	row   [4]VecVirtual
}

// fold returns the rows of the chunk. Group g holds the seeds 4g..4g+3 in its
// lanes, so row 2 is the groups 1 and 3, row 3 the groups 2 and 3, and the
// total all of them, each with the lanes added; rows 0 and 1 take the lanes 1
// and 3, and 2 and 3, of the total of the groups. The lane sums come from the
// lane transpose of the 4 blocks, which puts lane l of block c in lane c of
// vector l.
func (k *a512Kernel) fold(states [][4]VecVirtual) a512Rows {
	var t, a2, a3 [4]VecVirtual

	for c, s := range states {
		a2[c] = a512Xor(s[1], s[3])
		a3[c] = a512Xor(s[2], s[3])
		t[c] = a512Xor(s[0], a2[c], s[2])
	}

	u, v, w := a512TransposeLanes(t), a512TransposeLanes(a2), a512TransposeLanes(a3)

	var r a512Rows

	r.row[0] = a512Xor(u[1], u[3])
	r.row[1] = a512Xor(u[2], u[3])
	r.total = a512Xor(r.row[0], u[0], u[2])
	r.row[2] = a512Xor(v[0], v[1], v[2], v[3])
	r.row[3] = a512Xor(w[0], w[1], w[2], w[3])

	return r
}

// update XORs the rows into the 4 accumulator rows at acc[r] + off, and stores
// the total at total + off. kk selects the bytes if it isn't nil.
func (r a512Rows) update(acc [4]GPVirtual, total, off GPVirtual, kk OpmaskVirtual) {
	for i, row := range r.row {
		cur := ZMM()
		if kk == nil {
			VMOVDQU64(atIdx(acc[i], off, 0), cur)
		} else {
			VMOVDQU8_Z(atIdx(acc[i], off, 0), kk, cur)
		}

		VPXORQ(row, cur, cur)

		if kk == nil {
			VMOVDQU64(cur, atIdx(acc[i], off, 0))
		} else {
			VMOVDQU8(cur, kk, atIdx(acc[i], off, 0))
		}
	}

	if kk == nil {
		VMOVDQU64(r.total, atIdx(total, off, 0))
	} else {
		VMOVDQU8(r.total, kk, atIdx(total, off, 0))
	}
}
