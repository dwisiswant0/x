//nolint:depguard,mnd,revive,varnamelen // avo registers are interfaces, and the names and numbers are the C's
package main

import (
	"fmt"

	. "github.com/mmcloughlin/avo/build"
	. "github.com/mmcloughlin/avo/operand"
	. "github.com/mmcloughlin/avo/reg"
)

// Scratch layout of the vole hash, in bytes. It overlays the leaf hash's, as
// the two never run together.
const (
	vhZOff    = 0                   // the 5 points, as fv
	vhYOff    = vhZOff + 5*fvSize   // the 5 hashes, as fv
	vhPowOff  = vhYOff + 5*fvSize   // z^1..z^8 of the stream, as fv
	vhKeyOff  = vhPowOff + 8*fvSize // z^1..z^8 of the stream, as fk
	vhTmpOff  = vhKeyOff + 8*fkSize // one fk
	scratchVH = vhTmpOff + fkSize   // the size of the vole hash's scratch
	vhStreams = 5
	vhOut     = 4
	vhAbsorb  = 6
)

// voleKernel is a vole hash function that is being emitted.
type voleKernel struct {
	lambda int
	lb     int
	scr    GPVirtual
	poly   [2]Mem
}

func (v *voleKernel) z(s GPVirtual) Mem { return atIdx(v.scr, s, vhZOff) }
func (v *voleKernel) y(s GPVirtual) Mem { return atIdx(v.scr, s, vhYOff) }
func (v *voleKernel) pow(j int) Mem     { return at(v.scr, vhPowOff+fvSize*(j-1)) }
func (v *voleKernel) key(j int) fk      { return fk{at: at(v.scr, vhKeyOff+fkSize*(j-1))} }

// mul returns a*b reduced.
func (v *voleKernel) mul(a fv, b fk) fv { return mulFv(v.lambda, a, b, v.poly[0], v.poly[1]) }

// genVoleHash emits voleHash<Bits|Rows><lambda>PCLMUL, the Horner evaluation of
// vole_hash_impl (universal.h:68-228), one polynomial at a time.
func genVoleHash(lambda int, fromBits bool, polys [2]Mem) {
	kind := "Rows"
	if fromBits {
		kind = "Bits"
	}

	name := fmt.Sprintf("voleHash%s%dPCLMUL", kind, lambda)
	Implement(name)
	Attributes(NOSPLIT)

	k := &voleKernel{lambda: lambda, lb: lambda / 8, scr: loadGP(Param("scratch").Base()), poly: polys}
	chall1 := loadGP(Param("chall1").Base())
	data := loadGP(Param("data").Base())
	ell := loadGP(Param("ell"))
	masks := loadGP(Param("masks"))
	out := loadGP(Param("out").Base())
	labels := newLabels(name)

	k.storePoints(chall1)

	blocks, rem := GP64(), GP64()
	MOVQ(ell, blocks)
	SHRQ(Imm(3), blocks)
	MOVQ(ell, rem)
	ANDQ(imm32(7), rem)

	s := GP64()
	XORQ(s, s)

	stream := labels.next("stream")
	Label(stream)

	k.prepareStream(loadFv(lambda, k.z(s)))

	y := k.walk(data, blocks, rem, fromBits, labels)

	// The first 6 masks.
	for j := range vhAbsorb {
		assignFv(k.lambda, y, k.step(y, loadExact(lambda, at(masks, 32*j))))
	}

	storeFv(lambda, y, k.y(s).Offset(0))

	ADDQ(imm32(fvSize), s)
	CMPQ(s, imm32(vhStreams*fvSize))
	jcc(JB, stream, "the number of streams is public")

	k.storeOutputs(chall1, masks, out)

	RET()
}

// storePoints writes the points z_0..z_4 to scratch: z_i is at chall1[(4+i)*lb],
// and z_4 has 64 bits.
func (v *voleKernel) storePoints(chall1 GPVirtual) {
	for i := range vhStreams {
		var z fv
		if i < vhStreams-1 {
			z = loadExact(v.lambda, at(chall1, (4+i)*v.lb))
		} else {
			z = fv{lo: XMM(), hi: nil}
			VMOVQ(at(chall1, (4+i)*v.lb), z.lo)

			if v.lambda > 128 {
				z.hi = zeroV()
			}
		}

		storeFv(v.lambda, z, at(v.scr, vhZOff+fvSize*i))
	}
}

// storeOutputs writes out_i = r_i * y_0 + y_{i+1} + masks[6+i].
func (v *voleKernel) storeOutputs(chall1, masks, out GPVirtual) {
	tmp := v.key(9)

	for i := range vhOut {
		r := loadExact(v.lambda, at(chall1, i*v.lb))
		fkPrepare(v.lambda, r, tmp)

		y0 := loadFv(v.lambda, at(v.scr, vhYOff))
		t := v.mul(y0, tmp)
		t = xorFv(v.lambda, t, loadFv(v.lambda, at(v.scr, vhYOff+fvSize*(i+1))))
		t = xorFv(v.lambda, t, loadExact(v.lambda, at(masks, 32*(vhAbsorb+i))))
		storeExact(v.lambda, t, at(out, i*v.lb))
	}
}

// walk returns the Horner sum of the coefficients at data under the point that
// prepareStream set up: blocks groups of 8, then rem single ones. Each is a row
// or, with fromBits, a bit.
func (v *voleKernel) walk(data, blocks, rem GPVirtual, fromBits bool, labels *labelGen) fv {
	// y is carried round the loops, so its registers are fixed.
	y := zeroFv(v.lambda)

	cur := GP64()
	MOVQ(data, cur)

	n := GP64()
	MOVQ(blocks, n)

	skip := labels.next("noblocks")

	TESTQ(n, n)
	jcc(JZ, skip, "the number of blocks is public")

	block := labels.next("block")
	Label(block)

	if fromBits {
		assignFv(v.lambda, y, v.bitsBlock(cur, y))
	} else {
		assignFv(v.lambda, y, v.rowsBlock(cur, y))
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

	assignFv(v.lambda, y, v.step(y, v.coefficient(fromBits, cur, bits)))

	DECQ(left)
	jcc(JNZ, rest, "the number of coefficients is public")
	Label(noRest)

	return y
}

// prepareStream writes z^1..z^8, as elements and as prepared factors.
func (v *voleKernel) prepareStream(z fv) {
	storeFv(v.lambda, z, v.pow(1))
	fkPrepare(v.lambda, z, v.key(1))

	p := z
	for j := 2; j <= 8; j++ {
		p = v.mul(p, v.key(1))
		storeFv(v.lambda, p, v.pow(j))
		fkPrepare(v.lambda, p, v.key(j))
	}
}

// step returns y*z + x.
func (v *voleKernel) step(y, x fv) fv { return xorFv(v.lambda, v.mul(y, v.key(1)), x) }

// coefficient loads the next coefficient: a row, or the next bit of bits.
func (v *voleKernel) coefficient(fromBits bool, cur, bits GPVirtual) fv {
	if !fromBits {
		x := loadExact(v.lambda, at(cur, 0))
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
		x.hi = zeroV()
	}

	return x
}

// rowsBlock returns y*z^8 + x_0*z^7 + ... + x_7 for the 8 rows at cur, and
// moves cur past them (horner8_step, universal.h:50-59).
func (v *voleKernel) rowsBlock(cur GPVirtual, y fv) fv {
	var acc fw

	mulAdd(v.lambda, &acc, y, v.key(8))

	for j := range 7 {
		mulAdd(v.lambda, &acc, loadExact(v.lambda, at(cur, j*v.lb)), v.key(7-j))
	}

	r := xorFv(v.lambda, reduce(v.lambda, acc, v.poly[0], v.poly[1]), loadExact(v.lambda, at(cur, 7*v.lb)))
	ADDQ(imm32(8*v.lb), cur)

	return r
}

// bitsBlock returns the same for the 8 bits of the byte at cur, and moves cur
// past it. The bit of a coefficient picks a power of z by mask, so that the
// secret bit never picks an address or a branch (universal.h:176-186).
func (v *voleKernel) bitsBlock(cur GPVirtual, y fv) fv {
	b := GP32()
	MOVBLZX(at(cur, 0), b)
	ADDQ(imm32(1), cur)

	// bit k as a mask over 32-bit lanes.
	mask := func(bit int) VecVirtual {
		t := GP32()
		MOVL(b, t)

		if bit > 0 {
			SHRL(imm(bit), t)
		}

		ANDL(imm32(1), t)
		NEGL(t)

		m := XMM()
		VMOVD(t, m)
		VPSHUFD(Imm(0), m, m)

		return m
	}

	// x_7 is the bit itself, as the element 0 or 1.
	t := GP32()
	MOVL(b, t)
	SHRL(imm(7), t)

	sum := fv{lo: XMM(), hi: nil}
	VMOVD(t, sum.lo)

	if v.lambda > 128 {
		sum.hi = zeroV()
	}

	for j := range 7 {
		m := mask(j)
		term := fv{lo: XMM(), hi: nil}
		VPAND(v.pow(7-j).Offset(0), m, term.lo)

		if v.lambda > 128 {
			term.hi = XMM()
			VPAND(v.pow(7-j).Offset(16), m, term.hi)
		}

		sum = xorFv(v.lambda, sum, term)
	}

	return xorFv(v.lambda, v.mul(y, v.key(8)), sum)
}
