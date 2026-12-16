//nolint:depguard,ireturn,mnd,revive,varnamelen // avo registers are interfaces, and the names and numbers are the C's
package main

import (
	"fmt"

	. "github.com/mmcloughlin/avo/build"
	. "github.com/mmcloughlin/avo/operand"
	. "github.com/mmcloughlin/avo/reg"
)

// The avx512 lift is upstream's gfni_lift (src/faest/fast/linalg_gfni.h:19-139).
// It treats the lifted product as 8x8 bit matrices, which GF2P8AFFINEQB
// multiplies, instead of tabulating XORs of columns.
//
// A chunk is 512 rows, which is 64 bytes of each column. The planes of a chunk
// are, for each group of 8 columns, 8 vectors of 64 bytes: byte r of a vector
// holds, in bit i, the bit of row 64*k+r of the group's column i. They come
// from an 8x8 transpose of the qwords of the 8 columns, a byte permutation and
// an affine map with the identity, which transposes the bits within each qword
// (gfni_planes). For a step of 64 rows, the product of the output byte o is
// the XOR over the groups g of the affine map of the plane of g with the block
// A[o*ng+g] of params.WCRTGFNI, and the 16 output bytes of a half are turned
// into 64 rows of bytes by planes16_to_rows. The kernel finishes a chunk
// before it starts the next, so the planes stay in L1 and in the scratch that
// Lift already has.
//
// The kernel reads each column only up to liftColumnBytes: the last chunk of a
// column that is 32 mod 64 bytes long is loaded as 32 bytes, and the vectors of
// the columns that a last group lacks come from a block of zeros in scratch.
// A row is written only if it is below ell, and when ell is 32 mod 64, as in
// the lambda 256 AES sets, the last step has 32 rows.

// l512Pkg is the package of the avx512 lift unit.
const l512Pkg = "linalg"

// The layout of the scratch that the avx512 lift kernels use. scratchLift512 is
// the number of bytes. The Go side (linalg.ScratchAVX512) must say the same; the
// test in public_test.go checks that it does. The planes have room for the
// 32 groups of 8 columns that 256 columns take.
const (
	l512PlaneBytes = 512                            // the planes of one group for a chunk: 8 vectors
	l512MaxGroups  = 32                             // the groups of 256 columns
	l512ZeroOff    = l512MaxGroups * l512PlaneBytes // 64 bytes of zeros
	scratchLift512 = l512ZeroOff + 64               // 16448

	l512ChunkRows = 512 // the rows of a chunk
	l512StepRows  = 64  // the rows of a step, which is one vector of a plane
)

// l512Public is the reason of the branches on the shape of the set.
const l512Public = "the numbers of columns, rows and chunks are public"

// l512Idx is the byte permutation of gfni_planes: output qword n has byte n of
// the 8 qwords of the input, in reverse order, for the bit transpose to read.
func l512Idx() []byte {
	b := make([]byte, 64)

	for n := range byte(8) {
		for i := range byte(8) {
			b[8*int(n)+int(i)] = 8*(7-i) + n
		}
	}

	return b
}

// genLiftAVX512 emits the avx512 lift kernels.
func genLiftAVX512() {
	idx := a512Bytes("lift512Idx", l512Idx())
	units := GLOBL("lift512Units", RODATA|NOPTR)

	DATA(0, U64(0x8040201008040201))

	for _, lambda := range []int{128, 192, 256} {
		newLift512(lambda, idx, units).emit()
	}
}

// lift512 is the state of one liftGFNI<lambda>AVX512 kernel.
type lift512 struct {
	name       string
	lb         int // lambda/8, the bytes of a row and the output bytes of the product
	idx, units Mem
	labels     *labelGen
}

func newLift512(lambda int, idx, units Mem) *lift512 {
	name := fmt.Sprintf("liftGFNI%dAVX512", lambda)
	Implement(name)
	Attributes(NOSPLIT)

	return &lift512{
		name: name, lb: lambda / 8, idx: idx, units: units, labels: newLabels(name),
	}
}

// scr returns a register that holds the scratch pointer. The kernel loads it
// where it needs it, so that no register holds it through the product, which
// needs the rest.
func (k *lift512) scr() GPVirtual {
	return loadGP(Param("scratch").Base())
}

// label returns a label that no other of the kernel has.
func (k *lift512) label(what string) string {
	return k.labels.next(what)
}

// emit emits the kernel: for each chunk of 512 rows, its planes and then the
// steps of 64 rows.
func (k *lift512) emit() {
	zero := ZMM()
	VPXORQ(zero, zero, zero)
	VMOVDQU64(zero, at(k.scr(), l512ZeroOff))

	chunk := GP64()
	XORQ(chunk, chunk)

	loop := k.label("chunk")
	Label(loop)

	k.planes(chunk)
	k.steps(chunk)

	INCQ(chunk)

	end := loadGP(Param("ell"))
	ADDQ(imm32(l512ChunkRows-1), end)
	SHRQ(imm(9), end)
	CMPQ(chunk, end)
	jcc(JLT, loop, l512Public)

	VZEROUPPER()
	RET()
}

// narrow branches to the label if the chunk is the last of the columns and the
// columns end 32 bytes into it: liftColumnBytes is 32*ceil(ell/256), which is
// 32 mod 64 when ceil(ell/256) is odd. It falls through otherwise.
func (k *lift512) narrow(chunk GPVirtual, to string) {
	odd := loadGP(Param("ell"))
	ADDQ(imm32(255), odd)
	SHRQ(imm(8), odd)
	TESTQ(imm32(1), odd)

	wide := k.label("wide")
	jcc(JZ, wide, l512Public)

	last := loadGP(Param("ell"))
	ADDQ(imm32(l512ChunkRows-1), last)
	SHRQ(imm(9), last)

	next := GP64()
	LEAQ(at(chunk, 1), next)
	CMPQ(next, last)
	jcc(JEQ, to, l512Public)

	Label(wide)
}

// planes emits the planes of the chunk: the 8 vectors of each group of 8
// columns, from the columns that start 64*chunk bytes in.
func (k *lift512) planes(chunk GPVirtual) {
	narrow, done := k.label("narrow"), k.label("planes")

	k.narrow(chunk, narrow)
	k.groups(chunk, 64)
	JMP(LabelRef(done))

	Label(narrow)
	k.groups(chunk, 32)
	Label(done)
}

// groups emits the planes of the columns for chunks of width bytes: the whole
// groups of 8 columns in a loop, and then the columns that a last group has.
func (k *lift512) groups(chunk GPVirtual, width int) {
	idx, units := ZMM(), ZMM()
	VMOVDQU64(k.idx, idx)
	VPBROADCASTQ(k.units, units)

	stride := loadGP(Param("stride"))
	stride3, stride8 := GP64(), GP64()
	LEAQ(atIdxScaled(stride, stride, 2), stride3)
	MOVQ(stride, stride8)
	SHLQ(imm(3), stride8)

	b, b4, dst := GP64(), GP64(), GP64()
	MOVQ(loadGP(Param("columns").Base()), b)

	offset := GP64()
	MOVQ(chunk, offset)
	SHLQ(imm(6), offset)
	ADDQ(offset, b)
	LEAQ(atIdxScaled(b, stride, 4), b4)
	MOVQ(k.scr(), dst)

	count := loadGP(Param("ncols"))
	SHRQ(imm(3), count)

	loop := k.label("group")
	Label(loop)

	k.group(func(j int) Mem {
		if j < 4 {
			return columnAt(b, stride, stride3, j)
		}

		return columnAt(b4, stride, stride3, j-4)
	}, dst, width, idx, units)

	ADDQ(stride8, b)
	ADDQ(stride8, b4)
	ADDQ(imm32(l512PlaneBytes), dst)
	DECQ(count)
	jcc(JNZ, loop, l512Public)

	// b is now at the first column of the last group.
	k.lastGroup(b, stride, dst, width, idx, units)
}

// lastGroup emits the planes of the last group of columns, which has the
// columns below the remainder of ncols and zeros for the rest. b is its first
// column.
func (k *lift512) lastGroup(b, stride, dst GPVirtual, width int, idx, units VecVirtual) {
	rem := loadGP(Param("ncols"))
	ANDQ(imm32(7), rem)

	done := k.label("grouped")
	jcc(JZ, done, l512Public)

	zero := GP64()
	LEAQ(at(k.scr(), l512ZeroOff), zero)

	col := GP64()
	MOVQ(b, col)

	// The vector of column j is zero if the group has no such column: the
	// load comes from the block of zeros.
	k.group(func(j int) Mem {
		if j > 0 {
			ADDQ(stride, col)
		}

		p := GP64()
		MOVQ(col, p)
		CMPQ(rem, imm32(j))
		CMOVQLE(zero, p)

		return at(p, 0)
	}, dst, width, idx, units)
	Label(done)
}

// columnAt is column j of the 4 that start at base, whose strides are stride
// and, for 3, stride3.
func columnAt(base, stride, stride3 GPVirtual, j int) Mem {
	switch j {
	case 0:
		return at(base, 0)
	case 1:
		return atIdxScaled(base, stride, 1)
	case 2:
		return atIdxScaled(base, stride, 2)
	default:
		return atIdxScaled(base, stride3, 1)
	}
}

// atIdxScaled is the memory operand base+index*scale.
func atIdxScaled(base, index Register, scale uint8) Mem {
	return Mem{Symbol: Symbol{Name: "", Static: false}, Disp: 0, Base: base, Index: index, Scale: scale}
}

// group writes to dst the planes of the 8 columns that cols(j) addresses, in
// order, which are width bytes of a chunk each: 8 vectors if width is 64, and
// the 4 that have rows if it is 32. A column of 32 bytes is loaded as a
// broadcast of 256 bits, which reads no more than the column has and, unlike a
// ymm load, writes the whole vector, so that avo doesn't keep the vector live
// from the previous group on. The upper half repeats the lower, and nothing
// reads the planes of it.
func (k *lift512) group(cols func(j int) Mem, dst GPVirtual, width int, idx, units VecVirtual) {
	var rows, planes [8]VecVirtual

	for j := range rows {
		rows[j], planes[j] = ZMM(), ZMM()

		if width == 64 {
			VMOVDQU64(cols(j), rows[j])
		} else {
			VBROADCASTI64X4(cols(j), rows[j])
		}
	}

	transpose8x64(&rows, &planes)

	for step := range width / 8 {
		bytes, bits := ZMM(), ZMM()
		VPERMB(planes[step], idx, bytes)
		VGF2P8AFFINEQB(imm(0), bytes, units, bits)
		VMOVDQU64(bits, at(dst, l512StepRows*step))
	}
}

// steps emits the steps of the chunk: the 64 rows of each, and the 32 of the
// last step when ell is 32 mod 64.
func (k *lift512) steps(chunk GPVirtual) {
	left := loadGP(Param("ell"))
	rows512 := GP64()
	MOVQ(chunk, rows512)
	SHLQ(imm(9), rows512)
	SUBQ(rows512, left)

	// steps is min(8, left/64).
	steps, eight := GP64(), GP64()
	MOVQ(left, steps)
	SHRQ(imm(6), steps)
	MOVQ(imm32(8), eight)
	CMPQ(steps, eight)
	CMOVQGT(eight, steps)

	// out is the first row of the chunk: lb bytes for each of the 512*chunk
	// rows before it.
	out, step := GP64(), GP64()
	MOVQ(rows512, out)
	IMUL3Q(imm32(k.lb), out, out)
	ADDQ(loadGP(Param("rows").Base()), out)
	MOVQ(k.scr(), step)

	skip := k.label("nosteps")

	TESTQ(steps, steps)
	jcc(JZ, skip, l512Public)

	loop := k.label("step")
	Label(loop)
	k.step(step, out, 64)
	ADDQ(imm32(l512StepRows), step)
	ADDQ(imm32(l512StepRows*k.lb), out)
	DECQ(steps)
	jcc(JNZ, loop, l512Public)

	Label(skip)

	// Only the last chunk can end in a step of 32 rows: the steps of any other
	// chunk are whole, since ell is a multiple of 32.
	left = loadGP(Param("ell"))

	MOVQ(chunk, rows512)
	SHLQ(imm(9), rows512)
	SUBQ(rows512, left)

	done := k.label("whole")

	CMPQ(left, imm32(l512ChunkRows))
	jcc(JGE, done, l512Public)
	ANDQ(imm32(l512StepRows-1), left)
	jcc(JZ, done, l512Public)

	k.step(step, out, 32)
	Label(done)
}

// step emits the 64 rows of nrows that start at out, from the planes at step:
// each half of 16 output bytes is the product of the groups, and then rows.
func (k *lift512) step(planes, out GPVirtual, nrows int) {
	for half := range (k.lb + 15) / 16 {
		q := k.product(planes, half)
		k.rows(q, out, half, nrows)
	}
}

// product returns the 16 output bytes that start at 16*half as vectors of 64
// bytes, one for each row of the step: output byte o is the XOR over the
// groups g of the affine map of the plane of g with the block A[o*ng+g]. The
// bytes past lb are zero. A row of ng blocks is 8*ng bytes, so the kernel walks
// down the blocks of one group a row at a time and then back up to the next
// group, which keeps the registers of the loop few.
func (k *lift512) product(planes GPVirtual, half int) [16]VecVirtual {
	count := min(16, k.lb-16*half)

	// The vectors start as loads of the block of zeros: avo reads the operands
	// of VPXORQ, so a register that it zeroes would be live from the previous
	// step on, and the kernel would run out of vector registers.
	var acc [16]VecVirtual

	zero := at(k.scr(), l512ZeroOff)

	for o := range count {
		acc[o] = ZMM()
		VMOVDQU64(zero, acc[o])
	}

	groups := loadGP(Param("ncols"))
	ADDQ(imm32(7), groups)
	SHRQ(imm(3), groups)

	// row is the bytes of a row of blocks, 8*ng.
	row := GP64()
	MOVQ(groups, row)
	SHLQ(imm(3), row)

	// first is the first block of the output byte 16*half, and back the step
	// from the block after the last output byte to the next group's first.
	first, back := GP64(), GP64()
	MOVQ(row, first)
	SHLQ(imm(4), first)
	IMUL3Q(imm32(half), first, first)
	ADDQ(loadGP(Param("tbl").Base()), first)

	MOVQ(row, back)
	IMUL3Q(imm32(-count), back, back)
	ADDQ(imm32(8), back)

	plane := GP64()
	MOVQ(planes, plane)

	loop := k.label("product")
	Label(loop)

	vec := ZMM()
	VMOVDQU64(at(plane, 0), vec)

	for o := range count {
		prod := ZMM()
		VGF2P8AFFINEQB_BCST(imm(0), at(first, 0), vec, prod)
		VPXORQ(prod, acc[o], acc[o])
		ADDQ(row, first)
	}

	ADDQ(back, first)
	ADDQ(imm32(l512PlaneBytes), plane)
	DECQ(groups)
	jcc(JNZ, loop, l512Public)

	pad := ZMM()
	VMOVDQU64(zero, pad)

	for o := count; o < 16; o++ {
		acc[o] = pad
	}

	return acc
}

// rows is planes16_to_rows (linalg_gfni.h:46-104): it turns the 16 vectors of
// output bytes into the rows of nrows below 64, and stores the 16 bytes of
// each row, or 8 for the half that lambda 192 ends with, 16*half bytes into
// the rows at out. The 4 rounds of unpacks interleave the bytes of the 16
// vectors, which gives each 128-bit lane the 16 bytes of one row, and the lane
// transposes put the rows in order.
func (k *lift512) rows(q [16]VecVirtual, out GPVirtual, half, nrows int) {
	unpackLo := [4]func(...Op){VPUNPCKLBW, VPUNPCKLWD, VPUNPCKLDQ, VPUNPCKLQDQ}
	unpackHi := [4]func(...Op){VPUNPCKHBW, VPUNPCKHWD, VPUNPCKHDQ, VPUNPCKHQDQ}

	for round := range 4 {
		span := 1 << round

		var next [16]VecVirtual

		n := 0

		for i := range 16 {
			if i&span != 0 {
				continue
			}

			next[n], next[n+1] = ZMM(), ZMM()
			unpackLo[round](q[i+span], q[i], next[n])
			unpackHi[round](q[i+span], q[i], next[n+1])
			n += 2
		}

		q = next
	}

	rowBytes := min(16, k.lb-16*half)

	for a := range 4 {
		ordered := a512TransposeLanes([4]VecVirtual{q[4*a], q[4*a+1], q[4*a+2], q[4*a+3]})

		for j, v := range ordered {
			for lane := range 4 {
				if row := 16*j + 4*a + lane; row < nrows {
					k.store(v, lane, at(out, row*k.lb+16*half), rowBytes)
				}
			}
		}
	}
}

// store writes the first n bytes, 8 or 16, of lane l of v to m.
func (k *lift512) store(v VecVirtual, lane int, m Mem, n int) {
	x := v.AsX()

	if lane > 0 {
		x = XMM()
		VEXTRACTI32X4(imm(lane), v, x)
	}

	if n == 16 {
		VMOVDQU64(x, m)
	} else {
		VMOVQ(x, m)
	}
}
