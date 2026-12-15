//nolint:depguard,ireturn,mnd,revive,varnamelen // avo registers are interfaces, and the names and numbers are the C's
package main

import (
	"fmt"

	. "github.com/mmcloughlin/avo/build"
	. "github.com/mmcloughlin/avo/operand"
	. "github.com/mmcloughlin/avo/reg"
)

// The linalg kernels are the Method of the Four Russians (m4r_product,
// linalg_generic.h:32-83) on one chunk of the columns at a time. For a chunk
// they tabulate, for each group of 4 columns, the 16 XORs of the columns, and
// then each row of the public matrix adds up the entry that its 4 bits of each
// group select. A table entry is a 32-byte ymm register, or for lambda 128 and
// gate labels a 16-byte xmm one. The number of columns, DeltaBits, is not a
// multiple of 4 in general, so the last group has 1 to 3 columns.

// genLinalg emits the linalg kernels.
func genLinalg() {
	genLift()

	for _, lambda := range []int{128, 192, 256} {
		genGateLabels(lambda)
	}
}

// chunkReg returns a register for a chunk of size bytes.
func chunkReg(size int) VecVirtual {
	if size == 16 {
		return XMM()
	}

	return YMM()
}

// buildTable writes to dst the table of the group of the n columns at c0, c0+stride and so on, of
// chunks of size bytes: 16 entries, in which bit i of the index picks column i
// (buildGroup, bits.go). The columns that the group lacks are zero.
func buildTable(size int, c0, stride GPVirtual, dst Mem, n int) {
	c := make([]VecVirtual, 4)

	for i := range c {
		c[i] = chunkReg(size)

		if i >= n {
			VPXOR(c[i], c[i], c[i])

			continue
		}

		idx := GP64()
		MOVQ(stride, idx)

		if i > 1 {
			IMUL3Q(imm32(i), idx, idx)
		}

		m := at(c0, 0)
		if i > 0 {
			m = atIdx(c0, idx, 0)
		}

		VMOVDQU(m, c[i])
	}

	zero := chunkReg(size)
	VPXOR(zero, zero, zero)
	VMOVDQU(zero, dst)

	var e [16]VecVirtual

	e[1], e[2], e[4], e[8] = c[0], c[1], c[2], c[3]

	for i := 1; i < 16; i++ {
		if i&(i-1) == 0 {
			continue
		}

		low := i & -i
		e[i] = chunkReg(size)
		VPXOR(e[i&^low], e[low], e[i])
	}

	for i := 1; i < 16; i++ {
		VMOVDQU(e[i], dst.Offset(size*i))
	}
}

// buildTables writes the tables of the groups of delta columns, which are
// stride bytes apart from c0, to tp, one after another: the groups of 4, then
// the last one if delta is not a multiple of 4. The pointers are used up.
func buildTables(size int, c0, stride, tp, delta GPVirtual, name string) {
	full := GP64()
	MOVQ(delta, full)
	SHRQ(imm(2), full)

	step := GP64()
	MOVQ(stride, step)
	SHLQ(imm(2), step)

	none := name + "_nofull"

	TESTQ(full, full)
	jcc(JZ, none, "the number of groups is public")

	loop := name + "_group"
	Label(loop)
	buildTable(size, c0, stride, at(tp, 0), 4)
	ADDQ(step, c0)
	ADDQ(imm32(16*size), tp)
	DECQ(full)
	jcc(JNZ, loop, "the number of groups is public")
	Label(none)

	rem := GP64()
	MOVQ(delta, rem)
	ANDQ(imm32(3), rem)

	done := name + "_tabled"

	TESTQ(rem, rem)
	jcc(JZ, done, "the number of columns is public")

	for n := 1; n <= 2; n++ {
		next := fmt.Sprintf("%s_rem%d", name, n)
		CMPQ(rem, imm32(n))
		jcc(JNE, next, "the number of columns is public")
		buildTable(size, c0, stride, at(tp, 0), n)
		JMP(LabelRef(done))
		Label(next)
	}

	buildTable(size, c0, stride, at(tp, 0), 3)
	Label(done)
}

// liftRows emits the loop over the delta rows of one chunk: row b of the product
// is the XOR, over the groups, of the table entries at its offsets. The row is
// stored at lifted, and rowStride bytes apart.
func liftRows(name string, scr, lifted, offsets, groups, rowStride GPVirtual) {
	op, offp, rcount := GP64(), GP64(), GP64()
	MOVQ(lifted, op)
	MOVQ(offsets, offp)
	MOVQ(addrOf(Param("delta")), rcount)

	rowLoop := name + "_row"
	Label(rowLoop)

	acc := YMM()
	VPXOR(acc, acc, acc)

	g := GP64()
	MOVQ(groups, g)

	groupLoop := name + "_sum"
	Label(groupLoop)

	off := GP64()
	MOVWQZX(at(offp, 0), off)
	VPXOR(atIdx(scr, off, 0), acc, acc)
	ADDQ(imm32(2), offp)
	DECQ(g)
	jcc(JNZ, groupLoop, "the number of groups is public")

	VMOVDQU(acc, at(op, 0))
	ADDQ(rowStride, op)
	DECQ(rcount)
	jcc(JNZ, rowLoop, "the number of rows is public")
}

// genLift emits liftProductAESNI: for each chunk of 32 bytes of the columns,
// the lifted rows: row b is the XOR, over the groups g, of the table entry at
// the byte offset offsets[b*groups+g], which names the entry that the 4 bits of
// row b of the matrix select (linalg.Lift). The tables are at the start of
// scratch and the product follows them, delta rows of nchunks*32 bytes.
func genLift() {
	name := "liftProductAESNI"
	Implement(name)
	Attributes(NOSPLIT)

	scr := loadGP(Param("scratch").Base())
	columns := loadGP(Param("columns").Base())
	offsets := loadGP(Param("offsets").Base())
	chunks := loadGP(Param("nchunks"))
	stride := loadGP(Param("stride"))

	// groups is the number of groups of the delta columns, and the product starts
	// after their tables.
	groups := GP64()
	MOVQ(addrOf(Param("delta")), groups)
	ADDQ(imm32(3), groups)
	SHRQ(imm(2), groups)

	lifted := GP64()
	MOVQ(groups, lifted)
	SHLQ(imm(9), lifted)
	ADDQ(scr, lifted)

	// rowStride is the bytes between two rows of the product.
	rowStride := GP64()
	MOVQ(chunks, rowStride)
	SHLQ(imm(5), rowStride)

	chunk := name + "_chunk"
	Label(chunk)

	cp, tp := GP64(), GP64()
	MOVQ(columns, cp)
	MOVQ(scr, tp)
	buildTables(32, cp, stride, tp, loadGP(Param("delta")), name+"_t")

	liftRows(name, scr, lifted, offsets, groups, rowStride)

	ADDQ(imm32(32), columns)
	ADDQ(imm32(32), lifted)
	DECQ(chunks)
	jcc(JNZ, chunk, "the number of chunks is public")

	VZEROUPPER()
	RET()
}

// zeroPadTables zeroes the tables of the groups from the last real one up to a
// whole word of the matrix, which a row selects entry 0 of. words is the
// number of words of a row.
func zeroPadTables(name string, size int, scr, words GPVirtual) {
	pad := GP64()
	MOVQ(words, pad)
	SHLQ(imm(4), pad)

	have := GP64()
	MOVQ(addrOf(Param("delta")), have)
	ADDQ(imm32(3), have)
	SHRQ(imm(2), have)
	SUBQ(have, pad)

	// The first padded group's table follows the last real one.
	padp := GP64()
	MOVQ(have, padp)
	SHLQ(imm(map[int]int{16: 8, 32: 9}[size]), padp)
	ADDQ(scr, padp)

	zero := chunkReg(size)
	VPXOR(zero, zero, zero)

	skip := name + "_nopad"

	TESTQ(pad, pad)
	jcc(JZ, skip, "the number of groups is public")

	padLoop := name + "_pad"
	Label(padLoop)
	VMOVDQU(zero, at(padp, 0))
	ADDQ(imm32(16*size), padp)
	DECQ(pad)
	jcc(JNZ, padLoop, "the number of groups is public")
	Label(skip)
}

// selectRow adds to acc, for each group of the row of the matrix at matrix, the
// table entry that its 4 bits select, and returns the pointer past the row.
func selectRow(name string, size, shift int, matrix, scr, words GPVirtual, acc VecVirtual) GPVirtual {
	mp, base, w := GP64(), GP64(), GP64()
	MOVQ(matrix, mp)
	MOVQ(scr, base)
	MOVQ(words, w)

	wordLoop := name + "_word"
	Label(wordLoop)

	word := GP64()
	MOVQ(at(mp, 0), word)

	for g := range 16 {
		t := GP64()
		MOVQ(word, t)

		if g > 0 {
			SHRQ(imm(4*g), t)
		}

		ANDQ(imm32(15), t)
		SHLQ(imm(shift), t)
		VPXOR(atIdx(base, t, g*16*size), acc, acc)
	}

	ADDQ(imm32(8), mp)
	ADDQ(imm32(16*16*size), base)
	DECQ(w)
	jcc(JNZ, wordLoop, "the number of words is public")

	return mp
}

// storeLabel writes the lambda/8 bytes of a label to out.
func storeLabel(lambda int, label VecVirtual, out GPVirtual) {
	if lambda != 192 {
		VMOVDQU(label, at(out, 0))

		return
	}

	hi := XMM()

	VMOVDQU(label.AsX(), at(out, 0))
	VEXTRACTI128(Imm(1), label, hi)
	VMOVQ(hi, at(out, 16))
}

// genGateLabels emits gateLabels<lambda>AESNI: label e, for e < n, is the XOR
// of the columns that row e of the public matrix g selects (linalg.GateLabels).
// The labels are 32 bytes apart, and the kernel writes lambda/8 bytes of each.
func genGateLabels(lambda int) {
	name := fmt.Sprintf("gateLabels%dAESNI", lambda)
	Implement(name)
	Attributes(NOSPLIT)

	size := 32
	shift := 5

	if lambda == 128 {
		size, shift = 16, 4
	}

	scr := loadGP(Param("scratch").Base())
	columns := loadGP(Param("columns").Base())
	stride := loadGP(Param("stride"))
	matrix := loadGP(Param("g").Base())
	count := loadGP(Param("n"))
	out := loadGP(Param("labels").Base())

	// The tables of the groups of the delta columns. The last word of a row of
	// the matrix has its unused groups select entry 0, which is zeroed past the
	// last table.
	cp, tp := GP64(), GP64()
	MOVQ(columns, cp)
	MOVQ(scr, tp)
	buildTables(size, cp, stride, tp, loadGP(Param("delta")), name+"_t")

	// words is the number of 64-bit words of a row.
	words := GP64()
	MOVQ(addrOf(Param("delta")), words)
	ADDQ(imm32(63), words)
	SHRQ(imm(6), words)

	zeroPadTables(name, size, scr, words)

	rowLoop := name + "_row"
	Label(rowLoop)

	acc := chunkReg(size)
	VPXOR(acc, acc, acc)

	mp := selectRow(name, size, shift, matrix, scr, words, acc)

	storeLabel(lambda, acc, out)

	// The next row of the matrix.
	MOVQ(mp, matrix)
	ADDQ(imm32(32), out)
	DECQ(count)
	jcc(JNZ, rowLoop, "the number of labels is public")

	VZEROUPPER()
	RET()
}
