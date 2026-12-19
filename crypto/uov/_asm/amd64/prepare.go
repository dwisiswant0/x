//nolint:depguard,mnd,revive,varnamelen // avo registers are interfaces, and the numbers are offsets and widths
package main

import (
	"encoding/binary"

	. "github.com/mmcloughlin/avo/build"
	. "github.com/mmcloughlin/avo/operand"
	. "github.com/mmcloughlin/avo/reg"
)

// The prepare kernels are rust-uov's prepare_gf16 and Avx2Gf256::prepare. A
// call prepares a number of batches of elements, and every lookup by an
// element is a register shuffle or a mask, so no branch and no address depends
// on one: the only branches are on the number of batches.
//
// GF(16) takes 32 elements, one in each byte of a ymm register. Row x, which
// is VPSHUFB of a table of the products x·0 to x·15 by the elements, holds x·a
// for each element a. The 16 rows are a 16×16 matrix of bytes in each half of
// a register, and the 4 rounds of unpacks that transpose it leave the table of
// one element in each half of each register, as prepare_gf16 does.
//
// A register file of 16 can't hold the 16 rows and the temporaries, so the
// kernel splits the first round. Unpacking the rows i and i+8 gives their low
// halves, which hold the first 8 elements of each half, and their high halves,
// which hold the other 8, and the later rounds never mix the two. The kernel
// spills the high halves and transposes the low ones, and then the spilled
// ones.
//
// GF(256) takes 4 elements, one in each qword of a register. Multiplication
// by a is linear, so the qword of a·1, a·2, a·4, ... a·128 is the sum of the
// same bytes of the elements 1, 2, 4, ... 128 of the bits of a: images[i] has
// the products of 2^i, and a mask of each bit of a selects them. The tables of
// a·0x00 to 0x0f and a·0x00 to 0xf0 are then sums of those bytes, picked by
// the bits of the index with VPSHUFB, one for each bit of a nibble.

const (
	batchGF16  = 32 // the elements that a pass of prepare16Batches handles
	batchGF256 = 4  // the elements that a pass of prepare256Batches handles

	wordLen = 8 // the size in bytes of a qword

	rows16 = 16 // the rows of the matrix of products of GF(16)
	half16 = 8  // the rows of one half of the matrix
)

// poly16 and poly256 are the moduli of the fields, x^4 + x + 1 and
// x^8 + x^4 + x^3 + x + 1. The generator only uses them for constants.
const (
	poly16  = 0x13
	poly256 = 0x11b
)

// mulField returns the product of a and b in the field of 2^bits elements
// whose modulus is poly.
func mulField(a, b, bits, poly int) byte {
	var product int

	for i := range bits {
		if b>>i&1 == 1 {
			product ^= a
		}

		a <<= 1
		if a>>bits&1 == 1 {
			a ^= poly
		}
	}

	return byte(product)
}

// constants returns the data section name with the bytes of data.
func constants(name string, data []byte) Mem {
	mem := GLOBL(name, RODATA|NOPTR)

	for i := 0; i < len(data); i += 8 {
		DATA(i, U64(binary.LittleEndian.Uint64(data[i:])))
	}

	return mem
}

// genPrepare emits the prepare kernels of both fields.
func genPrepare() {
	genPrepare16()
	genPrepare256()
}

// products16 returns the table of the products of GF(16): x·a at byte 16x+a.
func products16() []byte {
	table := make([]byte, 0, rows16*rows16)

	for x := range rows16 {
		for a := range rows16 {
			table = append(table, mulField(x, a, 4, poly16))
		}
	}

	return table
}

// genPrepare16 emits prepare16Batches, which writes the tables of the elements
// in groups of 32.
func genPrepare16() {
	products := constants("products16", products16())

	Implement("prepare16Batches")
	Attributes(NOSPLIT)

	spill := AllocLocal(half16 * vecLen)
	elems, out, batches := loadGP(Param("elems")), loadGP(Param("out")), loadGP(Param("batches"))

	TESTQ(batches, batches)
	jcc(JZ, "prepare16Batches_done", "the number of batches is public")
	Label("prepare16Batches_loop")

	a := YMM()

	VMOVDQU(at(elems, 0), a)

	// row puts the products of x with every element of a in dst.
	row := func(x int, dst VecVirtual) {
		table := YMM()

		VBROADCASTI128(products.Offset(tableLen*x), table)
		VPSHUFB(a, table, dst)
	}

	// The first round of the low halves, and the spill of the high ones.
	var rows [rows16]VecVirtual

	for i := range half16 {
		x, y := YMM(), YMM()

		row(i, x)
		row(i+half16, y)

		rows[2*i] = YMM()

		VPUNPCKLBW(y, x, rows[2*i])
		VPUNPCKHBW(y, x, x)
		VMOVDQU(x, spill.Offset(vecLen*i))
	}

	transpose(rows, 0, out)

	for i := range half16 {
		rows[2*i+1] = YMM()

		VMOVDQU(spill.Offset(vecLen*i), rows[2*i+1])
	}

	transpose(rows, 1, out)

	ADDQ(imm(batchGF16), elems)
	ADDQ(U32(batchGF16*tableLen), out) // imm would make it a U16, which ADDQ doesn't take
	DECQ(batches)
	jcc(JNZ, "prepare16Batches_loop", "the number of batches is public")
	Label("prepare16Batches_done")
	VZEROUPPER()
	RET()
}

// transpose does the rounds 2 to 4 of the transpose on the rows at the
// positions of the parity half, the low half's if 0 and the high half's if 1,
// and stores the 8 tables that come out. Rounds of unpacks pair the position p
// with p+8, and the pairs of round r that the half keeps are those whose bit
// r-2 of p is half. An output of a round lands at 2p and 2p+1.
func transpose(rows [rows16]VecVirtual, half int, out GPVirtual) {
	for round := 2; round <= 4; round++ {
		var next [rows16]VecVirtual

		for p := range half16 {
			if p>>(round-2)&1 != half {
				continue
			}

			x, y := rows[p], rows[p+half16]
			lo := YMM()

			VPUNPCKLBW(y, x, lo)
			VPUNPCKHBW(y, x, x)

			next[2*p], next[2*p+1] = lo, x
		}

		rows = next
	}

	// The register at k holds the table of element k in its low half and of
	// element 16+k in its high half.
	for k, row := range rows {
		if row == nil {
			continue
		}

		VMOVDQU(row.AsX(), at(out, tableLen*k))
		VEXTRACTI128(imm(1), row, at(out, tableLen*(rows16+k)))
	}
}

// images256 returns the images of the bits of a GF(256) element: image i is
// the bytes 2^i·2^j for j of 0 to 7 in each qword of a register.
func images256() []byte {
	images := make([]byte, 0, 8*vecLen)

	for i := range 8 {
		var image [wordLen]byte

		for j := range image {
			image[j] = mulField(1<<i, 1<<j, 8, poly256)
		}

		for range vecLen / wordLen {
			images = append(images, image[:]...)
		}
	}

	return images
}

// selections256 returns the VPSHUFB indexes of the 4 bits of a nibble. In each
// half of a register, a table index i of 0 to 15 takes the byte bit of the
// products if i has that bit, and else gives 0, as an index with the top bit
// set does. The low half reads the bytes 0 to 3, which hold a·1 to a·8, and the
// high half the bytes 4 to 7, which hold a·16 to a·128.
func selections256() []byte {
	selections := make([]byte, 0, 4*vecLen)

	for bit := range 4 {
		for i := range vecLen {
			sel := byte(0x80)
			if i>>bit&1 == 1 {
				sel = byte(bit + i/tableLen*4)
			}

			selections = append(selections, sel)
		}
	}

	return selections
}

// genPrepare256 emits prepare256Batches, which writes the tables of the
// elements in groups of 4.
func genPrepare256() {
	imagesMem := constants("images256", images256())
	selectionsMem := constants("selections256", selections256())

	Implement("prepare256Batches")
	Attributes(NOSPLIT)

	elems, out, batches := loadGP(Param("elems")), loadGP(Param("out")), loadGP(Param("batches"))

	TESTQ(batches, batches)
	jcc(JZ, "prepare256Batches_done", "the number of batches is public")
	Label("prepare256Batches_loop")

	// Each qword of a holds an element, in both of its dwords, so that the
	// masks of a bit can be the arithmetic shift of a dword.
	a, products, mask := YMM(), YMM(), YMM()

	VPMOVZXBQ(at(elems, 0), a)
	VPSHUFD(imm(0xa0), a, a)
	VPXOR(products, products, products)

	for i := range 8 {
		VPSLLD(imm(31-i), a, mask)
		VPSRAD(imm(31), mask, mask)
		VPAND(imagesMem.Offset(vecLen*i), mask, mask)
		VPXOR(mask, products, products)
	}

	// The products of element k are the qword k, in both halves.
	for k := range batchGF256 {
		spread, table, term := YMM(), YMM(), YMM()

		VPERMQ(imm(k*0x55), products, spread)
		VPSHUFB(selectionsMem, spread, table)

		for bit := 1; bit < 4; bit++ {
			VPSHUFB(selectionsMem.Offset(vecLen*bit), spread, term)
			VPXOR(term, table, table)
		}

		VMOVDQU(table, at(out, vecLen*k))
	}

	ADDQ(imm(batchGF256), elems)
	ADDQ(imm(batchGF256*vecLen), out)
	DECQ(batches)
	jcc(JNZ, "prepare256Batches_loop", "the number of batches is public")
	Label("prepare256Batches_done")
	VZEROUPPER()
	RET()
}
