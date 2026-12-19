//nolint:depguard,mnd,revive,varnamelen // avo registers are interfaces, and the numbers are offsets and widths
package main

import (
	. "github.com/mmcloughlin/avo/build"
	. "github.com/mmcloughlin/avo/operand"
	. "github.com/mmcloughlin/avo/reg"
)

// The avx2 kernels are simd.rs's columns for Avx2Gf16 and Avx2Gf256.
//
// A vector of B is split into its low and high nibbles, which index the tables
// of a multiplier. A GF(16) element has one table, and the products of the two
// nibbles go to two sums, which are added after the high one is shifted by 4. A
// GF(256) element has a table for each nibble, and the products of both go to
// one sum.

const nibbleBits = 4

// avx2Fields returns the avx2 kernels of both fields. mask is the data of the
// mask of a nibble.
func avx2Fields(mask Mem) []field {
	// A multiplier is its tables, so the bytes that a kernel loads are the mult
	// that the skeleton steps by and that checkMulAdd checks.
	const (
		mult16  = tableLen     // the table of the products of a GF(16) element
		mult256 = 2 * tableLen // a table for each nibble of a GF(256) element
	)

	// newArith returns the setup of the arithmetic of a multiplier of mult
	// bytes.
	newArith := func(mult int) func() arith {
		return func() arith {
			nibbles := YMM()

			VPBROADCASTQ(mask, nibbles)

			return avx2Arith{nibbles: nibbles, tables: mult / tableLen}
		}
	}

	return []field{
		// GF(16): 2 sums per vector and row, 1 table. 4 rows of 1 vector take 13
		// registers, 2 rows of 2 vectors take 15, and 1 row of 6 vectors takes 16.
		//
		// The registers of a block are the sums, the mask, the multiplier and two
		// for the nibbles of a vector. A block of several rows keeps the nibbles of
		// all its vectors, one product register, and a multiplier for one row at a
		// time. simd.rs picks its shapes for a larger register file, and these are
		// the widest that fit.
		{fn: "mulAdd16Cols", mult: mult16, sums: 2, vec: ymm, newArith: newArith(mult16), shapes: [maxVec]shape{
			{rows: 4, parts: 2}, {rows: 2, parts: 2}, {rows: 1, parts: 1},
			{rows: 1, parts: 1}, {rows: 1, parts: 1}, {rows: 1, parts: 1},
		}},
		// GF(256): 1 sum per vector and row, 2 tables. 4 rows of 2 vectors and 2
		// rows of 3 take 16 registers, and 1 row of 6 vectors takes 11.
		{fn: "mulAdd256Cols", mult: mult256, sums: 1, vec: ymm, newArith: newArith(mult256), shapes: [maxVec]shape{
			{rows: 4, parts: 2}, {rows: 4, parts: 2}, {rows: 2, parts: 2},
			{rows: 1, parts: 1}, {rows: 1, parts: 1}, {rows: 1, parts: 1},
		}},
	}
}

// genAVX2 emits the kernels of both fields: the multiply-add of each, the
// prepare of each (see prepare.go), and the inverse of GF(16).
func genAVX2() {
	mask := ConstData("nibbleMask", U64(0x0f0f_0f0f_0f0f_0f0f))

	for _, f := range avx2Fields(mask) {
		genField(f)
	}

	genPrepare()
	genInverse16()
}

// genInverse16 emits inverseAVX2GF16, the Inverse of GF(16) of the avx2, gfni
// and avx512 tiers: one VPSHUFB looks up the element in every byte of pivots in
// the table of the 16 inverses. Each inverse fills both nibbles of its byte, so the
// result holds it in every element. The table is in a register, so no address
// depends on the element.
func genInverse16() {
	data := make([]byte, elements16)

	for a := 1; a < elements16; a++ {
		for x := 1; x < elements16; x++ {
			if mulField(a, x, nibbleWidth, poly16) == 1 {
				data[a] = byte(x) | byte(x)<<nibbleWidth
			}
		}
	}

	inverses := constants("inverseBytes16", data)

	Implement("inverseAVX2GF16")
	Attributes(NOSPLIT)

	r := loadGP(Param("pivots"))
	pivots, table := XMM(), XMM()

	VMOVQ(r, pivots)
	VMOVDQU(inverses, table)
	VPSHUFB(pivots, table, table)
	VMOVQ(table, r)
	Store(r, ReturnIndex(0))
	RET()
}

// avx2Arith multiplies with VPSHUFB. A vector is two registers, its low and
// high nibbles, each in the low half of the bytes of a register. A multiplier
// is tables registers, each with a table in both halves. A GF(16) multiplier
// has one table and a sum of 2 registers, one for each nibble. A GF(256)
// multiplier has two tables and a sum of 1 register.
type avx2Arith struct {
	nibbles VecVirtual // the mask of a nibble in every byte
	tables  int
}

// load loads the vector at m, and returns its low and its high nibbles.
func (a avx2Arith) load(m Mem) []VecVirtual {
	lo, hi := YMM(), YMM()

	VMOVDQU(m, hi)
	VPAND(a.nibbles, hi, lo)
	VPSRLW(imm(nibbleBits), hi, hi)
	VPAND(a.nibbles, hi, hi)

	return []VecVirtual{lo, hi}
}

// loadMultiplier loads the tables at m, each to both halves of a register,
// because VPSHUFB looks up in each half on its own.
func (a avx2Arith) loadMultiplier(m Mem) []VecVirtual {
	tables := make([]VecVirtual, a.tables)

	for i := range tables {
		tables[i] = YMM()

		VBROADCASTI128(m.Offset(tableLen*i), tables[i])
	}

	return tables
}

// mulAdd adds to sum the products of the nibbles of v with the tables of
// mult. It writes the products of the lookups to scratch, one after the other,
// or to the registers of v if scratch is nil.
func (a avx2Arith) mulAdd(sum, mult, v []VecVirtual, scratch VecVirtual) {
	lo, hi := v[0], v[1]
	dstLo, dstHi := lo, hi

	if scratch != nil {
		dstLo, dstHi = scratch, scratch
	}

	hiTable, hiSum := mult[0], sum[0]
	if a.tables == 1 {
		hiSum = sum[1]
	} else {
		hiTable = mult[1]
	}

	VPSHUFB(lo, mult[0], dstLo)
	VPXOR(dstLo, sum[0], sum[0])
	VPSHUFB(hi, hiTable, dstHi)
	VPXOR(dstHi, hiSum, hiSum)
}

// reduce shifts the high nibbles' sum of GF(16) to the high nibble, and adds
// it to the low nibbles' sum.
func (a avx2Arith) reduce(sum []VecVirtual) {
	if a.tables == 1 {
		VPSLLW(imm(nibbleBits), sum[1], sum[1])
		VPXOR(sum[1], sum[0], sum[0])
	}
}
