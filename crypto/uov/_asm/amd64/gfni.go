//nolint:depguard,mnd,revive,varnamelen // avo registers are interfaces, and the numbers are offsets and widths
package main

import (
	"slices"

	. "github.com/mmcloughlin/avo/build"
	. "github.com/mmcloughlin/avo/operand"
	. "github.com/mmcloughlin/avo/reg"
)

// The gfni kernels are simd.rs's columns for GfniGf16 and GfniGf256, which
// x86.rs builds on VGF2P8MULB and VGF2P8AFFINEQB.
//
// GF(256) is the field of VGF2P8MULB, whose modulus is the one of UOV, so a
// multiplier is the element itself, in every byte of a register. Multiplying
// by a constant is linear over GF(2), so a GF(16) multiplier is the 8x8 bit
// matrix that VGF2P8AFFINEQB applies to every byte: the same 4x4 block on each
// nibble, which multiplies the two elements of a byte at once, with no split
// of the nibbles and no shift to join them.
//
// A vector of B is one register and so is a sum, so a block holds fewer
// registers than the avx2 one, and the shapes are those of the crate: 3 rows
// of 3 vectors take 14 registers, the most of any.
//
// The avx512 kernels are the same code on zmm registers, 64 bytes at a time.
// The shapes fit in 16 registers, so the kernels use Z0 to Z15, which
// VZEROUPPER clears.

const (
	matrixLen  = 8  // the size in bytes of a bit matrix, which is a qword
	elements16 = 16 // the number of elements of GF(16)
	rounds16   = 3  // the rounds of unpacks that transpose matrixLen rows: log2(matrixLen)

	// basis16 has in byte c the byte 1<<c, so that its low nibbles hold the
	// basis 1, 2, 4, 8 of GF(16) in bytes 0 to 3, and its high nibbles hold
	// it in bytes 4 to 7.
	basis16 = uint64(0x8040_2010_0804_0201)

	// identityMatrix is the identity in the layout of VGF2P8AFFINEQB, which
	// reads the row of output bit r from byte 7-r: byte 7-r holds 1<<r.
	identityMatrix = uint64(0x0102_0408_1020_4080)

	nibbleWidth = 4  // the size in bits of a GF(16) element
	qwordNibble = 16 // the nibbles of a qword
	qwordBits   = 64 // the bits of a qword
)

// gfniFields returns the gfni kernels of both fields, which are named fn16 and
// fn256 and work on the registers of vec.
func gfniFields(vec vector, fn16, fn256 string) []field {
	shapes := [maxVec]shape{
		{rows: 4, parts: 2}, {rows: 4, parts: 2}, {rows: 3, parts: 2},
		{rows: 1, parts: 2}, {rows: 1, parts: 2}, {rows: 1, parts: 1},
	}

	return []field{
		{
			fn: fn16, mult: matrixLen, sums: 1, vec: vec, shapes: shapes,
			newArith: func() arith { return gfni16{gfniVector{vec}} },
		},
		{
			fn: fn256, mult: 1, sums: 1, vec: vec, shapes: shapes,
			newArith: func() arith { return gfni256{gfniVector{vec}} },
		},
	}
}

// genAVX512 emits the kernels of both fields on zmm registers. The prepares are
// those of the gfni tier, which the avx512 tier shares: its multipliers are the
// same.
func genAVX512() {
	for _, f := range gfniFields(zmm, "mulAddAVX512GF16Cols", "mulAddAVX512GF256Cols") {
		genField(f)
	}
}

// genGFNI emits the kernels of both fields: the multiply-add of each, the
// prepare of GF(16), and the inverse of GF(256). The prepare of GF(256) copies
// the elements, in Go.
func genGFNI() {
	for _, f := range gfniFields(ymm, "mulAddGFNI16Cols", "mulAddGFNI256Cols") {
		genField(f)
	}

	genPrepareGFNI16()
	genInverseGFNI256()
}

// genInverseGFNI256 emits inverseGFNIGF256, the Inverse of GF(256) of the gfni
// and avx512 tiers. VGF2P8AFFINEINVQB inverts every byte in GFNI's field,
// which is UOV's, with 0 for 0, and then applies a bit matrix, here the
// identity.
func genInverseGFNI256() {
	Implement("inverseGFNIGF256")
	Attributes(NOSPLIT)

	r, identity := loadGP(Param("pivots")), GP64()
	pivots, matrix := XMM(), XMM()

	MOVQ(U64(identityMatrix), identity)
	VMOVQ(identity, matrix)
	VMOVQ(r, pivots)
	VGF2P8AFFINEINVQB(imm(0), matrix, pivots, pivots)
	VMOVQ(pivots, r)
	Store(r, ReturnIndex(0))
	RET()
}

// gfniVector is what the arithmetics of both fields share: a vector of B is
// one register, and so is a sum, which needs no reduction.
type gfniVector struct{ vector }

func (g gfniVector) load(m Mem) []VecVirtual {
	v := g.reg()

	g.move(m, v)

	return []VecVirtual{v}
}

func (gfniVector) reduce([]VecVirtual) {}

// gfni256 multiplies with VGF2P8MULB.
type gfni256 struct{ gfniVector }

// loadMultiplier broadcasts the element at m to every byte of a register.
func (g gfni256) loadMultiplier(m Mem) []VecVirtual {
	mult := g.reg()

	VPBROADCASTB(m, mult)

	return []VecVirtual{mult}
}

func (g gfni256) mulAdd(sum, mult, v []VecVirtual, scratch VecVirtual) {
	product := scratch
	if product == nil {
		product = v[0]
	}

	VGF2P8MULB(mult[0], v[0], product)
	g.xor(product, sum[0], sum[0])
}

// gfni16 multiplies with VGF2P8AFFINEQB.
type gfni16 struct{ gfniVector }

// loadMultiplier broadcasts the matrix at m to every qword of a register.
func (g gfni16) loadMultiplier(m Mem) []VecVirtual {
	mult := g.reg()

	VPBROADCASTQ(m, mult)

	return []VecVirtual{mult}
}

// mulAdd applies the matrix to every byte of v. Intel's VGF2P8AFFINEQB takes
// the data as its first source and the matrix, the one that may come from
// memory, as its second. Go lists the operands in reverse, so the matrix comes
// first.
func (g gfni16) mulAdd(sum, mult, v []VecVirtual, scratch VecVirtual) {
	product := scratch
	if product == nil {
		product = v[0]
	}

	VGF2P8AFFINEQB(imm(0), mult[0], v[0], product)
	g.xor(product, sum[0], sum[0])
}

// matrices16 returns the tables of the matrices of GF(16): byte j of the matrix
// that multiplies by a is at tables[j][a]. It builds them as x86.rs builds
// MATRICES. Multiplying the nibbles of basis16 by a gives, in byte c, the image
// of the byte 1<<c under the multiplication on each nibble, so bit r of that byte
// is the coefficient of input bit c in output bit r. VGF2P8AFFINEQB reads the row
// of output bit i from byte 7-i of the matrix, so bit r of byte c goes to bit c
// of table 7-r.
func matrices16() [matrixLen][elements16]byte {
	var tables [matrixLen][elements16]byte

	for a := range elements16 {
		var images uint64

		for i := range qwordNibble {
			nibble := int(basis16 >> (nibbleWidth * i) & (elements16 - 1))
			images |= uint64(mulField(nibble, a, nibbleWidth, poly16)) << (nibbleWidth * i)
		}

		for bit := range qwordBits {
			row, column := bit/matrixLen, bit%matrixLen
			tables[matrixLen-1-row][a] |= byte(images>>(column*matrixLen+row)&1) << column
		}
	}

	return tables
}

// genPrepareGFNI16 emits prepareGFNI16Batches, which writes the matrices of the
// elements in groups of 32. It is prepare_gf16 of x86.rs with 8 tables: row j,
// which is VPSHUFB of the table of byte j by the elements, holds byte j of the
// matrix of each element. The 8 rows are a 8x16 matrix of bytes in each half of
// a register, and the 3 rounds of unpacks that transpose it leave the 16 bytes
// of the matrices of 2 elements in each half of each register. Every lookup by
// an element is a register shuffle, so no branch and no address depends on one.
// The rows fit in registers, so nothing spills.
func genPrepareGFNI16() {
	tables := matrices16()
	data := make([]byte, 0, matrixLen*elements16)

	for _, table := range tables {
		data = append(data, table[:]...)
	}

	matrices := constants("matrices16", data)

	Implement("prepareGFNI16Batches")
	Attributes(NOSPLIT)

	elems, out, batches := loadGP(Param("elems")), loadGP(Param("out")), loadGP(Param("batches"))

	TESTQ(batches, batches)
	jcc(JZ, "prepareGFNI16Batches_done", "the number of batches is public")
	Label("prepareGFNI16Batches_loop")

	a := YMM()

	VMOVDQU(at(elems, 0), a)

	rows := make([]VecVirtual, matrixLen)

	for j := range rows {
		rows[j] = YMM()

		VBROADCASTI128(matrices.Offset(tableLen*j), rows[j])
		VPSHUFB(a, rows[j], rows[j])
	}

	for range rounds16 {
		previous := slices.Clone(rows)

		for i := range matrixLen / 2 {
			x, y := previous[i], previous[i+matrixLen/2]
			lo := YMM()

			VPUNPCKLBW(y, x, lo)
			VPUNPCKHBW(y, x, x)

			rows[2*i], rows[2*i+1] = lo, x
		}
	}

	// The register at k holds the matrices of the elements 2k and 2k+1 in its
	// low half, and of the elements 16+2k and 17+2k in its high half.
	for k, row := range rows {
		VMOVDQU(row.AsX(), at(out, tableLen*k))
		VEXTRACTI128(imm(1), row, at(out, tableLen*(matrixLen+k)))
	}

	ADDQ(imm(batchGF16), elems)
	ADDQ(U32(batchGF16*matrixLen), out) // imm would make it a U16, which ADDQ doesn't take
	DECQ(batches)
	jcc(JNZ, "prepareGFNI16Batches_loop", "the number of batches is public")
	Label("prepareGFNI16Batches_done")
	VZEROUPPER()
	RET()
}
