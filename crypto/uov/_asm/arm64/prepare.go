//nolint:varnamelen // a generator is made of register numbers, offsets and short operand names
package main

// The scalar and vector registers of prepare16Tables.
const (
	pElems = "R0" // the next element
	pOut   = "R1" // the next table
	pCount = "R2" // the elements left

	pIndex = 0 // V0, the elements 0 to 15 in the bytes
	pElem  = 1 // the element in every byte
	pLow   = 2 // the products of the low 8 bytes of V0
	pHigh  = 3 // the products of the high 8 bytes of V0
	pTable = 4 // the products, one in each byte
	pTop   = 5 // the part of a product that is x^4 and above
	pFold  = 6 // the top times x + 1
	pMask  = 31
)

// indexLow and indexHigh are the elements 0 to 7 and 8 to 15, one in each byte
// of a word.
const (
	indexLow  = 0x0706_0504_0302_0100
	indexHigh = 0x0f0e_0d0c_0b0a_0908
)

// genPrepare16 writes prepare16Tables, which follows rust-uov's
// neon::Gf16::prepare. For each element a it writes the table of a·0 to a·15,
// one in each byte:
//
//   - PMULL and PMULL2 multiply the elements 0 to 15 by a, as the polynomials
//     that their bits are. The crate does it in one PMUL, which Go's assembler
//     doesn't have. a·i has degree at most 6, so each 16-bit product holds it
//     in its low byte, and UZP1 gathers those bytes;
//   - the product p reduces by x^4 = x + 1: with h = p>>4, the table is
//     p&0x0f ^ h ^ 2h, as h·x^4 = h·x + h.
//
// Nothing here depends on the value of an element, only on where it is.
func genPrepare16(e *emitter) {
	f := e.text("prepare16Tables", "elems", "out", "n")

	e.load(f, "elems", pElems)
	e.load(f, "out", pOut)
	e.load(f, "n", pCount)

	done, loop := e.fresh("done"), e.fresh("loop")

	e.cbz(pCount, done, "the number of elements is public")
	e.opf("MOVD $%#x, R3", indexLow)
	e.opf("MOVD $%#x, R4", indexHigh)
	e.opf("VMOV R3, V%d.D[0]", pIndex)
	e.opf("VMOV R4, V%d.D[1]", pIndex)
	e.opf("VMOVI $%#x, V%d.B16", gf16Mask, pMask)

	e.label(loop)
	e.opf("VLD1R.P 1(%s), [%s]", pElems, vb(pElem))
	e.pmull(pIndex, pElem, pLow)
	e.pmull2(pIndex, pElem, pHigh)
	e.opf("VUZP1 %s, %s, %s", vb(pHigh), vb(pLow), vb(pTable))
	e.opf("VUSHR $4, %s, %s", vb(pTable), vb(pTop))
	e.opf("VADD %s, %s, %s", vb(pTop), vb(pTop), vb(pFold))
	e.veor(pTop, pFold, pFold)
	e.opf("VAND %s, %s, %s", vb(pMask), vb(pTable), vb(pTable))
	e.veor(pFold, pTable, pTable)
	e.opf("FMOVQ.P %s, %d(%s)", fq(pTable), vectorLen, pOut)
	e.opf("SUBS $1, %s, %s", pCount, pCount)
	e.b("NE", loop, "the number of elements is public")

	e.label(done)
	e.opf("RET")
}
