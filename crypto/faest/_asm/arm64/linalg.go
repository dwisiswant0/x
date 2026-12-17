//nolint:mnd,varnamelen // the generator is made of register numbers, offsets and short operand names
package main

import "fmt"

// The Method of the Four Russians products of internal/linalg, ported from
// m4r_product (fast/linalg_generic.h:32-83) with a 16-byte W. For one 16-byte
// chunk of the columns it tabulates, for each group of four columns, the 16
// XORs of the chunk of those columns, then adds up for every row the table
// entry that the row's 4 bits of the group select. The matrices are public, so
// the entry that a row selects is a public address; the columns are secret and
// only reach the tables by XOR. The tables hold 16-byte entries.
//
// The registers that both products use:
//
//	R1  the stride of the columns        R2  the number of columns
//	R6  the tables                       R11 the chunk of the first column
//
// The table builder uses V4 to V7 for the 4 columns, V8 to V23 for the entries,
// and the row sums V0 to V3, V4 to V7 as loaded entries.

const (
	m4rEntry = 16 // the bytes of a table entry
	m4rGroup = 16 * m4rEntry
)

// laGen emits the kernels of internal/linalg.
type laGen struct {
	e *emitter
}

// group emits the table of one group of n columns, from the chunk at R13 into
// R15, and moves R13 on to the next group's first column. The entries the
// group's matrix bits can select are those below 2^n. It uses R14.
func (l *laGen) group(n int) {
	e := l.e

	entry := func(i int) int { return 8 + i }

	e.opf("VEOR %s, %s, %s", vb(entry(0)), vb(entry(0)), vb(entry(0)))

	for j := range n {
		e.opf("FMOVQ (R13), %s", fq(entry(1<<j)))

		if j+1 < n {
			e.opf("ADD R1, R13, R13")
		}
	}

	for i := 1; i < 1<<n; i++ {
		low := i & -i

		if i == low {
			continue
		}

		e.opf("VEOR %s, %s, %s", vb(entry(i&(i-1))), vb(entry(low)), vb(entry(i)))
	}

	for i := 0; i < 1<<n; i += 2 {
		e.opf("FSTPQ (%s, %s), %d(R15)", fq(entry(i)), fq(entry(i+1)), m4rEntry*i)
	}

	e.opf("ADD R1, R13, R13")
}

// build emits the tables of the chunk at R11, for R2 columns, into R6.
func (l *laGen) build() {
	e := l.e
	full, partial, built := e.fresh("full"), e.fresh("partial"), e.fresh("built")

	e.opf("MOVD R11, R13")
	e.opf("MOVD R6, R15")
	e.opf("LSR $2, R2, R19")
	e.cbz("R19", partial, "the column count is public")
	e.label(full)
	l.group(4)
	e.opf("ADD $%d, R15, R15", m4rGroup)
	e.opf("SUBS $1, R19, R19")
	e.b("NE", full, "the column count is public")
	e.label(partial)
	e.opf("AND $3, R2, R21")
	e.cbz("R21", built, "the column count is public")

	one, two := e.fresh("one"), e.fresh("two")

	e.opf("CMP $2, R21")
	e.b("LT", one, "the column count is public")
	e.b("EQ", two, "the column count is public")
	l.group(3)
	e.jmp(built)
	e.label(two)
	l.group(2)
	e.jmp(built)
	e.label(one)
	l.group(1)
	e.label(built)
}

// lift emits m4rLiftNEON(columns, stride, ncols, nrows, nchunks, offsets, tables,
// out, outStride): for each chunk of the columns and each row o, 16 bytes of
// out[o*outStride+16*chunk:] that are the XOR of the table entries at the row's
// offsets, which are those of WCRTM4R halved (linalg_generic.h:26-30).
//
//nolint:funlen // the straight-line text of one kernel
func (l *laGen) lift() {
	e := l.e
	fn := e.text("m4rLiftNEON", ptr("columns"), num("stride"), num("ncols"), num("nrows"), num("nchunks"),
		ptr("offsets"), ptr("tables"), ptr("out"), num("outStride"))

	e.load(fn, "columns", "R11")
	e.load(fn, "stride", "R1")
	e.load(fn, "ncols", "R2")
	e.load(fn, "nrows", "R3")
	e.load(fn, "nchunks", "R24")
	e.load(fn, "offsets", "R5")
	e.load(fn, "tables", "R6")
	e.load(fn, "out", "R7")
	e.load(fn, "outStride", "R8")
	e.opf("ADD $3, R2, R25")
	e.opf("LSR $2, R25, R25")
	e.label("chunk")
	l.build()
	e.opf("MOVD R5, R9")
	e.opf("MOVD R7, R12")
	e.opf("MOVD R3, R10")
	e.label("row")

	for a := range 4 {
		e.opf("VEOR %s, %s, %s", vb(a), vb(a), vb(a))
	}

	e.opf("MOVD R25, R19")
	e.opf("CMP $4, R19")
	e.b("LT", "rest", "the group count is public")
	e.label("quad")

	for a := range 4 {
		e.opf("MOVHU.P 2(R9), R%d", 20+a)
		e.opf("ADD R%d>>1, R6, R%d", 20+a, 20+a)
	}

	for a := range 4 {
		e.opf("FMOVQ (R%d), %s", 20+a, fq(4+a))
	}

	for a := range 4 {
		e.opf("VEOR %s, %s, %s", vb(a), vb(4+a), vb(a))
	}

	e.opf("SUB $4, R19, R19")
	e.opf("CMP $4, R19")
	e.b("GE", "quad", "the group count is public")
	e.label("rest")
	e.cbz("R19", "sum", "the group count is public")
	e.opf("MOVHU.P 2(R9), R20")
	e.opf("ADD R20>>1, R6, R20")
	e.opf("FMOVQ (R20), %s", fq(4))
	e.opf("VEOR %s, %s, %s", vb(0), vb(4), vb(0))
	e.opf("SUB $1, R19, R19")
	e.jmp("rest")
	e.label("sum")
	e.opf("VEOR %s, %s, %s", vb(0), vb(1), vb(0))
	e.opf("VEOR %s, %s, %s", vb(2), vb(3), vb(2))
	e.opf("VEOR %s, %s, %s", vb(0), vb(2), vb(0))
	e.opf("FMOVQ %s, (R12)", fq(0))
	e.opf("ADD R8, R12, R12")
	e.opf("SUBS $1, R10, R10")
	e.b("NE", "row", "the row count is public")
	e.opf("ADD $16, R11, R11")
	e.opf("ADD $16, R7, R7")
	e.opf("SUBS $1, R24, R24")
	e.b("NE", "chunk", "the chunk count is public")
	e.opf("RET")
}

// gate emits gateLabels<lambda>NEON(columns, stride, ncols, nrows, gate, rowWords,
// tables, labels): label e of the 32 bytes at labels[32*e:] is the XOR of the
// columns whose bit of row e of g is set. The table entry of a group comes from
// the nibble of the row's matrix, as m4r_entry does (linalg_generic.h:20-23). It
// writes lambda/8 bytes of a label.
//
//nolint:funlen // the straight-line text of one kernel
func (l *laGen) gate(lambda int) {
	e := l.e
	chunks := (lambda/8 + 15) / 16
	fn := e.text(fmt.Sprintf("gateLabels%dNEON", lambda), ptr("columns"), num("stride"), num("ncols"), num("nrows"),
		ptr("gate"), num("rowWords"), ptr("tables"), ptr("labels"))

	e.load(fn, "columns", "R11")
	e.load(fn, "stride", "R1")
	e.load(fn, "ncols", "R2")
	e.load(fn, "nrows", "R3")
	e.load(fn, "gate", "R4")
	e.load(fn, "rowWords", "R5")
	e.load(fn, "tables", "R6")
	e.load(fn, "labels", "R7")
	e.opf("ADD $3, R2, R25")
	e.opf("LSR $2, R25, R25")
	e.opf("MOVD $%d, R24", chunks)
	e.label("chunk")
	l.build()
	e.opf("MOVD R4, R9")
	e.opf("MOVD R7, R12")
	e.opf("MOVD R3, R10")
	e.label("row")

	for a := range 4 {
		e.opf("VEOR %s, %s, %s", vb(a), vb(a), vb(a))
	}

	e.opf("MOVD R25, R19")
	e.opf("MOVD R6, R22")
	e.label("word")
	e.cbz("R19", "sum", "the group count is public")
	e.opf("MOVD.P 8(R9), R20")
	e.opf("CMP $16, R19")
	e.b("LT", "last", "the group count is public")

	for j := range 16 {
		e.opf("UBFX $%d, R20, $4, R21", 4*j)
		e.opf("ADD R21<<4, R22, R21")
		e.opf("FMOVQ %d(R21), %s", j*m4rGroup, fq(4+j%4))
		e.opf("VEOR %s, %s, %s", vb(j%4), vb(4+j%4), vb(j%4))
	}

	e.opf("ADD $%d, R22, R22", 16*m4rGroup)
	e.opf("SUB $16, R19, R19")
	e.jmp("word")
	e.label("last")

	for j := range 15 {
		e.cbz("R19", "sum", "the group count is public")
		e.opf("UBFX $%d, R20, $4, R21", 4*j)
		e.opf("ADD R21<<4, R22, R21")
		e.opf("FMOVQ %d(R21), %s", j*m4rGroup, fq(4+j%4))
		e.opf("VEOR %s, %s, %s", vb(j%4), vb(4+j%4), vb(j%4))
		e.opf("SUB $1, R19, R19")
	}

	e.label("sum")
	e.opf("VEOR %s, %s, %s", vb(0), vb(1), vb(0))
	e.opf("VEOR %s, %s, %s", vb(2), vb(3), vb(2))
	e.opf("VEOR %s, %s, %s", vb(0), vb(2), vb(0))

	if lambda == 192 {
		e.opf("SUBS $1, R24, R13")
		e.cbz("R13", "tail", "the chunk is public")
	}

	e.opf("FMOVQ %s, (R12)", fq(0))
	l.nextRow()

	if lambda == 192 {
		e.jmp("next")
		e.label("tail")
		e.opf("FMOVD %s, (R12)", fq(0))
		l.nextRow()
	}

	e.label("next")
	e.opf("ADD $16, R11, R11")
	e.opf("ADD $16, R7, R7")
	e.opf("SUBS $1, R24, R24")
	e.b("NE", "chunk", "the chunk count is public")
	e.opf("RET")
}

// nextRow advances to the next row of labels, or falls out of the row loop.
func (l *laGen) nextRow() {
	l.e.opf("ADD $32, R12, R12")
	l.e.opf("SUBS $1, R10, R10")
	l.e.b("NE", "row", "the row count is public")
}

// genLinalg writes the kernels of internal/linalg.
func genLinalg(e *emitter) {
	l := &laGen{e: e}

	l.lift()

	for _, lambda := range []int{128, 192, 256} {
		l.gate(lambda)
	}
}
