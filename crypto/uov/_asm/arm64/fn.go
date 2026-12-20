//nolint:varnamelen // a generator is made of register numbers, offsets and short operand names
package main

import "fmt"

// A function takes its arguments on the stack in ABI0, so the generator lays
// them out and vet's asmdecl check compares the names and offsets with the Go
// declaration. Every argument is a pointer or an int of 8 bytes.

// function is an open TEXT block.
type function struct {
	name string
	off  map[string]int
	size int
}

// text opens a function with the arguments and no results, and no frame:
// every temporary lives in registers.
func (e *emitter) text(name string, args ...string) *function {
	f := &function{name: name, off: map[string]int{}, size: 0}

	for _, a := range args {
		f.off[a] = f.size
		f.size += 8
	}

	e.rawf("")
	e.rawf("// func %s(...)", name)
	e.rawf("TEXT ·%s(SB), NOSPLIT, $0-%d", name, f.size)

	return f
}

// load writes MOVD of an argument into a register.
func (e *emitter) load(f *function, name, reg string) {
	e.opf("MOVD %s+%d(FP), %s", name, f.off[name], reg)
}

// vb, vb8, vh and fq name the views of a vector register: 16 bytes, the low 8
// bytes, 8 halfwords and the whole register as a plain load or store takes it.
func vb(n int) string  { return fmt.Sprintf("V%d.B16", n) }
func vb8(n int) string { return fmt.Sprintf("V%d.B8", n) }
func vh(n int) string  { return fmt.Sprintf("V%d.H8", n) }
func fq(n int) string  { return fmt.Sprintf("F%d", n) }

// veor writes dst = x ^ y.
func (e *emitter) veor(x, y, dst int) { e.opf("VEOR %s, %s, %s", vb(x), vb(y), vb(dst)) }

// pmull writes to dst the 16-bit products of the 8-bit polynomials of the
// low 8 bytes of x and y, and pmull2 those of the high 8 bytes.
func (e *emitter) pmull(x, y, dst int)  { e.opf("VPMULL %s, %s, %s", vb8(x), vb8(y), vh(dst)) }
func (e *emitter) pmull2(x, y, dst int) { e.opf("VPMULL2 %s, %s, %s", vb(x), vb(y), vh(dst)) }
