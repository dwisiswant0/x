//nolint:mnd,varnamelen // a generator is made of register numbers, offsets and short operand names
package main

import "fmt"

// An argument of an assembly function. Every function takes its arguments on
// the stack in ABI0, so the generator lays them out and vet's asmdecl check
// compares the names and offsets with the Go declaration.

type argKind int

const (
	kindPtr argKind = iota
	kindInt
	kindU32
	kindSlice
)

type argSpec struct {
	name string
	kind argKind
}

func ptr(name string) argSpec { return argSpec{name, kindPtr} }
func num(name string) argSpec { return argSpec{name, kindInt} }
func u32(name string) argSpec { return argSpec{name, kindU32} }
func slc(name string) argSpec { return argSpec{name, kindSlice} }

// function is an open TEXT block.
type function struct {
	name string
	off  map[string]int
	kind map[string]argKind
	size int
}

// text opens a function with the arguments and no results, and no frame:
// every temporary lives in registers or in the scratch argument.
func (e *emitter) text(name string, args ...argSpec) *function {
	f := &function{name: name, off: map[string]int{}, kind: map[string]argKind{}, size: 0}

	for _, a := range args {
		f.off[a.name] = f.size
		f.kind[a.name] = a.kind

		switch a.kind {
		case kindPtr, kindInt:
			f.size += 8
		case kindU32:
			f.size += 8 // the next argument is aligned to 8 bytes
		case kindSlice:
			f.size += 24
		}
	}

	e.rawf("")
	e.rawf("// func %s(...)", name)
	e.rawf("TEXT ·%s(SB), NOSPLIT, $0-%d", name, f.size)

	return f
}

// arg returns the operand of a pointer, int or uint32 argument.
func (f *function) arg(name string) string {
	return fmt.Sprintf("%s+%d(FP)", name, f.off[name])
}

// base returns the operand of the data pointer of a slice argument.
func (f *function) base(name string) string {
	return fmt.Sprintf("%s_base+%d(FP)", name, f.off[name])
}

// length returns the operand of the length of a slice argument.
func (f *function) length(name string) string {
	return fmt.Sprintf("%s_len+%d(FP)", name, f.off[name]+8)
}

// load writes MOVD of an argument into a register.
func (e *emitter) load(f *function, name, reg string) {
	switch f.kind[name] {
	case kindPtr, kindInt:
		e.opf("MOVD %s, %s", f.arg(name), reg)
	case kindSlice:
		e.opf("MOVD %s, %s", f.base(name), reg)
	case kindU32:
		e.opf("MOVWU %s, %s", f.arg(name), reg)
	}
}

// loadLen writes MOVD of the length of a slice argument into a register.
func (e *emitter) loadLen(f *function, name, reg string) {
	e.opf("MOVD %s, %s", f.length(name), reg)
}

// vb, vs, vd and fq name the views of a vector register.
func vb(n int) string { return fmt.Sprintf("V%d.B16", n) }
func vs(n int) string { return fmt.Sprintf("V%d.S4", n) }
func vd(n int) string { return fmt.Sprintf("V%d.D2", n) }
func fq(n int) string { return fmt.Sprintf("F%d", n) }

// pmull writes the carry-less product of the low 64-bit lanes of a and b to dst,
// or of the high lanes if high is set.
func (e *emitter) pmull(high bool, a, b, dst int) {
	if high {
		e.opf("VPMULL2 %s, %s, V%d.Q1", vd(a), vd(b), dst)

		return
	}

	e.opf("VPMULL V%d.D1, %s, V%d.Q1", a, fmt.Sprintf("V%d.D1", b), dst)
}
