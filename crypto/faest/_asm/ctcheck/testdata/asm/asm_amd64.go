// Package asm is the fixture of ctcheck for assembly files. Its functions
// exist for amd64 only.
package asm

// Unmarked branches on its argument, without a comment that says why.
func Unmarked(x uint64) uint64

// Marked branches on its argument, and the line says that it is public. It is
// annotated, so ctcheck must not look for a Go body.
//
//faest:ct
func Marked(x uint64) uint64

// Macros uses the macros of the header.
func Macros(x uint64) uint64
