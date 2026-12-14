// Package lib holds annotated functions that the fixture calls across a
// package boundary.
package lib

// T carries a value for the method fixtures.
type T struct{ V uint64 }

// Mix is annotated and not inlined, so a caller keeps a call to it.
//
//go:noinline
//faest:ct
func Mix(x uint64) uint64 { return x ^ x>>7 }

// Ptr is a pointer-receiver method.
//
//go:noinline
//faest:ct
func (t *T) Ptr(x uint64) uint64 { return t.V ^ x }

// Val is a value-receiver method.
//
//go:noinline
//faest:ct
func (t T) Val(x uint64) uint64 { return t.V + x }

// Plain is not annotated.
//
//go:noinline
func Plain(x uint64) uint64 { return x + 1 }
