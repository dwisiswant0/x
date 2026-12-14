// Package ct is the fixture of ctcheck. A function whose name starts with
// Pass must have no finding, and one that starts with Fail must have one.
package ct

import "ctfixture/ct/lib"

// Params is a struct of public sizes.
type Params struct{ Tau, Lambda int }

// PassClean is branch-free.
//
//faest:ct
func PassClean(x, y uint64) uint64 {
	mask := -(x >> 63)

	return (x ^ y) & mask
}

// PassConstLoop runs a constant number of times.
//
//faest:ct
func PassConstLoop(x uint64) uint64 {
	var res uint64

	for i := range uint(32) {
		res ^= (x << i) & -uint64((x>>i)&1)
	}

	return res
}

// PassThreeClause has a constant bound and a constant step.
//
//faest:ct
func PassThreeClause(x uint64) uint64 {
	var res uint64

	for i := uint(0); i < 64; i += 2 {
		res ^= x >> i
	}

	return res
}

// PassPublicLoop is bounded by a parameter whose name starts with lambda.
//
//faest:ct
func PassPublicLoop(x uint64, lambda int) uint64 {
	var res uint64

	for i := range lambda / 8 {
		res ^= x >> (uint(i) & 63)
	}

	return res
}

// PassPublicLocal is bounded by a local that is set once from lambda.
//
//faest:ct
func PassPublicLocal(x uint64, lambda int) uint64 {
	var res uint64

	words := (lambda + 63) / 64

	for i := 0; i < words; i++ {
		res ^= x >> (uint(i) & 63)
	}

	return res
}

// PassMarkedLoop is bounded by a parameter that the doc comment marks.
//
//faest:public count
//faest:ct
func PassMarkedLoop(x uint64, count int) uint64 {
	var res uint64

	for i := range count {
		res += x >> (uint(i) & 63)
	}

	return res
}

// PassMarkedStruct is bounded by fields of a marked parameter.
//
//faest:public p
//faest:ct
func PassMarkedStruct(x uint64, p *Params) uint64 {
	var res uint64

	for i := range p.Tau {
		res += x >> (uint(i) & 63)
	}

	return res
}

// PassCountDown counts down from a public value to another.
//
//faest:public deg
//faest:ct
func PassCountDown(v uint32, deg uint) uint32 {
	for bit := 2 * deg; bit > deg; bit-- {
		v ^= v >> (bit & 31)
	}

	return v
}

// PassCallsAnnotated calls annotated functions of this and of another package.
//
//faest:ct
func PassCallsAnnotated(t *lib.T, x uint64) uint64 {
	return lib.Mix(x) ^ t.Ptr(x) ^ passHelper(x)
}

// PassCallsValueMethod calls a value-receiver method.
//
//faest:ct
func PassCallsValueMethod(t lib.T, x uint64) uint64 {
	return t.Val(x)
}

//go:noinline
//faest:ct
func passHelper(x uint64) uint64 { return x * 3 }

// PassInlined is used only by callers that inline it, and still has a body.
//
//faest:ct
func passInlined(x uint64) uint64 { return x ^ 0x55 }

// UsesInlined keeps passInlined alive. It is not annotated.
func UsesInlined(x uint64) uint64 { return passInlined(x) + 1 }

// FailBranch stores under a secret condition.
//
//faest:ct
func FailBranch(dst *uint64, x uint64) {
	if x&1 == 1 {
		*dst = 1
	}
}

// FailLoop runs for a number of times that nothing marks as public.
//
//faest:ct
func FailLoop(x uint64, n int) uint64 {
	var res uint64

	for i := range n {
		res += x >> (uint(i) & 63)
	}

	return res
}

// FailWhile loops until a secret is used up.
//
//faest:ct
func FailWhile(x uint64) uint64 {
	var res uint64

	for x != 0 {
		res++
		x &= x - 1
	}

	return res
}

// FailInlinedLoop gets a loop with a secret bound from a helper that the
// compiler inlines.
//
//faest:ct
func FailInlinedLoop(x uint64, n int) uint64 { return sumTo(x, n) }

func sumTo(x uint64, n int) uint64 {
	var res uint64

	for i := range n {
		res += x >> (uint(i) & 63)
	}

	return res
}

// FailBounds indexes a slice with a secret.
//
//faest:ct
func FailBounds(table []uint64, i int) uint64 { return table[i] }

// FailCallsPlain calls a function without the annotation.
//
//faest:ct
func FailCallsPlain(x uint64) uint64 { return lib.Plain(x) }

// FailFuncValue calls through a func value.
//
//faest:ct
func FailFuncValue(f func(uint64) uint64, x uint64) uint64 { return f(x) }

// Hasher is an interface for the call below.
type Hasher interface{ Sum(x uint64) uint64 }

// FailInterface calls through an interface.
//
//faest:ct
func FailInterface(h Hasher, x uint64) uint64 { return h.Sum(x) }

// FailGeneric is generic.
//
//faest:ct
func FailGeneric[E ~uint64](x E) E { return x ^ 1 }

// FailUnknownMark marks a name that is no parameter.
//
//faest:public nothing
//faest:ct
func FailUnknownMark(x uint64) uint64 { return x }

// FailBreak leaves a constant loop early, when a secret bit says so.
//
//faest:ct
func FailBreak(dst *uint64, x uint64) {
	for i := range uint(8) {
		if x>>i&1 == 1 {
			break
		}

		*dst++
	}
}

// FailContinue skips the rest of a constant loop's body for a secret bit.
//
//faest:ct
func FailContinue(dst *uint64, x uint64) {
	for i := range uint(8) {
		if x>>i&1 == 1 {
			continue
		}

		*dst++
	}
}

// FailSecretIfInLoop stores under a secret condition inside a constant loop.
//
//faest:ct
func FailSecretIfInLoop(dst *uint64, x uint64) {
	for i := range uint(8) {
		if x>>i&1 == 1 {
			*dst ^= 1
		}
	}
}

// FailHeaderSecret ends a constant loop early through its condition.
//
//faest:ct
func FailHeaderSecret(dst *uint64, x uint64) {
	for i := uint(0); i < 8 && x>>i != 0; i++ {
		*dst++
	}
}

// FailGoto loops backward with a goto, inside a loop with a constant bound.
//
//faest:ct
func FailGoto(dst *uint64, x uint64) {
	for i := range uint(2) {
		count := uint(0)
	again:
		*dst += uint64(i)
		count++

		if x>>count&1 == 1 {
			goto again
		}
	}
}

// FailMisplaced branches on a secret. A directive follows its annotation, so
// the annotation is not the last line of the doc comment.
//
//faest:ct
//go:noinline
func FailMisplaced(dst *uint64, x uint64) {
	if x&1 == 1 {
		*dst = 1
	}
}

// FailHeaderClosure hides a secret backward branch in the range expression of
// a loop over an array, in a function literal that the compiler inlines.
//
//faest:ct
func FailHeaderClosure(dst *uint64, x uint64) {
	for _, v := range func() [1]uint64 {
		n := uint64(0)
	again:
		n++
		if x>>(n&63)&1 == 1 {
			goto again
		}

		return [1]uint64{n}
	}() {
		*dst += v
	}
}

// FailDetached branches on a secret. A blank line separates its annotation
// from the function, so the annotation is not part of the doc comment.
//
//faest:ct

func FailDetached(dst *uint64, x uint64) {
	if x&1 == 1 {
		*dst = 1
	}
}
