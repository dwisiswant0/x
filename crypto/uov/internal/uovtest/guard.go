// Package uovtest holds helpers for the tests of the field kernels. Only
// _test.go files import it.
//
// It is a copy of the guard-page helpers of crypto/faest's internal/faesttest.
package uovtest

import (
	"errors"
	"fmt"
	"runtime"
	"runtime/debug"
	"testing"
)

// Guarded returns size zero bytes whose end touches an inaccessible page, so that
// a kernel that reads or writes one byte past them faults. A kernel under test
// takes its inputs from Guarded: a test that checks only the values an
// out-of-bounds read returns would pass, because the bytes after a Go
// allocation are usually readable. The slice has cap size, and the page after it
// stays inaccessible until the test ends.
//
// Where the system has no guard page (HasGuardPage is false) it is a plain
// allocation, and an over-read is not caught.
func Guarded(tb testing.TB, size int) []byte {
	tb.Helper()

	if size < 0 {
		tb.Fatalf("uovtest: Guarded(%d)", size)
	}

	return guarded(tb, size)
}

// canaryLen is the length of the canaries before and after an output.
const canaryLen = 64

var errCanary = errors.New("canary overwritten")

// canaryByte is the byte at position i of a canary. It varies with i, so that a
// kernel that writes a constant or its own output over it doesn't leave it
// intact by chance.
func canaryByte(pos int) byte {
	return byte(0x5a + 37*pos) //nolint:gosec,mnd // an arbitrary odd step, wrapped on purpose
}

// Canaried returns size zero bytes, between two canaries of 64 bytes each in the
// same allocation, and a function that reports whether they are intact. It
// catches a kernel that writes before or after its output; Guarded catches one
// that reads. check returns nil when both canaries are as they were made, and
// an error that names the first byte that changed otherwise. The slice has cap
// size, so an append reallocates and leaves the canaries alone.
func Canaried(size int) ([]byte, func() error) {
	buf := make([]byte, canaryLen+size+canaryLen)

	for pos := range canaryLen {
		buf[pos] = canaryByte(pos)
		buf[canaryLen+size+pos] = canaryByte(pos)
	}

	check := func() error {
		for pos := range canaryLen {
			if buf[pos] != canaryByte(pos) {
				return fmt.Errorf("%w: byte %d before the output", errCanary, canaryLen-pos)
			}

			if buf[canaryLen+size+pos] != canaryByte(pos) {
				return fmt.Errorf("%w: byte %d past the output", errCanary, pos)
			}
		}

		return nil
	}

	return buf[canaryLen : canaryLen+size : canaryLen+size], check
}

// Faulted runs run and reports whether it touched an inaccessible page, and which
// address. Without it such a touch kills the test binary: the runtime treats a
// fault outside its own memory as fatal unless the goroutine asks for a panic.
// Other panics of run propagate.
func Faulted(run func()) (uintptr, bool) {
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))

	var (
		addr    uintptr
		faulted bool
	)

	func() {
		defer func() {
			rec := recover()
			if rec == nil {
				return
			}

			fault, ok := rec.(interface {
				runtime.Error
				Addr() uintptr
			})
			if !ok {
				panic(rec)
			}

			addr, faulted = fault.Addr(), true
		}()

		run()
	}()

	return addr, faulted
}
