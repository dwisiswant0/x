package uovtest

import (
	"os"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"unsafe"
)

// sink keeps the compiler from dropping a read whose result nobody uses.
//
//nolint:gochecknoglobals // test state
var sink atomic.Uint32

// at returns a pointer to the byte at offset off of b, which may be past its
// end or before its start.
func at(buf []byte, off int) *byte {
	return (*byte)(unsafe.Add(unsafe.Pointer(unsafe.SliceData(buf)), off)) //nolint:gosec // the point of the test
}

// overRead reads the byte after b.
func overRead(buf []byte) byte {
	val := *at(buf, len(buf))
	sink.Store(uint32(val))

	return val
}

func TestGuarded(t *testing.T) {
	t.Parallel()

	page := os.Getpagesize()

	for _, size := range []int{0, 1, 7, 64, page - 1, page, page + 1, 3*page + 5} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			t.Parallel()

			buf := Guarded(t, size)

			if len(buf) != size || cap(buf) != size {
				t.Fatalf("len %d, cap %d, want %d", len(buf), cap(buf), size)
			}

			if !slices.Equal(buf, make([]byte, size)) {
				t.Fatal("the bytes are not zero")
			}

			// Every byte is writable.
			for i := range buf {
				buf[i] = byte(i)
			}

			checkFault(t, buf)
		})
	}
}

// checkFault checks that a read of the byte after buf faults, at that address,
// where the system has a guard page. Elsewhere buf is a plain allocation, and the
// byte after it may be readable or not: on Windows the runtime decommits the
// pages it returns to the OS, so a read of one faults.
func checkFault(t *testing.T, buf []byte) {
	t.Helper()

	if !HasGuardPage {
		return
	}

	addr, faulted := Faulted(func() { overRead(buf) })
	if !faulted {
		t.Fatal("an over-read didn't fault")
	}

	want := uintptr(unsafe.Pointer(at(buf, len(buf)))) //nolint:gosec // the point of the test
	if addr != want {
		t.Errorf("fault at %#x, want the byte after the slice, %#x", addr, want)
	}
}

func TestFaultedPropagates(t *testing.T) {
	t.Parallel()

	defer func() {
		if recover() != "boom" {
			t.Error("Faulted swallowed a panic that is not a fault")
		}
	}()

	Faulted(func() { panic("boom") })
}

func TestCanaried(t *testing.T) {
	t.Parallel()

	const size = 10

	for name, tamper := range map[string]struct {
		fn        func(out []byte)
		wantError bool
	}{
		"intact":        {func([]byte) {}, false},
		"in the output": {func(out []byte) { out[len(out)-1] = 0xff }, false},
		"before":        {func(out []byte) { *at(out, -1) ^= 1 }, true},
		"before, first": {func(out []byte) { *at(out, -canaryLen) = 0 }, true},
		"after":         {func(out []byte) { *at(out, len(out)) ^= 1 }, true},
		"after, last":   {func(out []byte) { *at(out, len(out)+canaryLen-1) = 0 }, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			out, check := Canaried(size)

			if len(out) != size || cap(out) != size {
				t.Fatalf("len %d, cap %d, want %d", len(out), cap(out), size)
			}

			err := check()
			if err != nil {
				t.Fatalf("a fresh canary reports %v", err)
			}

			tamper.fn(out)

			err = check()
			if (err != nil) != tamper.wantError {
				t.Errorf("check() = %v, want an error: %v", err, tamper.wantError)
			}
		})
	}
}
