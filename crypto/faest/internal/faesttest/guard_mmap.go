//go:build linux || darwin || dragonfly

package faesttest

import (
	"os"
	"syscall"
	"testing"
)

// HasGuardPage reports whether Guarded ends its slice at an inaccessible page.
const HasGuardPage = true

// guarded maps the bytes and the page after them, and makes that page
// inaccessible. The slice ends at the page's first byte, so its start is
// misaligned unless size is a multiple of the word size.
func guarded(tb testing.TB, size int) []byte {
	tb.Helper()

	page := os.Getpagesize()
	total := (size+page-1)/page*page + page

	mem, err := syscall.Mmap(-1, 0, total, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE)
	if err != nil {
		tb.Fatalf("faesttest: mmap: %v", err)
	}

	tb.Cleanup(func() {
		err := syscall.Munmap(mem)
		if err != nil {
			tb.Errorf("faesttest: munmap: %v", err)
		}
	})

	err = syscall.Mprotect(mem[total-page:], syscall.PROT_NONE)
	if err != nil {
		tb.Fatalf("faesttest: mprotect: %v", err)
	}

	end := total - page

	return mem[end-size : end : end]
}
