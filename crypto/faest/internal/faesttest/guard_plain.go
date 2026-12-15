//go:build !(linux || darwin || dragonfly)

package faesttest

import "testing"

// HasGuardPage reports whether Guarded ends its slice at an inaccessible page.
const HasGuardPage = false

// guarded is a plain allocation: this system has no mprotect to guard it with.
func guarded(_ testing.TB, size int) []byte {
	return make([]byte, size)
}
