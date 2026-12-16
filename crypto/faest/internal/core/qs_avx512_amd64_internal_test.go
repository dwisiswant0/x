//go:build amd64 && !purego

package core

import (
	"fmt"
	"testing"

	"go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config
)

// TestSboxAVX512Rejects checks that the wrappers of the avx512 S-box kernels
// panic before they call the assembly when the byte count isn't a positive
// multiple of 4 that the state holds, or the scratch is short. The checks run
// first, so the test needs no AVX-512.
//
//nolint:varnamelen // test code uses short names
func TestSboxAVX512Rejects(t *testing.T) {
	t.Parallel()

	set := params.FAEST128f
	scratch := make([]byte, scratchQS512)

	tests := []struct {
		name    string
		n       int
		scratch []byte
	}{
		{"zero bytes", 0, scratch},
		{"negative", -4, scratch},
		{"one byte", 1, scratch},
		{"three bytes", 3, scratch},
		{"six bytes", 6, scratch},
		{"past the state", 36, scratch},
		{"short scratch", 16, scratch[:scratchQS512-1]},
	}

	for _, tc := range tests {
		for _, prove := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/prove=%t", tc.name, prove), func(t *testing.T) {
				t.Parallel()

				for kind, call := range map[string]func(){
					"fwd": func() { sboxFwdAVX512(set, new(qsState), new([32][4]uint16), tc.n, prove, tc.scratch) },
					"inv": func() { sboxInvAVX512(set, new(qsState), new([32]uint16), tc.n, prove, tc.scratch) },
				} {
					if !panics(call) {
						t.Errorf("%s: n=%d with %d bytes of scratch didn't panic", kind, tc.n, len(tc.scratch))
					}
				}
			})
		}
	}
}
