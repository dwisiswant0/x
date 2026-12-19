//go:build amd64 && !purego

package cpu

import (
	"os"
	"strings"
	"testing"

	xcpu "golang.org/x/sys/cpu" //nolint:depguard // depguard has no allowlist without a config
)

// TestLeaf7MatchesXSys compares the CPUID stub with x/sys on the bits that both
// read. It skips when GODEBUG has a cpu. option, which clears flags that the
// stub reads from the hardware.
//
// Bit 10 of leaf 7 ECX, with AVX, is HasVPCLMULQDQ on every host. Bit 8 is
// HasAVX512GFNI, but only on a host with AVX512F, because x/sys reads it only
// there: on the others hasGFNI is the only reader.
func TestLeaf7MatchesXSys(t *testing.T) {
	t.Parallel()

	if strings.Contains(os.Getenv("GODEBUG"), "cpu.") {
		t.Skip("GODEBUG has a cpu. option, which changes the x/sys flags")
	}

	maxLeaf, ecx7 := leaf7ECX()
	if maxLeaf < leaf7 {
		t.Skipf("the highest CPUID leaf is %d, below %d", maxLeaf, leaf7)
	}

	if got, want := ecx7&(1<<10) != 0 && xcpu.X86.HasAVX, xcpu.X86.HasVPCLMULQDQ; got != want {
		t.Errorf("leaf 7 ECX bit 10 with AVX = %t, x/sys HasVPCLMULQDQ = %t", got, want)
	}

	if got, want := hasGFNI, gfniFrom(maxLeaf, ecx7, xcpu.X86.HasAVX); got != want {
		t.Errorf("hasGFNI = %t, gfniFrom of leaf 7 = %t", got, want)
	}

	if xcpu.X86.HasAVX512F {
		if got, want := hasGFNI, xcpu.X86.HasAVX512GFNI; got != want {
			t.Errorf("hasGFNI = %t, x/sys HasAVX512GFNI = %t", got, want)
		}
	}

	t.Logf("leaf 7 ECX = %#x, GFNI = %t, VPCLMULQDQ = %t", ecx7, hasGFNI, xcpu.X86.HasVPCLMULQDQ)
}
