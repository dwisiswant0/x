//go:build !purego

package cpu

import (
	xcpu "golang.org/x/sys/cpu" //nolint:depguard // depguard has no allowlist without a config
)

// cpuid executes CPUID with the given leaf and sub-leaf. x/sys has the same
// function but doesn't export it, so cpuid_amd64.s copies its implementation
// (cpu_gc_x86.s).
func cpuid(eaxArg, ecxArg uint32) (eax, ebx, ecx, edx uint32)

// leaf7ECX returns the highest valid CPUID leaf and ECX of leaf 7, which is 0
// when the CPU has no leaf 7.
func leaf7ECX() (uint32, uint32) {
	maxLeaf, _, _, _ := cpuid(0, 0) //nolint:dogsled // CPUID returns four registers, and leaf 0 needs one
	if maxLeaf < leaf7 {
		return maxLeaf, 0
	}

	_, _, ecx7, _ := cpuid(leaf7, 0) //nolint:dogsled // CPUID returns four registers, and leaf 7 needs ECX

	return maxLeaf, ecx7
}

// detectVAES reads the VAES bit of CPUID leaf 7 and applies the AVX rule of
// [vaesFrom].
func detectVAES() bool {
	maxLeaf, ecx7 := leaf7ECX()

	return vaesFrom(maxLeaf, ecx7, xcpu.X86.HasAVX)
}
