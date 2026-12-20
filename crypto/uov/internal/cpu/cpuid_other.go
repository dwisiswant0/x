//go:build !amd64 || purego

package cpu

// detectGFNI reports false: a build without the CPUID stub has no gfni tier.
func detectGFNI() bool { return false }
