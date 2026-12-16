//go:build !amd64 || purego

package cpu

// detectVAES reports false: a build without the CPUID stub has no VAES tier.
func detectVAES() bool { return false }
