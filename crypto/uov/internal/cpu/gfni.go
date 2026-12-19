package cpu

const (
	// leaf7 is the CPUID leaf of the structured extended features.
	leaf7 = 7

	// leaf7GFNI is the GFNI bit of ECX in leaf 7.
	leaf7GFNI = 1 << 8
)

// hasGFNI reports whether the CPU runs GFNI on 256-bit vectors, which the gfni
// tier needs. golang.org/x/sys/cpu reports the GFNI bit only as
// HasAVX512GFNI, and only on a CPU that has AVX512F, so it can't say it for an
// Alder Lake core, which has GFNI and no AVX-512. rust-uov's gfni
// backends need AVX2 and GFNI (gf.rs:97), and VEX-encoded GFNI needs AVX.
//
// It is read once, when the package initializes. By then x/sys has applied
// GODEBUG=cpu.avx=off, which therefore turns it off.
//
//nolint:gochecknoglobals // the feature flags of x/sys are globals too, and this one is read through a pointer
var hasGFNI = detectGFNI()

// gfniFrom reports whether leaf 7 of CPUID, whose ECX is ecx7 and whose highest
// valid leaf is maxLeaf, sets the GFNI bit on a CPU that has AVX.
func gfniFrom(maxLeaf, ecx7 uint32, hasAVX bool) bool {
	return hasAVX && maxLeaf >= leaf7 && ecx7&leaf7GFNI != 0
}
