package cpu

const (
	// leaf7 is the CPUID leaf of the structured extended features.
	leaf7 = 7

	// leaf7VAES is the VAES bit of ECX in leaf 7.
	leaf7VAES = 1 << 9
)

// hasVAES reports whether the CPU runs VAES on 256-bit vectors, which the
// vaes_avx2 tier needs. golang.org/x/sys/cpu reports the VAES bit only as
// HasAVX512VAES, and only on a CPU that has AVX512F, so it can't say it for an
// Alder Lake or a Zen 3 core, which have VAES and no AVX-512. Upstream's cpu.c
// reads the bit for any CPU with AVX, as detectVAES does (cpu.c:206-216).
//
// It is read once, when the package initializes. By then x/sys has applied
// GODEBUG=cpu.avx=off, which therefore turns it off.
//
//nolint:gochecknoglobals // the feature flags of x/sys are globals too, and this one is read through a pointer
var hasVAES = detectVAES()

// vaesFrom reports whether leaf 7 of CPUID, whose ECX is ecx7 and whose highest
// valid leaf is maxLeaf, sets the VAES bit on a CPU that has AVX. The AES-NI
// condition of upstream (cpu.c:206-216) is a separate feature of the tier.
func vaesFrom(maxLeaf, ecx7 uint32, hasAVX bool) bool {
	return hasAVX && maxLeaf >= leaf7 && ecx7&leaf7VAES != 0
}
