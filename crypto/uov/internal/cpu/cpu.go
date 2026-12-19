// Package cpu holds, for each accelerated tier, the list of CPU features that
// the tier needs. The list is the single source for two readers:
//
//   - [Set.Usable] computes the tier's usable predicate from it, so the
//     predicate is never written out a second time;
//   - the assembly generator reads [Set.ISAs] as its instruction-set
//     allowlist, so a kernel cannot use an instruction that the predicate
//     doesn't check for.
//
// Detection comes from [golang.org/x/sys/cpu]. It honors the cpu.<name>=off
// options of GODEBUG, so GODEBUG=cpu.avx2=off makes the avx2 and gfni tiers
// unusable. The GFNI flag of the gfni tier is the exception to the x/sys
// fields: x/sys reports GFNI only on a CPU with AVX-512, so this package reads
// the bit itself (see hasGFNI), and GODEBUG=cpu.avx=off clears it, which leaves
// the avx2 tier.
package cpu

import (
	"slices"

	xcpu "golang.org/x/sys/cpu" //nolint:depguard // depguard has no allowlist without a config
)

// feature is one CPU capability a tier needs.
type feature struct {
	// isa names the capability for the generator: the name that avo prints in
	// a "// Requires:" line.
	isa string

	// has points at the x/sys flag, so a read sees the GODEBUG overrides that
	// x/sys applied when the program started. The GFNI flag of the gfni tier
	// points at [hasGFNI] instead, which this package computes after x/sys has
	// applied them.
	has *bool
}

// Set is the list of features one tier needs.
type Set struct {
	features []feature

	// baseline lists the ISA names that the features imply but that the
	// predicate doesn't test, so the generator can allow them without a
	// second hand-written list.
	baseline []string
}

// Usable reports whether the CPU has every feature in the set.
func (s Set) Usable() bool {
	for _, f := range s.features {
		if !*f.has {
			return false
		}
	}

	return true
}

// ISAs returns the instruction-set allowlist for the tier's generator: the
// sorted, de-duplicated names of the features and of the baseline they imply.
// Each call returns a new slice.
func (s Set) ISAs() []string {
	isas := slices.Clone(s.baseline)
	for _, f := range s.features {
		isas = append(isas, f.isa)
	}

	slices.Sort(isas)

	return slices.Compact(isas)
}

// AVX2 returns the features of the avx2 tier, which is rust-uov's Avx2Gf16 and
// Avx2Gf256 backends.
//
// x/sys reports AVX2 only if the OS supports the AVX state (cpu_x86.go). The
// baseline is AVX, which every CPU that reports AVX2 has.
func AVX2() Set {
	return Set{
		features: []feature{{isa: "AVX2", has: &xcpu.X86.HasAVX2}},
		baseline: []string{"AVX"},
	}
}

// GFNI returns the features of the gfni tier, which is rust-uov's GfniGf16 and
// GfniGf256 backends. rust-uov enables them when the CPU has AVX2 and GFNI
// (gf.rs:97). The kernels use the VEX forms of the GFNI instructions on 256-bit
// vectors, so the tier needs no AVX-512, and an Alder Lake CPU can
// run it.
//
// The baseline is that of AVX2. The GFNI flag is [hasGFNI]: it follows AVX, so
// GODEBUG=cpu.avx=off turns the tier off and leaves avx2.
func GFNI() Set {
	return Set{
		features: []feature{
			{isa: "AVX2", has: &xcpu.X86.HasAVX2},
			{isa: "GFNI", has: &hasGFNI},
		},
		baseline: []string{"AVX"},
	}
}
