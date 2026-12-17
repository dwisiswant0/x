// Package cpu names the CPU predicates that libfaest uses to pick a tier
// (faest.c:8-55) and holds, for each accelerated tier, the list of features
// that tier needs. The list is the single source for two readers:
//
//   - [Set.Usable] computes the tier's usable predicate from it, so the
//     predicate is never written out a second time;
//   - the assembly generators read [Set.ISAs] as their instruction-set
//     allowlist, so a kernel cannot use an instruction the predicate doesn't
//     check for.
//
// Detection comes from [golang.org/x/sys/cpu]. It honours the cpu.<name>=off
// options of GODEBUG, so GODEBUG=cpu.avx2=off (amd64), or GODEBUG=cpu.aes=off
// or GODEBUG=cpu.sha3=off (arm64), makes the matching tier unusable.
package cpu

import (
	"slices"

	xcpu "golang.org/x/sys/cpu" //nolint:depguard // depguard has no allowlist without a config
)

// feature is one CPU capability a tier needs.
type feature struct {
	// isa names the capability for the generators. On amd64 it is the name
	// that avo prints in a "// Requires:" line. On arm64 it is the x/sys
	// field name without its Has prefix (HasAES, HasPMULL), which the arm64
	// emitter matches against the instructions it emits.
	isa string

	// has points at the x/sys flag, so a read sees the GODEBUG overrides
	// that x/sys applied when the program started.
	has *bool
}

// Set is the list of features one tier needs.
type Set struct {
	features []feature

	// baseline lists the ISA names that the features imply but that the
	// predicate doesn't test, so a generator can allow them without a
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

// AESNI returns the features of the aesni tier, which libfaest names
// x86 && avx2 (faest.c:41-43).
//
// The baseline lists what the kernels may use beyond the features: AVX and
// SSE3 through SSE4.1, which every CPU that reports AVX2 has, and SSE, SSE2
// and CMOV, which every amd64 CPU has. The predicate leaves them out, as
// upstream's does (faest.c:24-25). SSE4.2 is left out of the list as well,
// because the kernels need none of its string or CRC instructions.
func AESNI() Set {
	return Set{
		features: slices.Concat(x86(), avx2()),
		baseline: []string{"SSE", "SSE2", "SSE3", "SSSE3", "SSE4.1", "AVX", "CMOV"},
	}
}

// NEONAES returns the features of the neon_aes tier, which libfaest names
// neon_aes && neon_pmull (faest.c:50-52).
//
// The baseline is Advanced SIMD (ASIMD), which every CPU that Go supports on
// arm64 has. The predicate doesn't test it, and the AES and PMULL instructions
// operate on its registers.
func NEONAES() Set {
	return Set{
		features: slices.Concat(neonAES(), neonPMULL()),
		baseline: []string{"ASIMD"},
	}
}

// NEONSHA3 returns the features of the neon_sha3 tier, which libfaest names
// neon_aes && neon_pmull && neon_sha3 (faest.c:46-49).
//
// The baseline is the same as NEONAES's: Advanced SIMD, which the AES, PMULL
// and SHA3 instructions operate on.
func NEONSHA3() Set {
	return Set{
		features: slices.Concat(neonAES(), neonPMULL(), neonSHA3()),
		baseline: []string{"ASIMD"},
	}
}

// x86 is the upstream predicate of the same name (faest.c:24-25).
func x86() []feature {
	return []feature{
		{isa: "AES", has: &xcpu.X86.HasAES},
		{isa: "PCLMULQDQ", has: &xcpu.X86.HasPCLMULQDQ},
		{isa: "BMI2", has: &xcpu.X86.HasBMI2},
		{isa: "POPCNT", has: &xcpu.X86.HasPOPCNT},
	}
}

// avx2 is faest_runtime_has_avx2. x/sys also requires OS support for AVX state
// (cpu_x86.go), as upstream's cpu.c does.
func avx2() []feature {
	return []feature{{isa: "AVX2", has: &xcpu.X86.HasAVX2}}
}

// neonAES is faest_runtime_has_neon_aes.
func neonAES() []feature {
	return []feature{{isa: "AES", has: &xcpu.ARM64.HasAES}}
}

// neonPMULL is faest_runtime_has_neon_pmull.
func neonPMULL() []feature {
	return []feature{{isa: "PMULL", has: &xcpu.ARM64.HasPMULL}}
}

// neonSHA3 is faest_runtime_has_neon_sha3.
func neonSHA3() []feature {
	return []feature{{isa: "SHA3", has: &xcpu.ARM64.HasSHA3}}
}
