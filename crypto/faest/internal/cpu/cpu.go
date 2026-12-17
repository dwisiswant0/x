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
// GODEBUG=cpu.avx512f=off makes the avx512 and aesni_avx512 tiers unusable and
// leaves vaes_avx2, or aesni on a CPU without VAES. The VAES flag of vaes_avx2
// is the exception to the x/sys fields: x/sys reports VAES only on a CPU with
// AVX-512, so this package reads the bit itself (see hasVAES), and
// GODEBUG=cpu.avx=off clears it.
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

	// option is the name that x/sys takes in GODEBUG=cpu.<option>=off to
	// clear has (cpu_x86.go, cpu_arm64.go). It is not always the lower-case
	// isa: x/sys names the VAES and GFNI flags avx512vaes and avx512gfni, and
	// the VAES flag of vaes_avx2 follows cpu.avx (see [hasVAES]).
	option string

	// has points at the x/sys flag, so a read sees the GODEBUG overrides
	// that x/sys applied when the program started. The VAES flag of
	// vaes_avx2 points at [hasVAES] instead, which this package computes
	// after x/sys has applied them.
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

// VAESAVX2 returns the features of the vaes_avx2 tier, which libfaest names
// x86 && avx2 && vaes && vpclmulqdq (faest.c:34-37). The tier runs AES and
// carry-less multiplication on 256-bit vectors, so it needs none of AVX-512, and
// an Alder Lake or a Zen 3 CPU can run it.
//
// The baseline is that of AESNI. The VAES flag is [hasVAES], whose GODEBUG
// option is "avx", the flag that it is derived from.
func VAESAVX2() Set {
	return Set{
		features: slices.Concat(x86(), avx2(), vaes256()),
		baseline: []string{"SSE", "SSE2", "SSE3", "SSSE3", "SSE4.1", "AVX", "CMOV"},
	}
}

// AESNIAVX512 returns the features of the aesni_avx512 tier, which libfaest
// names x86 && avx512 (faest.c:38-40), where avx512 is F, BW, DQ and VL
// (faest.c:26-27). The list adds AVX2, as AVX512's does.
//
// The baseline is that of AESNI. The tier needs none of the AVX-512 extensions
// that the avx512 tier adds, so a CPU that has only the base four, such as
// Skylake-SP, can run it, and so can one that has the extensions but has
// switched one off through GODEBUG.
func AESNIAVX512() Set {
	return Set{
		features: slices.Concat(x86(), avx2(), avx512Base()),
		baseline: []string{"SSE", "SSE2", "SSE3", "SSSE3", "SSE4.1", "AVX", "CMOV"},
	}
}

// AVX512 returns the features of the avx512 tier, which libfaest names
// x86 && avx512 && vbmi && vbmi2 && vaes && vpclmulqdq && gfni
// (faest.c:29-33), where avx512 is F, BW, DQ and VL (faest.c:26-27). The
// list adds AVX2, because upstream's cpu.c reports AVX-512 only on a CPU that
// has AVX2 (faest.c:23, cpu.c:219-223).
//
// The baseline is that of AESNI. x/sys reports an AVX-512 flag only if the OS
// supports the opmask and ZMM state, as upstream's cpu.c checks: it tests XCR0
// bits 5 to 7, and on Darwin the hw.optional.avx512f sysctl and a kernel of
// 21.3.0 or later instead.
func AVX512() Set {
	return Set{
		features: slices.Concat(x86(), avx2(), avx512Base(), avx512Ext()),
		baseline: []string{"SSE", "SSE2", "SSE3", "SSSE3", "SSE4.1", "AVX", "CMOV"},
	}
}

// x86 is the upstream predicate of the same name (faest.c:24-25).
func x86() []feature {
	return []feature{
		{isa: "AES", option: "aes", has: &xcpu.X86.HasAES},
		{isa: "PCLMULQDQ", option: "pclmulqdq", has: &xcpu.X86.HasPCLMULQDQ},
		{isa: "BMI2", option: "bmi2", has: &xcpu.X86.HasBMI2},
		{isa: "POPCNT", option: "popcnt", has: &xcpu.X86.HasPOPCNT},
	}
}

// avx2 is faest_runtime_has_avx2. x/sys also requires OS support for AVX state
// (cpu_x86.go), as upstream's cpu.c does.
func avx2() []feature {
	return []feature{{isa: "AVX2", option: "avx2", has: &xcpu.X86.HasAVX2}}
}

// vaes256 is faest_runtime_has_vaes and _vpclmulqdq on 256-bit vectors, which
// need AVX but not AVX-512. x/sys reports VPCLMULQDQ as HasVPCLMULQDQ, which it
// sets only with AVX, and VAES not at all, so the VAES flag is [hasVAES]. A
// GODEBUG=cpu.vpclmulqdq=off clears HasVPCLMULQDQ, which the avx512 tier
// follows: see x/sys doDerived.
func vaes256() []feature {
	return []feature{
		{isa: "VAES", option: "avx", has: &hasVAES},
		{isa: "VPCLMULQDQ", option: "vpclmulqdq", has: &xcpu.X86.HasVPCLMULQDQ},
	}
}

// avx512Base is faest_runtime_has_avx512f, _avx512bw, _avx512dq and
// _avx512vl, which upstream's avx512 predicate names (faest.c:26-27).
//
// GODEBUG=cpu.avx512=off doesn't switch a tier off: it clears only x/sys's
// HasAVX512, and not the flags below, which x/sys has already set.
func avx512Base() []feature {
	return []feature{
		{isa: "AVX512F", option: "avx512f", has: &xcpu.X86.HasAVX512F},
		{isa: "AVX512BW", option: "avx512bw", has: &xcpu.X86.HasAVX512BW},
		{isa: "AVX512DQ", option: "avx512dq", has: &xcpu.X86.HasAVX512DQ},
		{isa: "AVX512VL", option: "avx512vl", has: &xcpu.X86.HasAVX512VL},
	}
}

// avx512Ext is faest_runtime_has_avx512vbmi, _avx512vbmi2, _vaes,
// _vpclmulqdq and _gfni, which the avx512 tier needs on top of avx512Base.
func avx512Ext() []feature {
	return []feature{
		{isa: "AVX512VBMI", option: "avx512vbmi", has: &xcpu.X86.HasAVX512VBMI},
		{isa: "AVX512VBMI2", option: "avx512vbmi2", has: &xcpu.X86.HasAVX512VBMI2},
		{isa: "VAES", option: "avx512vaes", has: &xcpu.X86.HasAVX512VAES},
		{isa: "VPCLMULQDQ", option: "avx512vpclmulqdq", has: &xcpu.X86.HasAVX512VPCLMULQDQ},
		{isa: "GFNI", option: "avx512gfni", has: &xcpu.X86.HasAVX512GFNI},
	}
}

// neonAES is faest_runtime_has_neon_aes.
func neonAES() []feature {
	return []feature{{isa: "AES", option: "aes", has: &xcpu.ARM64.HasAES}}
}

// neonPMULL is faest_runtime_has_neon_pmull.
func neonPMULL() []feature {
	return []feature{{isa: "PMULL", option: "pmull", has: &xcpu.ARM64.HasPMULL}}
}

// neonSHA3 is faest_runtime_has_neon_sha3.
func neonSHA3() []feature {
	return []feature{{isa: "SHA3", option: "sha3", has: &xcpu.ARM64.HasSHA3}}
}
