//go:build !purego

package core

import (
	"go.dw1.io/x/crypto/faest/internal/aes"    //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/cpu"    //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/gf"     //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/keccak" //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/linalg" //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config
)

// archTiers lists the arm64 tiers in the order libfaest picks them
// (faest.c:8-55): neon_sha3, which needs the SHA3 instructions on top of those
// of neon_aes, and then neon_aes, which needs the AES and PMULL instructions.
//
//nolint:gochecknoglobals // read-only, as the tier tables are
var archTiers = []*Tier{neonSHA3, neonAES}

//nolint:gochecknoglobals // read-only, as the tier tables are
var (
	// neonKernels is the table of the neon_aes tier. It has no variable-time
	// kernels, so signing and verifying share it.
	//
	// absorb and permute stay generic. Without the SHA-3 instructions, which
	// the tier does not use, NEON kernels took 483 ns per permutation against
	// 318 ns for the Go code on a Neoverse-N2, so they lost. The neon_sha3
	// tier replaces them.
	neonKernels = &kernels{
		scratchNeed:   neonScratch,
		prgMany:       aes.PRGManyNEON,
		expandLevel:   aes.ExpandLevelNEON,
		voleRows:      aes.VoleRowsNEON,
		voleFinish:    voleFinishGeneric,
		absorb:        absorbGeneric,
		permute:       permuteGeneric,
		leafHash:      gf.LeafHashNEON,
		voleHash:      gf.VoleHashNEON,
		lift:          linalg.LiftNEON,
		gateLabels:    linalg.GateLabelsNEON,
		qsSetup:       qsSetupNEON,
		qsHorner:      qsHornerNEON,
		qsKeySchedule: qsKeyScheduleNEON,
		qsRound:       qsRoundNEON,
	}

	// neonSHA3Kernels is the table of the neon_sha3 tier: that of neon_aes
	// with the Keccak kernels on the SHA3 instructions, as libfaest builds
	// neon_sha3 from the same source as neon_aes with one more define.
	neonSHA3Kernels = func() *kernels {
		k := *neonKernels
		k.absorb = keccak.AbsorbNEONSHA3
		k.permute = keccak.PermuteNEONSHA3

		return &k
	}()

	// neonAES is the neon_aes tier: Advanced SIMD with the AES and PMULL
	// instructions, as libfaest's neon_aes.
	neonAES = &Tier{Name: "neon_aes", usable: cpu.NEONAES().Usable, sign: neonKernels, verify: neonKernels}

	// neonSHA3 is the neon_sha3 tier: neon_aes with the SHA3 instructions, as
	// libfaest's neon_sha3.
	neonSHA3 = &Tier{Name: "neon_sha3", usable: cpu.NEONSHA3().Usable, sign: neonSHA3Kernels, verify: neonSHA3Kernels}
)

// neonScratch returns the scratch that the kernels of the neon_aes and neon_sha3
// tiers need for a run of the set p. The Keccak kernels of neon_sha3 need none.
func neonScratch(*params.Params) int {
	return max(aes.ScratchNEON, gf.ScratchNEON, qsScratchNEON)
}
