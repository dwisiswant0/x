//go:build !purego

package core

import (
	"go.dw1.io/x/crypto/faest/internal/aes"    //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/cpu"    //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/gf"     //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/linalg" //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config
)

// archTiers lists the arm64 tiers in the order libfaest picks them
// (faest.c:8-55): neon_aes, which needs the AES and PMULL instructions.
//
//nolint:gochecknoglobals // read-only, as the tier tables are
var archTiers = []*Tier{neonAES}

//nolint:gochecknoglobals // read-only, as the tier tables are
var (
	// neonKernels is the table of the neon_aes tier. It has no variable-time
	// kernels, so signing and verifying share it.
	//
	// absorb and permute stay generic. Without the SHA-3 instructions, which
	// the tier does not use, NEON kernels took 483 ns per permutation against
	// 318 ns for the Go code on a Neoverse-N2, so they lost.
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

	// neonAES is the neon_aes tier: Advanced SIMD with the AES and PMULL
	// instructions, as libfaest's neon_aes.
	neonAES = &Tier{Name: "neon_aes", usable: cpu.NEONAES().Usable, sign: neonKernels, verify: neonKernels}
)

// neonScratch returns the scratch that the kernels of the neon_aes tier need
// for a run of the set p.
func neonScratch(*params.Params) int {
	return max(aes.ScratchNEON, gf.ScratchNEON, qsScratchNEON)
}
