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

// aesniKernels is the one table of the aesni tier. The tier has no
// variable-time kernel (ops.h:268-284), so signing and verifying share it.
// voleFinish stays generic, because voleRows keeps the generic accumulator
// layout.
//
//nolint:gochecknoglobals // the tier tables are read-only values, as upstream's vtables are
var aesniKernels = &kernels{
	scratchNeed:   aesniScratch,
	prgMany:       aes.PRGManyAESNI,
	expandLevel:   aes.ExpandLevelAESNI,
	voleRows:      aes.VoleRowsAESNI,
	voleFinish:    voleFinishGeneric,
	absorb:        keccak.AbsorbAESNI,
	permute:       keccak.PermuteAESNI,
	leafHash:      gf.LeafHashPCLMUL,
	voleHash:      gf.VoleHashPCLMUL,
	lift:          linalg.LiftAESNI,
	gateLabels:    linalg.GateLabelsAESNI,
	qsSetup:       qsSetupAESNI,
	qsHorner:      qsHornerAESNI,
	qsKeySchedule: qsKeyScheduleAESNI,
	qsRound:       qsRoundAESNI,
}

// aesniScratch is the scratch that the aesni kernels need, which is the
// widest of their own.
func aesniScratch(*params.Params) int {
	return max(aes.ScratchAESNI, gf.ScratchPCLMUL, keccak.ScratchAVX2, scratchQS)
}

// archTiers lists the amd64 tiers in the order libfaest picks them
// (faest.c:8-55). The aesni tier is libfaest's x86 && avx2 (faest.c:41-43).
//
//nolint:gochecknoglobals // read-only, as the tier tables are
var archTiers = []*Tier{
	{Name: "aesni", usable: cpu.AESNI().Usable, sign: aesniKernels, verify: aesniKernels},
}
