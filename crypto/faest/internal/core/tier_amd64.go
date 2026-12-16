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

// avx512Kernels is the table of the avx512 tier: that of aesni, with the
// kernels that the avx512 files replace as they land. The tier has no
// variable-time kernel either, so signing and verifying share it.
//
//nolint:gochecknoglobals // the tier tables are read-only values, as upstream's vtables are
var avx512Kernels = func() *kernels {
	tbl := *aesniKernels
	tbl.scratchNeed = avx512Scratch
	tbl.absorb, tbl.permute = keccak.AbsorbAVX512, keccak.PermuteAVX512
	tbl.prgMany = aes.PRGManyAVX512
	tbl.expandLevel = aes.ExpandLevelAVX512
	tbl.voleRows = aes.VoleRowsAVX512
	tbl.leafHash, tbl.voleHash = gf.LeafHashAVX512, gf.VoleHashAVX512
	tbl.qsRound = qsRoundAVX512
	tbl.qsHorner = qsHornerAVX512
	tbl.lift = linalg.LiftAVX512

	return &tbl
}()

// avx512Scratch is the scratch that the kernels of the avx512 table need. The
// table still holds aesni kernels, so it covers theirs.
func avx512Scratch(p *params.Params) int {
	return max(aesniScratch(p), keccak.ScratchAVX512, aes.ScratchAVX512, gf.ScratchAVX512,
		scratchQS512, linalg.ScratchAVX512)
}

// vaesAVX2Kernels is the table of the vaes_avx2 tier: that of aesni, with the
// kernels that the vaes_avx2 files replace as they land. libfaest builds the
// tier from vaes_avx2.c, which runs two lanes on ymm registers with VAES and
// VPCLMULQDQ. It has no variable-time kernel either.
//
//nolint:gochecknoglobals // the tier tables are read-only values, as upstream's vtables are
var vaesAVX2Kernels = func() *kernels {
	tbl := *aesniKernels
	tbl.scratchNeed = vaesAVX2Scratch
	tbl.prgMany = aes.PRGManyVAESAVX2
	tbl.expandLevel = aes.ExpandLevelVAESAVX2
	tbl.voleRows = aes.VoleRowsVAESAVX2

	return &tbl
}()

// vaesAVX2Scratch is the scratch that the kernels of the vaes_avx2 table need.
// The table still holds aesni kernels, so it covers theirs.
func vaesAVX2Scratch(p *params.Params) int {
	return max(aesniScratch(p), aes.ScratchVAESAVX2)
}

// aesniAVX512Kernels is the table of the aesni_avx512 tier: that of aesni,
// with the Keccak kernels of the avx512 tier. libfaest builds the tier from
// aesni.c with FAEST_AESNI_AVX512, which swaps in an AVX-512 Keccak and nothing
// else (aesni.c:75-93). The Keccak file needs only AVX512F, so the tier runs on
// a CPU that has the F, BW, DQ and VL of x86 && avx512 and no extension. It has
// no variable-time kernel either.
//
//nolint:gochecknoglobals // the tier tables are read-only values, as upstream's vtables are
var aesniAVX512Kernels = func() *kernels {
	tbl := *aesniKernels
	tbl.scratchNeed = aesniAVX512Scratch
	tbl.absorb, tbl.permute = keccak.AbsorbAVX512, keccak.PermuteAVX512

	return &tbl
}()

// aesniAVX512Scratch is the scratch that the kernels of the aesni_avx512 table
// need, which covers those of aesni and the AVX-512 Keccak.
func aesniAVX512Scratch(p *params.Params) int {
	return max(aesniScratch(p), keccak.ScratchAVX512)
}

// archTiers lists the amd64 tiers in the order libfaest picks them
// (faest.c:8-55). The avx512 tier is libfaest's x86 && avx512 && vbmi && vbmi2
// && vaes && vpclmulqdq && gfni (faest.c:29-33), the vaes_avx2 tier is its
// x86 && avx2 && vaes && vpclmulqdq (faest.c:34-37), the aesni_avx512 tier is
// its x86 && avx512 (faest.c:38-40), and the aesni tier is its x86 && avx2
// (faest.c:41-43).
//
//nolint:gochecknoglobals // read-only, as the tier tables are
var archTiers = []*Tier{
	{Name: "avx512", usable: cpu.AVX512().Usable, sign: avx512Kernels, verify: avx512Kernels},
	{Name: "vaes_avx2", usable: cpu.VAESAVX2().Usable, sign: vaesAVX2Kernels, verify: vaesAVX2Kernels},
	{
		Name: "aesni_avx512", usable: cpu.AESNIAVX512().Usable,
		sign: aesniAVX512Kernels, verify: aesniAVX512Kernels,
	},
	{Name: "aesni", usable: cpu.AESNI().Usable, sign: aesniKernels, verify: aesniKernels},
}
