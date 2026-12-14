// Package core is the FAEST protocol: key generation, signing and verifying,
// ported from libfaest's sign.c and the batched headers under fast/. It owns
// the tier table. A tier is a set of kernels, the functions that dominate the
// running time, and the protocol calls them through one kernels value. The
// leaf packages (aes, keccak, gf and linalg) supply the kernels and never
// import core.
package core

import (
	"sync"

	"go.dw1.io/x/crypto/faest/internal/aes"    //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/gf"     //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/keccak" //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/linalg" //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config
)

// kernels holds the functions a tier replaces. Every buffer a kernel takes
// comes from a work value, because a buffer that passes through an indirect
// call escapes to the heap.
//
// The contracts are those of the functions the slots point to in the generic
// tier: aes.PRGMany, aes.ExpandLevel, aes.VoleRows, aes.VoleFinish,
// keccak.Absorb, keccak.Permute, gf.LeafHash, gf.VoleHash, linalg.Lift,
// linalg.GateLabels and the qs* kernels of qs.go.
type kernels struct {
	prgMany func(
		lambda int, iv *[16]byte, keys []byte, keyStride int, tweaks []uint32, out []byte, outStride, outLen int,
	)
	expandLevel func(lambda int, iv *[16]byte, nodes []byte, first uint32, count int)
	voleRows    func(
		lambda int, iv *[16]byte, tweak uint32, seeds []byte, seedStride, nb int, acc []byte, stride int, total []byte,
	)
	voleFinish    func(acc []byte, stride int, columns []byte)
	absorb        func(rate int, states [][25]uint64, data []byte, stride, nblocks int)
	permute       func(states [][25]uint64)
	leafHash      func(lambda int, uhash *[96]byte, x, out []byte)
	voleHash      func(lambda, ell int, chall1, bits, rows []byte, masks *[10][32]byte, out []byte)
	lift          func(p *params.Params, columns []byte, stride int, rows, scratch []byte)
	gateLabels    func(p *params.Params, columns []byte, stride int, labels, scratch []byte)
	qsSetup       func(p *params.Params, s *qsState, chall2 []byte, prove bool)
	qsHorner      func(p *params.Params, s *qsState, rows, w, d []byte, prove bool)
	qsKeySchedule func(p *params.Params, s *qsState, rows, w []byte, prove bool)
	qsRound       func(p *params.Params, s *qsState, rows, w, owfIn, owfOut []byte, b, r int, prove bool)
}

// Tier is an implementation of the protocol: one table of kernels for signing
// and one for verifying. The signing table is constant-time everywhere. The
// verifying table may use variable-time kernels, because verifying handles
// only public data. A tier with no variable-time kernels uses one table for
// both.
type Tier struct {
	// Name identifies the tier, as faest_implementation.name does upstream.
	Name string

	usable func() bool
	sign   *kernels
	verify *kernels
}

// Usable reports whether the CPU can run the tier.
func (t *Tier) Usable() bool {
	return t.usable == nil || t.usable()
}

//nolint:gochecknoglobals // the tier tables are read-only values, as upstream's vtables are
var (
	// genericSign is the constant-time table of the generic tier.
	genericSign = &kernels{
		prgMany:       aes.PRGMany,
		expandLevel:   aes.ExpandLevel,
		voleRows:      aes.VoleRows,
		voleFinish:    aes.VoleFinish,
		absorb:        keccak.Absorb,
		permute:       keccak.Permute,
		leafHash:      gf.LeafHash,
		voleHash:      gf.VoleHash,
		lift:          linalg.Lift,
		gateLabels:    linalg.GateLabels,
		qsSetup:       qsSetupGeneric,
		qsHorner:      qsHornerGeneric,
		qsKeySchedule: qsKeyScheduleGeneric,
		qsRound:       qsRoundGeneric,
	}

	// genericVerify is genericSign with the variable-time AES kernels. A
	// verifier only ever sees public keys and seeds.
	genericVerify = &kernels{
		prgMany:       aes.PRGManyVartime,
		expandLevel:   aes.ExpandLevelVartime,
		voleRows:      aes.VoleRowsVartime,
		voleFinish:    aes.VoleFinish,
		absorb:        keccak.Absorb,
		permute:       keccak.Permute,
		leafHash:      gf.LeafHash,
		voleHash:      gf.VoleHash,
		lift:          linalg.Lift,
		gateLabels:    linalg.GateLabels,
		qsSetup:       qsSetupGeneric,
		qsHorner:      qsHornerGeneric,
		qsKeySchedule: qsKeyScheduleGeneric,
		qsRound:       qsRoundGeneric,
	}

	// generic runs on any CPU. libfaest calls it "soft".
	generic = &Tier{Name: "generic", usable: nil, sign: genericSign, verify: genericVerify}
)

// Tiers returns the tiers in the order libfaest picks them (faest.c:8-55),
// with the generic tier last. The tiers a CPU can't run are included, so call
// Usable before using one.
func Tiers() []*Tier {
	return []*Tier{generic}
}

// Default returns the first usable tier of Tiers.
func Default() *Tier {
	return defaultTier()
}

//nolint:gochecknoglobals // a OnceValue, resolved on first use
var defaultTier = sync.OnceValue(func() *Tier {
	for _, t := range Tiers() {
		if t.Usable() {
			return t
		}
	}

	return generic
})
