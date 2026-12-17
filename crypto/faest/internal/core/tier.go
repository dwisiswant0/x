// Package core is the FAEST protocol: key generation, signing and verifying,
// ported from libfaest's sign.c and the batched headers under fast/. It owns
// the tier table. A tier is a set of kernels, the functions that dominate the
// running time, and the protocol calls them through one kernels value. The
// leaf packages (aes, keccak, gf and linalg) supply the kernels and never
// import core.
package core

import (
	"slices"
	"sync"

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
// linalg.GateLabels and the qs* kernels of qs.go, each with the trailing
// scratch argument that this type adds.
//
// scratch is the one buffer of a work value that every slot shares. It holds
// at least scratchNeed(p) bytes and at least linalg.ScratchSize(p), which
// linalg.Lift and linalg.GateLabels require of every tier. Its content is
// undefined on entry and on exit, so a kernel keeps nothing in it between
// calls. The kernels run one at a time and share it.
//
// On the signing path, every secret temporary that a non-generic kernel needs
// lives in scratch rather than in its stack frame: round keys, transposed key
// schedules, spilled Keccak states and QS accumulators. Sign wipes scratch with
// the rest of the work value, once per signature. Verify doesn't wipe it. The
// generic kernels ignore scratch, except Lift and GateLabels, which use the
// start of it: it is sized for the widest tier.
type kernels struct {
	// scratchNeed returns the bytes of scratch that the kernels need for a run
	// of the set p. newWork raises it to linalg.ScratchSize(p) when it is less.
	scratchNeed func(p *params.Params) int

	prgMany func(
		lambda int, iv *[16]byte, keys []byte, keyStride int, tweaks []uint32, out []byte, outStride, outLen int,
		scratch []byte,
	)
	expandLevel func(lambda int, iv *[16]byte, nodes []byte, first uint32, count int, scratch []byte)
	voleRows    func(
		lambda int, iv *[16]byte, tweak uint32, seeds []byte, seedStride, nb int, acc []byte, stride int, total,
		scratch []byte,
	)
	voleFinish func(acc []byte, stride int, columns, scratch []byte)
	absorb     func(rate int, states [][25]uint64, data []byte, stride, nblocks int, scratch []byte)
	permute    func(states [][25]uint64, scratch []byte)
	leafHash   func(lambda int, uhash *[96]byte, x, out, scratch []byte)
	voleHash   func(
		lambda, ell int, chall1, bits, rows []byte, masks *[10][32]byte, out, scratch []byte,
	)
	lift          func(p *params.Params, columns []byte, stride int, rows, scratch []byte)
	gateLabels    func(p *params.Params, columns []byte, stride int, labels, scratch []byte)
	qsSetup       func(p *params.Params, s *qsState, chall2 []byte, prove bool, scratch []byte)
	qsHorner      func(p *params.Params, s *qsState, rows, w, d []byte, prove bool, scratch []byte)
	qsKeySchedule func(p *params.Params, s *qsState, rows, w []byte, prove bool, scratch []byte)
	qsRound       func(
		p *params.Params, s *qsState, rows, w, owfIn, owfOut []byte, b, r int, prove bool, scratch []byte,
	)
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
		scratchNeed:   noScratch,
		prgMany:       prgManyGeneric,
		expandLevel:   expandLevelGeneric,
		voleRows:      voleRowsGeneric,
		voleFinish:    voleFinishGeneric,
		absorb:        absorbGeneric,
		permute:       permuteGeneric,
		leafHash:      leafHashGeneric,
		voleHash:      voleHashGeneric,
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
		scratchNeed:   noScratch,
		prgMany:       prgManyVartime,
		expandLevel:   expandLevelVartime,
		voleRows:      voleRowsVartime,
		voleFinish:    voleFinishGeneric,
		absorb:        absorbGeneric,
		permute:       permuteGeneric,
		leafHash:      leafHashGeneric,
		voleHash:      voleHashGeneric,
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
// with the generic tier last. archTiers holds the tiers of the build's
// architecture in that order. The tiers a CPU can't run are included, so call
// Usable before using one.
func Tiers() []*Tier {
	return slices.Concat(archTiers, []*Tier{generic})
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
