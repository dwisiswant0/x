package core

import (
	"testing"

	"go.dw1.io/x/crypto/faest/internal/faesttest" //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/params"    //nolint:depguard // depguard has no allowlist without a config
)

// The fuzz targets compare every table of every usable tier with the reference
// on one slot. The fuzzer's bytes pick one of the slot's edge cases, move it to
// a nearby valid shape, and seed the inputs, so that every input is valid and
// the seed corpus is the edge cases themselves. A plain go test runs the seeds.

// fuzzSlot makes the fuzz target of the slot called name.
//
//nolint:varnamelen // test code uses short names and literals
func fuzzSlot(f *testing.F, name string) {
	f.Helper()

	sl := slotByName(f, name)

	for i := range sl.shapes {
		f.Add(uint8(i), uint16(0), uint16(0), uint64(1))
	}

	f.Fuzz(func(t *testing.T, sel uint8, x, y uint16, seed uint64) {
		s := sl.vary(sl.shapes[int(sel)%len(sl.shapes)], x, y)

		for _, tbl := range candidateTables() {
			err := diffSlot(t, sl, s, tbl.k, seed)
			if err != nil {
				t.Fatalf("%s, shape %+v: %v", tbl.name, s, err)
			}
		}
	})
}

// fuzzQS makes the fuzz target of the QS kernel step. The fuzzer picks the set,
// whether it proves or verifies, and for the rounds the block and the round to
// stop at.
//
//nolint:varnamelen // test code uses short names and literals
func fuzzQS(f *testing.F, step qsStep) {
	f.Helper()

	for i := range params.All {
		f.Add(uint8(i), uint16(0), uint16(0), uint64(2))
		f.Add(uint8(i), uint16(1), uint16(1), uint64(2))
	}

	f.Fuzz(func(t *testing.T, sel uint8, x, y uint16, seed uint64) {
		p := params.All[int(sel)%len(params.All)]
		if faesttest.Quick() && p.Tau != 17 {
			t.Skip("quick run: the other sets take too long")
		}

		prove := x&1 == 0
		blk, rnd := int(x>>1)%p.Beta, int(y)%(p.Rounds/2)

		for _, tbl := range candidateTables() {
			err := qsCompare(t, tbl.k, p, prove, seed, step, blk, rnd)
			if err != nil {
				t.Fatalf("%s, %s, prove=%v: %v", tbl.name, p.KeygenName, prove, err)
			}
		}
	})
}

func FuzzKernelPRGMany(f *testing.F)     { fuzzSlot(f, "prgMany") }
func FuzzKernelExpandLevel(f *testing.F) { fuzzSlot(f, "expandLevel") }
func FuzzKernelVoleRows(f *testing.F)    { fuzzSlot(f, "voleRows") }
func FuzzKernelVoleFinish(f *testing.F)  { fuzzSlot(f, "voleFinish") }
func FuzzKernelAbsorb(f *testing.F)      { fuzzSlot(f, "absorb") }
func FuzzKernelPermute(f *testing.F)     { fuzzSlot(f, "permute") }
func FuzzKernelLeafHash(f *testing.F)    { fuzzSlot(f, "leafHash") }
func FuzzKernelVoleHash(f *testing.F)    { fuzzSlot(f, "voleHash") }
func FuzzKernelLift(f *testing.F)        { fuzzSlot(f, "lift") }
func FuzzKernelGateLabels(f *testing.F)  { fuzzSlot(f, "gateLabels") }

func FuzzKernelQSSetup(f *testing.F)       { fuzzQS(f, qsSetupStep) }
func FuzzKernelQSHorner(f *testing.F)      { fuzzQS(f, qsHornerStep) }
func FuzzKernelQSKeySchedule(f *testing.F) { fuzzQS(f, qsKeyScheduleStep) }
func FuzzKernelQSRound(f *testing.F)       { fuzzQS(f, qsRoundStep) }
