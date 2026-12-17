package core

import (
	"testing"

	"go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config
)

// BenchmarkKernel measures every kernel slot on every usable tier, in the sign
// table, as BenchmarkKernel/<slot>/<tier>/<shape>. The tier benchmarks of a
// slot share its shapes, so benchstat can compare a tier with generic. The
// voleRows call ends in a voleFinish, which costs a copy of the accumulator.
// Measurements go to runspace; a run here is a smoke test: -benchtime 1x.
func BenchmarkKernel(b *testing.B) {
	for _, slot := range kernelSlots {
		b.Run(slot.name, func(b *testing.B) {
			for _, tier := range usableTiers() {
				b.Run(tier.Name, func(b *testing.B) {
					for _, shape := range slot.bench {
						b.Run(shape.name, func(b *testing.B) {
							call, _ := slot.prepare(newKenv(b, tier.sign, 1, 2), shape)

							for b.Loop() {
								call()
							}
						})
					}
				})
			}
		})
	}

	benchQSKernels(b)
}

// benchQSKernels runs the benchmarks of the four QS kernels, on a few sets, for
// the prover and the verifier.
func benchQSKernels(b *testing.B) {
	b.Helper()

	steps := []struct {
		name string
		step qsStep
	}{
		{slotQSSetup, qsSetupStep}, {slotQSHorner, qsHornerStep},
		{slotQSKeySchedule, qsKeyScheduleStep}, {slotQSRound, qsRoundStep},
	}

	sets := []*params.Params{params.FAEST128f, params.FAEST256s, params.FAESTEM256f}

	for _, kernel := range steps {
		b.Run(kernel.name, func(b *testing.B) {
			for _, tier := range usableTiers() {
				b.Run(tier.Name, func(b *testing.B) {
					for _, set := range sets {
						for _, prove := range []bool{true, false} {
							if kernel.step == qsKeyScheduleStep && set.EM {
								continue
							}

							name := set.KeygenName + "/verify"
							if prove {
								name = set.KeygenName + "/prove"
							}

							b.Run(name, func(b *testing.B) { benchQS(b, tier.sign, set, prove, kernel.step) })
						}
					}
				})
			}
		})
	}
}

// benchQS times one call of a QS kernel of k, after the kernels that come before
// it have run on the reference table. Round 0 of block 0 is the call of the
// rounds. The state moves on with every call, which costs the same.
//
//nolint:varnamelen // test code uses short names and literals
func benchQS(b *testing.B, k *kernels, p *params.Params, prove bool, step qsStep) {
	b.Helper()

	side := newQSSide(b, genericSign, p, prove, 1, 2)

	// The scratch is that of the table under test, which may need more than the
	// reference table does.
	side.scratch = newKenv(b, k, 1, 2).scratch([]*params.Params{p})

	for _, before := range []qsStep{qsSetupStep, qsHornerStep, qsKeyScheduleStep} {
		if before >= step || before == qsKeyScheduleStep && p.EM {
			continue
		}

		side.call(genericSign, before, 0, 0)
	}

	for b.Loop() {
		side.call(k, step, 0, 0)
	}
}
