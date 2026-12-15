package core

import (
	"bytes"
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"testing"

	"go.dw1.io/x/crypto/faest/internal/faesttest" //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/params"    //nolint:depguard // depguard has no allowlist without a config
)

// The QS kernels keep their results in qsState, so their differential compares
// the whole state after every call, on the reference table and on the table
// under test, as the design of the kernels requires (qs.go).

// The names of the QS kernels, in subtests and benchmarks.
const (
	slotQSSetup       = "qsSetup"
	slotQSHorner      = "qsHorner"
	slotQSKeySchedule = "qsKeySchedule"
	slotQSRound       = "qsRound"
)

// qsStep is a QS kernel, and every one of them when it is qsAll.
type qsStep int

const (
	qsSetupStep qsStep = iota
	qsHornerStep
	qsKeyScheduleStep
	qsRoundStep
	qsAll
)

// qsSide is the proof of one table: a state and the inputs of the kernels, all
// from the same generator seed, so that two sides start out equal. The inputs
// are exactly as long as the checks of qs_check.go need.
type qsSide struct {
	p                                   *params.Params
	prove                               bool
	s                                   *qsState
	scratch                             []byte
	rows, wit, d, owfIn, owfOut, chall2 []byte
}

//nolint:varnamelen // test code uses short names and literals
func newQSSide(tb testing.TB, k *kernels, p *params.Params, prove bool, seed, junk uint64) *qsSide {
	tb.Helper()

	e := newKenv(tb, k, seed, junk)
	side := &qsSide{
		p: p, prove: prove, s: new(qsState), scratch: nil, rows: nil, wit: nil, d: nil, owfIn: nil, owfOut: nil, chall2: nil,
	}
	lb := p.LambdaBytes

	side.rows = e.random(p.Ell * lb)
	side.chall2 = e.random(3*lb + 8)
	side.d = e.random(p.EllBytes)
	side.owfIn = e.random(p.OWFInputLength)
	side.owfOut = e.random(p.OWFOutputLength)
	side.scratch = e.scratch([]*params.Params{p})

	delta := randBytes(e.rng, lb)

	if prove {
		side.wit = e.random(p.EllBytes)
	} else {
		copy(side.s.delta[:], delta)
	}

	return side
}

// call runs one QS kernel of table k on the side.
//
//nolint:varnamelen // test code uses short names and literals
func (q *qsSide) call(k *kernels, step qsStep, b, r int) {
	p, s := q.p, q.s

	switch step {
	case qsSetupStep:
		k.qsSetup(p, s, q.chall2, q.prove, q.scratch)
	case qsHornerStep:
		k.qsHorner(p, s, q.rows, q.wit, q.d, q.prove, q.scratch)
	case qsKeyScheduleStep:
		k.qsKeySchedule(p, s, q.rows, q.wit, q.prove, q.scratch)
	case qsRoundStep:
		k.qsRound(p, s, q.rows, q.wit, q.owfIn, q.owfOut, b, r, q.prove, q.scratch)
	case qsAll:
		panic("qsAll is not a kernel")
	}
}

// qsPair is two sides that run the same proof, one with the reference table and
// one with the table under test.
type qsPair struct {
	ref, got *qsSide
	k        *kernels
	// under is the kernel that runs with k on got, or qsAll for every kernel.
	// The others run with the reference table on both sides.
	under qsStep
}

// step runs one call on both sides and reports whether they still agree: the
// whole state, and the rows, which qsHorner changes for the verifier.
func (pair *qsPair) step(which qsStep, blk, rnd int) error {
	pair.ref.call(genericSign, which, blk, rnd)

	if pair.under == qsAll || pair.under == which {
		pair.got.call(pair.k, which, blk, rnd)
	} else {
		pair.got.call(genericSign, which, blk, rnd)
	}

	switch {
	case *pair.ref.s != *pair.got.s:
		return fmt.Errorf("%w: the state after step %d (block %d, round %d)", errOutput, which, blk, rnd)
	case !bytes.Equal(pair.ref.rows, pair.got.rows):
		return fmt.Errorf("%w: the rows after step %d (block %d, round %d)", errOutput, which, blk, rnd)
	default:
		return nil
	}
}

// qsCompare runs the calls of a proof of p on a side with the reference table
// and on one that runs the kernel under with k, or every kernel if under is
// qsAll, and the others with the reference table. It compares the whole state
// and the rows after every call. It stops after the kernel under, or, for
// qsRoundStep, after round r of block b. With qsAll it runs every round.
//
//nolint:varnamelen // test code uses short names and literals
func qsCompare(tb testing.TB, k *kernels, p *params.Params, prove bool, seed uint64, under qsStep, b, r int) error {
	tb.Helper()

	pair := &qsPair{
		ref: newQSSide(tb, genericSign, p, prove, seed, seed+1), got: newQSSide(tb, k, p, prove, seed, seed+2),
		k: k, under: under,
	}

	steps := []qsStep{qsSetupStep, qsHornerStep}
	if !p.EM {
		steps = append(steps, qsKeyScheduleStep)
	}

	for _, which := range steps {
		err := pair.step(which, 0, 0)
		if err != nil || which == under {
			return err
		}
	}

	if under == qsKeyScheduleStep {
		return nil // an EM set has no key schedule
	}

	return pair.rounds(p, under == qsRoundStep, b, r)
}

// rounds runs every round of every block, and stops after round rnd of block
// blk if stop is set.
func (pair *qsPair) rounds(p *params.Params, stop bool, blk, rnd int) error {
	for curBlk := range p.Beta {
		for curRnd := range p.Rounds / 2 {
			err := pair.step(qsRoundStep, curBlk, curRnd)
			if err != nil || stop && curBlk == blk && curRnd == rnd {
				return err
			}
		}
	}

	return nil
}

//nolint:varnamelen // test code uses short names and literals
func TestKernelsQSDifferential(t *testing.T) {
	t.Parallel()

	for _, p := range params.All {
		if faesttest.Quick() && p.Tau != 17 {
			continue
		}

		for _, prove := range []bool{true, false} {
			for _, tbl := range candidateTables() {
				t.Run(p.KeygenName+"/prove="+strconv.FormatBool(prove)+"/"+tbl.name, func(t *testing.T) {
					t.Parallel()

					err := qsCompare(t, tbl.k, p, prove, 2, qsAll, -1, -1)
					if err != nil {
						t.Error(err)
					}
				})
			}
		}
	}
}

// qsBuf names a buffer that a QS kernel takes.
type qsBuf int

const (
	bufRows qsBuf = iota
	bufWit
	bufD
	bufOwfIn
	bufOwfOut
	bufChall2
	bufCount
)

func (b qsBuf) String() string {
	return [bufCount]string{"rows", "wit", "d", "owfIn", "owfOut", "chall2"}[b]
}

// qsLens holds the length of each buffer that a QS kernel takes.
type qsLens [bufCount]int

// buf returns a zeroed buffer of the length of which.
func (l qsLens) buf(which qsBuf) []byte {
	return make([]byte, l[which])
}

// qsProbe is a call of a QS kernel and the check of its buffers.
type qsProbe struct {
	name string
	// reads lists the buffers that the kernel reads; it doesn't touch the others.
	reads []qsBuf
	run   func(l qsLens) // the generic kernel
	check func(l qsLens) // the check of the kernel
}

// qsProbes returns the probes of the kernels of p, for the first, second and
// last rounds of its first and last blocks. The buffers are zeroed and the state
// is new, because neither affects the extents.
//
//nolint:varnamelen // test code uses short names and literals
func qsProbes(p *params.Params, prove bool) []qsProbe {
	probes := []qsProbe{setupProbe(p, prove), hornerProbe(p, prove)}

	if !p.EM {
		probes = append(probes, keyScheduleProbe(p, prove))
	}

	return append(probes, roundProbes(p, prove)...)
}

// witness returns the prover's witness buffer, and nothing for the verifier,
// who passes nil.
func (l qsLens) witness(prove bool) []byte {
	if !prove {
		return nil
	}

	return l.buf(bufWit)
}

// witnessBufs returns the buffers that hold the witness bytes the kernels load:
// the rows, and for the prover the witness.
func witnessBufs(prove bool) []qsBuf {
	if prove {
		return []qsBuf{bufRows, bufWit}
	}

	return []qsBuf{bufRows}
}

func setupProbe(p *params.Params, prove bool) qsProbe {
	return qsProbe{
		slotQSSetup, []qsBuf{bufChall2},
		func(l qsLens) { qsSetupGeneric(p, new(qsState), l.buf(bufChall2), prove, nil) },
		func(l qsLens) { checkQSSetup(p, new(qsState), l.buf(bufChall2)) },
	}
}

// hornerProbe: the kernel reads d only when verifying.
//
//nolint:varnamelen // test code uses short names and literals
func hornerProbe(p *params.Params, prove bool) qsProbe {
	reads := witnessBufs(prove)
	if !prove {
		reads = append(reads, bufD)
	}

	return qsProbe{
		slotQSHorner, reads,
		func(l qsLens) {
			qsHornerGeneric(p, new(qsState), l.buf(bufRows), l.witness(prove), l.buf(bufD), prove, nil)
		},
		func(l qsLens) { checkQSHorner(p, new(qsState), l.buf(bufRows), l.witness(prove), l.buf(bufD), prove) },
	}
}

func keyScheduleProbe(p *params.Params, prove bool) qsProbe {
	return qsProbe{
		slotQSKeySchedule, witnessBufs(prove),
		func(l qsLens) { qsKeyScheduleGeneric(p, new(qsState), l.buf(bufRows), l.witness(prove), prove, nil) },
		func(l qsLens) { checkQSKeySchedule(p, new(qsState), l.buf(bufRows), l.witness(prove), prove) },
	}
}

// roundProbes returns the probes of qsRound for the first, second and last
// rounds of the first and last blocks.
//
//nolint:varnamelen // test code uses short names and literals
func roundProbes(p *params.Params, prove bool) []qsProbe {
	last := p.Rounds/2 - 1
	picks := [][2]int{{0, 0}, {0, 1}, {0, last}, {p.Beta - 1, 0}, {p.Beta - 1, last - 1}}

	slices.SortFunc(picks, func(a, b [2]int) int { return cmp.Or(cmp.Compare(a[0], b[0]), cmp.Compare(a[1], b[1])) })

	picks = slices.Compact(picks)
	probes := make([]qsProbe, 0, len(picks))

	for _, pick := range picks {
		blk, rnd := pick[0], pick[1]

		// The cipher's block is read by the first round only.
		reads := witnessBufs(prove)
		if rnd == 0 {
			reads = append(reads, bufOwfIn, bufOwfOut)
		}

		probes = append(probes, qsProbe{
			fmt.Sprintf("%s/b%d/r%d", slotQSRound, blk, rnd), reads,
			func(l qsLens) {
				qsRoundGeneric(p, new(qsState), l.buf(bufRows), l.witness(prove), l.buf(bufOwfIn), l.buf(bufOwfOut),
					blk, rnd, prove, nil)
			},
			func(l qsLens) {
				checkQSRound(p, new(qsState), l.buf(bufRows), l.witness(prove), l.buf(bufOwfIn), l.buf(bufOwfOut),
					blk, rnd, prove)
			},
		})
	}

	return probes
}

// qsExtent finds the least length of a buffer that the generic kernel accepts,
// by bisection, because it panics on a shorter one. run takes the length. limit
// must be long enough.
//
//nolint:varnamelen // test code uses short names and literals
func qsExtent(tb testing.TB, limit int, run func(n int)) int {
	tb.Helper()

	if panics(func() { run(limit) }) {
		tb.Fatalf("the generic kernel panics with %d bytes", limit)
	}

	lo, hi := 0, limit // the kernel accepts hi, and rejects every length below lo

	for lo < hi {
		mid := lo + (hi-lo)/2
		if panics(func() { run(mid) }) {
			lo = mid + 1
		} else {
			hi = mid
		}
	}

	return hi
}

// panics reports whether run panics.
func panics(run func()) bool {
	var panicked bool

	func() {
		defer func() { panicked = recover() != nil }()

		run()
	}()

	return panicked
}

// leastLens returns the least length of every buffer of the probe that the
// generic kernel accepts, and zero for the buffers it doesn't read. full holds
// lengths that are long enough.
//
//nolint:varnamelen // test code uses short names and literals
func leastLens(tb testing.TB, probe qsProbe, full qsLens) qsLens {
	tb.Helper()

	var least qsLens

	for _, which := range probe.reads {
		least[which] = qsExtent(tb, full[which], func(n int) {
			// The other buffers are as long as they can be.
			lens := least
			for _, other := range probe.reads {
				lens[other] = full[other]
			}

			lens[which] = n

			probe.run(lens)
		})
	}

	return least
}

// TestQSChecks derives the extents of the buffers of every QS kernel from the
// generic kernel itself, which panics on a buffer that is too short, and checks
// that the check of the kernel accepts those lengths and rejects one byte less
// of any buffer.
//
//nolint:varnamelen // test code uses short names and literals
func TestQSChecks(t *testing.T) {
	t.Parallel()

	for _, p := range params.All {
		if faesttest.Quick() && p.Tau != 17 {
			continue
		}

		for _, prove := range []bool{true, false} {
			t.Run(p.KeygenName+"/prove="+strconv.FormatBool(prove), func(t *testing.T) {
				t.Parallel()

				full := qsLens{
					bufRows: p.Ell * p.LambdaBytes, bufWit: p.EllBytes, bufD: p.EllBytes, bufOwfIn: p.PKLength,
					bufOwfOut: p.PKLength, bufChall2: 3*p.LambdaBytes + 8,
				}

				for _, probe := range qsProbes(p, prove) {
					t.Run(probe.name, func(t *testing.T) {
						t.Parallel()

						checkExtents(t, probe, leastLens(t, probe, full))
					})
				}
			})
		}
	}
}

// checkExtents checks that the check of probe accepts least and rejects every
// buffer of it one byte shorter.
func checkExtents(t *testing.T, probe qsProbe, least qsLens) {
	t.Helper()

	if panics(func() { probe.check(least) }) {
		t.Errorf("the check rejects the extents %v of the generic kernel", least)
	}

	for _, which := range probe.reads {
		if least[which] == 0 {
			continue
		}

		short := least
		short[which]--

		if !panics(func() { probe.check(short) }) {
			t.Errorf("the check accepts a %v of %d bytes, one less than the kernel needs", which, short[which])
		}
	}
}

// TestQSSetupWeights checks that checkQSSetup refuses a set with more
// constraints than qsState has weights, because a tier's assembly writes every
// weight through a pointer.
func TestQSSetupWeights(t *testing.T) {
	t.Parallel()

	wide := *params.FAEST128f
	wide.Beta = 100
	chall2 := make([]byte, 3*wide.LambdaBytes+8)

	if panics(func() { checkQSSetup(params.FAEST128f, new(qsState), chall2) }) {
		t.Fatal("checkQSSetup refuses FAEST-128f")
	}

	if !panics(func() { checkQSSetup(&wide, new(qsState), chall2) }) {
		t.Errorf("checkQSSetup accepts %d constraints for %d weights", qsConstraints(&wide), len(new(qsState).weight))
	}
}

// TestQSChecksVerifierWitness shows that a witness is refused when verifying.
//
//nolint:varnamelen // test code uses short names and literals
func TestQSChecksVerifierWitness(t *testing.T) {
	t.Parallel()

	p := params.FAEST128f
	rows, wit := make([]byte, p.Ell*p.LambdaBytes), make([]byte, p.EllBytes)

	for name, f := range map[string]func(){
		"horner":      func() { checkQSHorner(p, new(qsState), rows, wit, wit, false) },
		"keySchedule": func() { checkQSKeySchedule(p, new(qsState), rows, wit, false) },
		"round":       func() { checkQSRound(p, new(qsState), rows, wit, wit, wit, 0, 0, false) },
		"EM":          func() { checkQSKeySchedule(params.FAESTEM128f, new(qsState), rows, nil, true) },
		"no state":    func() { checkQSSetup(p, nil, rows) },
		"round range": func() { checkQSRound(p, new(qsState), rows, wit, wit, wit, 0, p.Rounds/2, true) },
		"block range": func() { checkQSRound(p, new(qsState), rows, wit, wit, wit, p.Beta, 0, true) },
	} {
		if !panics(f) {
			t.Errorf("%s: no panic", name)
		}
	}
}
