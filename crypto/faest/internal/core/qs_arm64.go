//go:build !purego

package core

import (
	"go.dw1.io/x/crypto/faest/internal/gf"     //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config
)

// The QuickSilver kernels of the neon_aes tier. A round of the circuit is a
// sequence of assembly stages, one for each step of qs.h that does field
// arithmetic, so that a stage can be tested and profiled by itself. They add
// their products unreduced to 8 accumulators in the scratch, and qsFold reduces
// them into qsState.acc once for the round. The generator is _asm/arm64/qs.go.

// qsScratchNEON is the scratch of a round: the work area of the stages, which
// holds the accumulators, the operands in the form that the products use, and
// the elements of one byte's polynomials. The generator checks that every stage
// fits (qsWorkMax in _asm/arm64/qs.go).
const qsScratchNEON = 14 * 1024

// qsIdxOff is where the key schedule leaves, in the scratch, the indices of the
// bytes that its S-boxes take. They are public, and an array on the stack would
// escape to the heap, because the stages are called through func values.
const qsIdxOff = qsScratchNEON - 64

// qsAccBytes is the size of the 8 accumulators at the start of the scratch,
// which a round clears.
const qsAccBytes = 8 * 144

// The record of a Horner stream in the scratch, as the generator lays it out:
// the stream's accumulator, which is its result, is at hornerAccOff.
const (
	hornerRecBytes = 1056
	hornerAccOff   = 1024
	hornerStreams  = 4
)

// qsStages are the stages of one field size and side.
type qsStages struct {
	fwd       func(s *qsState, work *byte, kc *qsConstTable, kj *qsConjTable, kp *qsPairTable, k0, nst int)
	inv       func(s *qsState, work *byte, kc *qsConstTable, kj *qsConjTable, k0, nst int)
	keys      func(s *qsState, work *byte, kj *qsConjTable, k0, nst, keyIdx int)
	keysEM    func(s *qsState, work *byte, kj *qsConjTable, k0, nst, keyIdx int)
	keySched  func(s *qsState, work *byte, kj *qsConjTable, idx *byte, n int)
	shiftLoad func(s *qsState, rows, w *byte, first, nst, prove int)
	fold      func(work *byte, acc *[8][32]byte)
	horner    func(rows *byte, ell int, pts *[4][32]byte, d, delta, work *byte)
	weights   func(chall2 *byte, weight *[32]byte, m int, r0sM, r1tM *[32]byte, work *byte)
}

// The constants of one field size, as params.QS holds them.
type (
	qsConstTable = [17][4]uint64
	qsConjTable  = [8][8][4]uint64
	qsPairTable  = [4][8][4]uint64
)

// qsStagesOf returns the stages of a field size and side.
//
//nolint:mnd // the field sizes are the definition of the supported set
func qsStagesOf(lambda int, prove bool) qsStages {
	var stages qsStages

	switch lambda {
	case 128:
		stages.keys, stages.keysEM, stages.shiftLoad = qsKeys128, qsKeysEM128, qsShiftLoad128
		stages.fold, stages.weights = qsFold128, qsWeights128
		stages.fwd, stages.inv, stages.keySched, stages.horner = qsFwd128V, qsInv128V, qsKS128V, qsHorner128V

		if prove {
			stages.fwd, stages.inv, stages.keySched, stages.horner = qsFwd128P, qsInv128P, qsKS128P, qsHorner128P
		}
	case 192:
		stages.keys, stages.keysEM, stages.shiftLoad = qsKeys192, qsKeysEM192, qsShiftLoad192
		stages.fold, stages.weights = qsFold192, qsWeights192
		stages.fwd, stages.inv, stages.keySched, stages.horner = qsFwd192V, qsInv192V, qsKS192V, qsHorner192V

		if prove {
			stages.fwd, stages.inv, stages.keySched, stages.horner = qsFwd192P, qsInv192P, qsKS192P, qsHorner192P
		}
	default:
		stages.keys, stages.keysEM, stages.shiftLoad = qsKeys256, qsKeysEM256, qsShiftLoad256
		stages.fold, stages.weights = qsFold256, qsWeights256
		stages.fwd, stages.inv, stages.keySched, stages.horner = qsFwd256V, qsInv256V, qsKS256V, qsHorner256V

		if prove {
			stages.fwd, stages.inv, stages.keySched, stages.horner = qsFwd256P, qsInv256P, qsKS256P, qsHorner256P
		}
	}

	return stages
}

// flag returns the argument of an assembly kernel for a public condition.
func flag(cond bool) int {
	if cond {
		return 1
	}

	return 0
}

// first returns the address of the first byte of b, or nil if b is empty.
func first(b []byte) *byte {
	if len(b) == 0 {
		return nil
	}

	return &b[0]
}

// qsSetupNEON is qsSetupGeneric with the weights, the only part that grows with
// the circuit, in assembly. The points and their roots are a few field
// operations.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func qsSetupNEON(p *params.Params, s *qsState, chall2 []byte, prove bool, scratch []byte) {
	checkQSSetup(p, s, chall2)

	if len(scratch) < qsScratchNEON {
		panic("core: qsSetup scratch too short")
	}

	q := newQSMath(p, s, prove)
	m := qsSetupBegin(p, s)

	qsStagesOf(p.Lambda, prove).weights(&chall2[0], &s.weight[0], m, &s.r0sM, &s.r1tM, &scratch[0])
	qsSetupPoints(&q, chall2)
}

// qsKeyScheduleNEON is qsKeyScheduleGeneric with the S-box constraints, which
// are products, in assembly. Loading the key schedule's bytes and finding the
// S-boxes' inputs is the generic kernel's.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func qsKeyScheduleNEON(p *params.Params, s *qsState, rows, w []byte, prove bool, scratch []byte) {
	checkQSKeySchedule(p, s, rows, w, prove)

	if len(scratch) < qsScratchNEON {
		panic("core: qsKeySchedule scratch too short")
	}

	q := newQSMath(p, s, prove)

	expandKeys(&q, p, s, rows, w)

	// The stage reads the indices of the S-boxes' bytes as bytes, which fit
	// because the key schedule has at most 240.
	sboxes := scheduleSboxes(&q, p, s)
	in := scratch[qsIdxOff : qsIdxOff+64]

	for n, idx := range sboxes[:p.SKE] {
		in[n] = byte(idx) //nolint:gosec // an index of the 240 key bytes
	}

	k := params.QSConstants()
	st := qsStagesOf(p.Lambda, prove)

	clear(scratch[:qsAccBytes])
	st.keySched(s, &scratch[0], &k.Conjugates[p.Lambda/64-2], &in[0], p.SKE)
	st.fold(&scratch[0], &s.acc)
}

// qsHornerNEON is qsHornerGeneric: the assembly evaluates the rows at the 4
// points, which is all of the work that grows with the number of rows, and the
// rest is the generic kernel's few products, on the 4 results.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func qsHornerNEON(p *params.Params, s *qsState, rows, w, d []byte, prove bool, scratch []byte) {
	checkQSHorner(p, s, rows, w, d, prove)

	if len(scratch) < qsScratchNEON {
		panic("core: qsHorner scratch too short")
	}

	qsStagesOf(p.Lambda, prove).horner(&rows[0], p.Ell, &s.pts, first(d), &s.delta[0], &scratch[0])

	q := newQSMath(p, s, prove)

	var y [hornerStreams]gf.Elem

	for i := range y {
		y[i] = gf.Load(p.Lambda, scratch[i*hornerRecBytes+hornerAccOff:])
	}

	qsHornerFinish(&q, rows, w, &y)
}

// qsRoundNEON is qsRoundGeneric on the PMULL instructions. The first round of a
// block starts in Go, because it expands the key of an EM set and sets up the
// bytes of the block, which doesn't do enough field arithmetic to matter.
//
//nolint:mnd,varnamelen // one function per round, whose names and numbers are those of qsRoundGeneric
func qsRoundNEON(
	p *params.Params, s *qsState, rows, w, owfIn, owfOut []byte, b, r int, prove bool, scratch []byte,
) {
	checkQSRound(p, s, rows, w, owfIn, owfOut, b, r, prove)

	if len(scratch) < qsScratchNEON {
		panic("core: qsRound scratch too short")
	}

	nst := p.NSt
	bl := 4 * nst //nolint:mnd // a word is 4 bytes
	em, last := flag(p.EM), r == p.Rounds/2-1
	st := qsStagesOf(p.Lambda, prove)
	k := params.QSConstants()
	f := p.Lambda/64 - 2 //nolint:mnd // the index of the field size
	work := &scratch[0]

	k0 := qsRoundBase(p, b, r)

	if r == 0 {
		q := newQSMath(p, s, prove)

		q.setupBlock(rows, w, owfIn, owfOut, b)
		qsAddKey(s, &s.state[0], &s.in[0], bl, 0, em, flag(prove))
	}

	clear(scratch[:qsAccBytes])
	st.fwd(s, work, &k.Const[f], &k.Conjugates[f], &k.PairBits[f], k0, nst)

	switch {
	case !p.EM:
		st.keys(s, work, &k.Conjugates[f], k0, nst, (2*r+1)*bl)
	case !prove:
		st.keysEM(s, work, &k.Conjugates[f], k0, nst, (2*r+1)*bl)
	}

	if last {
		qsAddKey(s, &s.shifted[0], &s.out[0], bl, p.Rounds*bl, em, flag(prove))
	} else {
		start := (p.LKE + b*p.LEnc) / 8 //nolint:mnd // bits to bytes

		st.shiftLoad(s, &rows[0], first(w), start+r*bl, nst, flag(prove))
	}

	st.inv(s, work, &k.Const[f], &k.Conjugates[f], k0, nst)

	if !last {
		qsMix(s, nst)
		qsAddKey(s, &s.state[0], &s.state[0], bl, (2*r+2)*bl, em, flag(prove))
	}

	st.fold(work, &s.acc)
}

// The stages are generated by _asm/arm64 into qs_arm64.s. They read and write
// through the pointers, so qsRoundNEON checks the buffers first.

//go:noescape
//faest:ct
func qsFwd128P(s *qsState, work *byte, kc *qsConstTable, kj *qsConjTable, kp *qsPairTable, k0, nst int)

//go:noescape
//faest:ct
func qsFwd128V(s *qsState, work *byte, kc *qsConstTable, kj *qsConjTable, kp *qsPairTable, k0, nst int)

//go:noescape
//faest:ct
func qsFwd192P(s *qsState, work *byte, kc *qsConstTable, kj *qsConjTable, kp *qsPairTable, k0, nst int)

//go:noescape
//faest:ct
func qsFwd192V(s *qsState, work *byte, kc *qsConstTable, kj *qsConjTable, kp *qsPairTable, k0, nst int)

//go:noescape
//faest:ct
func qsFwd256P(s *qsState, work *byte, kc *qsConstTable, kj *qsConjTable, kp *qsPairTable, k0, nst int)

//go:noescape
//faest:ct
func qsFwd256V(s *qsState, work *byte, kc *qsConstTable, kj *qsConjTable, kp *qsPairTable, k0, nst int)

//go:noescape
//faest:ct
func qsInv128P(s *qsState, work *byte, kc *qsConstTable, kj *qsConjTable, k0, nst int)

//go:noescape
//faest:ct
func qsInv128V(s *qsState, work *byte, kc *qsConstTable, kj *qsConjTable, k0, nst int)

//go:noescape
//faest:ct
func qsInv192P(s *qsState, work *byte, kc *qsConstTable, kj *qsConjTable, k0, nst int)

//go:noescape
//faest:ct
func qsInv192V(s *qsState, work *byte, kc *qsConstTable, kj *qsConjTable, k0, nst int)

//go:noescape
//faest:ct
func qsInv256P(s *qsState, work *byte, kc *qsConstTable, kj *qsConjTable, k0, nst int)

//go:noescape
//faest:ct
func qsInv256V(s *qsState, work *byte, kc *qsConstTable, kj *qsConjTable, k0, nst int)

//go:noescape
//faest:ct
func qsKeys128(s *qsState, work *byte, kj *qsConjTable, k0, nst, keyIdx int)

//go:noescape
//faest:ct
func qsKeys192(s *qsState, work *byte, kj *qsConjTable, k0, nst, keyIdx int)

//go:noescape
//faest:ct
func qsKeys256(s *qsState, work *byte, kj *qsConjTable, k0, nst, keyIdx int)

//go:noescape
//faest:ct
func qsKeysEM128(s *qsState, work *byte, kj *qsConjTable, k0, nst, keyIdx int)

//go:noescape
//faest:ct
func qsKeysEM192(s *qsState, work *byte, kj *qsConjTable, k0, nst, keyIdx int)

//go:noescape
//faest:ct
func qsKeysEM256(s *qsState, work *byte, kj *qsConjTable, k0, nst, keyIdx int)

//go:noescape
//faest:ct
func qsShiftLoad128(s *qsState, rows, w *byte, first, nst, prove int)

//go:noescape
//faest:ct
func qsShiftLoad192(s *qsState, rows, w *byte, first, nst, prove int)

//go:noescape
//faest:ct
func qsShiftLoad256(s *qsState, rows, w *byte, first, nst, prove int)

//go:noescape
//faest:ct
func qsFold128(work *byte, acc *[8][32]byte)

//go:noescape
//faest:ct
func qsFold192(work *byte, acc *[8][32]byte)

//go:noescape
//faest:ct
func qsFold256(work *byte, acc *[8][32]byte)

//go:noescape
//faest:ct
func qsMix(s *qsState, nst int)

//go:noescape
//faest:ct
func qsAddKey(s *qsState, dst, src *qsByte, n, keyIdx, em, prove int)

//go:noescape
//faest:ct
func qsHorner128P(rows *byte, ell int, pts *[4][32]byte, d, delta, work *byte)

//go:noescape
//faest:ct
func qsHorner128V(rows *byte, ell int, pts *[4][32]byte, d, delta, work *byte)

//go:noescape
//faest:ct
func qsHorner192P(rows *byte, ell int, pts *[4][32]byte, d, delta, work *byte)

//go:noescape
//faest:ct
func qsHorner192V(rows *byte, ell int, pts *[4][32]byte, d, delta, work *byte)

//go:noescape
//faest:ct
func qsHorner256P(rows *byte, ell int, pts *[4][32]byte, d, delta, work *byte)

//go:noescape
//faest:ct
func qsHorner256V(rows *byte, ell int, pts *[4][32]byte, d, delta, work *byte)

//go:noescape
//faest:ct
func qsKS128P(s *qsState, work *byte, kj *qsConjTable, idx *byte, n int)

//go:noescape
//faest:ct
func qsKS128V(s *qsState, work *byte, kj *qsConjTable, idx *byte, n int)

//go:noescape
//faest:ct
func qsWeights128(chall2 *byte, weight *[32]byte, m int, r0sM, r1tM *[32]byte, work *byte)

//go:noescape
//faest:ct
func qsKS192P(s *qsState, work *byte, kj *qsConjTable, idx *byte, n int)

//go:noescape
//faest:ct
func qsKS192V(s *qsState, work *byte, kj *qsConjTable, idx *byte, n int)

//go:noescape
//faest:ct
func qsWeights192(chall2 *byte, weight *[32]byte, m int, r0sM, r1tM *[32]byte, work *byte)

//go:noescape
//faest:ct
func qsKS256P(s *qsState, work *byte, kj *qsConjTable, idx *byte, n int)

//go:noescape
//faest:ct
func qsKS256V(s *qsState, work *byte, kj *qsConjTable, idx *byte, n int)

//go:noescape
//faest:ct
func qsWeights256(chall2 *byte, weight *[32]byte, m int, r0sM, r1tM *[32]byte, work *byte)
