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
	shiftLoad func(s *qsState, rows, w *byte, first, nst, prove int)
	fold      func(work *byte, acc *[8][32]byte)
	horner    func(rows *byte, ell int, pts *[4][32]byte, d, delta, work *byte)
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
	switch {
	case lambda == 128 && prove:
		return qsStages{qsFwd128P, qsInv128P, qsKeys128, qsKeysEM128, qsShiftLoad128, qsFold128, qsHorner128P}
	case lambda == 128:
		return qsStages{qsFwd128V, qsInv128V, qsKeys128, qsKeysEM128, qsShiftLoad128, qsFold128, qsHorner128V}
	case lambda == 192 && prove:
		return qsStages{qsFwd192P, qsInv192P, qsKeys192, qsKeysEM192, qsShiftLoad192, qsFold192, qsHorner192P}
	case lambda == 192:
		return qsStages{qsFwd192V, qsInv192V, qsKeys192, qsKeysEM192, qsShiftLoad192, qsFold192, qsHorner192V}
	case prove:
		return qsStages{qsFwd256P, qsInv256P, qsKeys256, qsKeysEM256, qsShiftLoad256, qsFold256, qsHorner256P}
	default:
		return qsStages{qsFwd256V, qsInv256V, qsKeys256, qsKeysEM256, qsShiftLoad256, qsFold256, qsHorner256V}
	}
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
	lb := p.LambdaBytes

	var y [hornerStreams]gf.Elem

	for i := range y {
		y[i] = gf.Load(p.Lambda, scratch[i*hornerRecBytes+hornerAccOff:])
	}

	// y[2] and y[3] were evaluated at the square roots of the points, so that
	// their squares are the sums of the squared rows.
	y[2], y[3] = q.mul(y[2], y[2]), q.mul(y[3], y[3])

	r0sM, r1tM := loadElem(p.Lambda, &s.r0sM), loadElem(p.Lambda, &s.r1tM)
	plain := xorElem(q.mul(r0sM, y[0]), q.mul(r1tM, y[1]))
	squared := xorElem(q.mul(r0sM, y[2]), q.mul(r1tM, y[3]))

	var a [7]gf.Elem

	if prove {
		a[params.DZK-2], a[params.DZK-1] = squared, plain
	} else {
		a[0] = xorElem(q.mul(squared, loadElem(p.Lambda, &s.deltaPow[5])), q.mul(plain, loadElem(p.Lambda, &s.deltaPow[6])))
	}

	// The first two key bits form the first constraint.
	t0, t1 := gf.Load(p.Lambda, rows), gf.Load(p.Lambda, rows[lb:])
	prod := q.mul(t0, t1)
	weight0 := loadElem(p.Lambda, &s.weight[0])

	if prove {
		m1, m0 := selectMask(w[0], 1), selectMask(w[0], 0)

		var lin gf.Elem
		for j := range lin {
			lin[j] = t0[j]&m1 ^ t1[j]&m0
		}

		a[params.DZK-2] = xorElem(a[params.DZK-2], q.mul(prod, weight0))
		a[params.DZK-1] = xorElem(a[params.DZK-1], q.mul(lin, weight0))
	} else {
		prod = q.mul(prod, loadElem(p.Lambda, &s.deltaPow[5]))
		a[0] = xorElem(a[0], q.mul(prod, weight0))
	}

	for j := range a {
		storeElem(&s.a[j], a[j])
	}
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

	kbase := 1
	if !p.EM {
		kbase += 2*p.SKE + b*(p.Rounds/2)*bl
	}

	k0 := kbase + r*bl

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
