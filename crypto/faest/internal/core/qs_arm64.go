//go:build !purego

package core

import (
	"encoding/binary"

	"go.dw1.io/x/crypto/faest/internal/aes"    //nolint:depguard // depguard has no allowlist without a config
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
	lb := p.LambdaBytes

	s.acc = [8][32]byte{}
	s.a = [7][32]byte{}

	m := 1 + 2*p.SKE + p.Beta*(p.Rounds/2)*4*p.NSt //nolint:mnd // the weights of a round are those of its 4*nst bytes
	if m > len(s.weight) {
		panic("core: qsSetup has more constraints than weights")
	}

	qsStagesOf(p.Lambda, prove).weights(&chall2[0], &s.weight[0], m, &s.r0sM, &s.r1tM, &scratch[0])

	z0 := gf.Load(p.Lambda, chall2[2*lb:])
	z1 := gf.Elem{binary.LittleEndian.Uint64(chall2[3*lb:])}

	storeElem(&s.pts[0], z0)
	storeElem(&s.pts[1], z1)
	storeElem(&s.pts[2], gf.Sqrt(p.Lambda, z0))
	storeElem(&s.pts[3], gf.Sqrt(p.Lambda, z1))

	if !prove {
		pw := gf.Elem{1}
		for i := range s.deltaPow {
			storeElem(&s.deltaPow[i], pw)
			pw = q.mul(pw, q.delta)
		}
	}
}

// qsKeyScheduleNEON is qsKeyScheduleGeneric with the S-box constraints, which
// are products, in assembly. Loading the key schedule's bytes and finding the
// S-boxes' inputs is the generic kernel's.
//
//nolint:cyclop,funlen,gosec,varnamelen // a port of the cited C, whose names and numbers are kept
func qsKeyScheduleNEON(p *params.Params, s *qsState, rows, w []byte, prove bool, scratch []byte) {
	checkQSKeySchedule(p, s, rows, w, prove)

	if len(scratch) < qsScratchNEON {
		panic("core: qsKeySchedule scratch too short")
	}

	q := newQSMath(p, s, prove)
	lb, nk := p.LambdaBytes, p.NK

	for i := range lb {
		q.qbLoad(&s.keys[i], rows, w, i)
	}

	from := lb

	for word := nk; word < 4*(p.Rounds+1); word++ {
		if aes.KSSubWord(word%nk, nk) {
			for i := range 4 {
				q.qbLoad(&s.keys[4*word+i], rows, w, from+i)
			}

			from += 4
		} else {
			for i := range 4 {
				qbXor(&s.keys[4*word+i], &s.keys[4*(word-nk)+i], &s.keys[4*(word-1)+i])
			}
		}
	}

	// tmp[n] is the input of the S-box of schedule byte n before the affine map
	// is undone, and in[n] the index of the byte the S-box is applied to.
	in := scratch[qsIdxOff : qsIdxOff+64]

	rcon := byte(1)
	n := 0

	for word := nk; n < p.SKE; word++ {
		col := word % nk
		if !aes.KSSubWord(col, nk) {
			continue
		}

		for r := range 4 {
			qbXor(&s.tmp[n], &s.keys[4*word+r], &s.keys[4*(word-nk)+r])

			if r == 0 && col == 0 {
				q.qbXorConst(&s.tmp[n], &s.tmp[n], rcon)
				rcon = xtime(rcon)
			}

			if col == 0 {
				in[n] = byte(4*(word-1) + (r+1)%4)
			} else {
				in[n] = byte(4*(word-1) + r)
			}

			n++
		}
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
