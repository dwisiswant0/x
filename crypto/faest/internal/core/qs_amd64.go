//go:build !purego

package core

import (
	"go.dw1.io/x/crypto/faest/internal/gf"     //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config
)

// scratchQS is the scratch, in bytes, that the aesni QS kernels use: the
// prepared constants of a call and the polynomials of one S-box. It must match
// scratchQS in _asm/amd64/qs.go, which the tests there check.
const scratchQS = 9984

// The aesni QS kernels are the loops of qs.h whose field arithmetic dominates
// a proof. Each one reduces what it absorbed into s.acc before it returns, as
// the generic kernels do, so a call leaves the state exactly as the generic
// kernel does. Their wrappers do the bookkeeping on the circuit bytes in Go,
// which costs a few XORs per byte against hundreds of field products.

// qsWeights128AESNI and its siblings fill s.weight and s.r0sM, s.r1tM from the
// points of chall2. m is at least 1.
//
//go:noescape
//faest:ct
func qsWeights128AESNI(s *qsState, chall2 []byte, m int, scratch []byte)

//go:noescape
//faest:ct
func qsWeights192AESNI(s *qsState, chall2 []byte, m int, scratch []byte)

//go:noescape
//faest:ct
func qsWeights256AESNI(s *qsState, chall2 []byte, m int, scratch []byte)

// qsHorner128AESNI and its siblings evaluate the ell rows at the 4 points, and
// store the results in y. ell is at least 1.
//
//go:noescape
//faest:ct
func qsHorner128AESNI(pts *[4][32]byte, rows []byte, ell int, y *[4][32]byte, scratch []byte)

//go:noescape
//faest:ct
func qsHorner192AESNI(pts *[4][32]byte, rows []byte, ell int, y *[4][32]byte, scratch []byte)

//go:noescape
//faest:ct
func qsHorner256AESNI(pts *[4][32]byte, rows []byte, ell int, y *[4][32]byte, scratch []byte)

// qsSboxFwd128PAESNI and its siblings absorb the S-box constraints of the n
// bytes at bytes, whose 4 weights are at the indices of widx, and add them to
// s.acc. P is the prover and V the verifier; c, conj and pair are the
// constants of the field. n is at least 1.
//
//go:noescape
//faest:ct
func qsSboxFwd128PAESNI(
	s *qsState, bytes *qsByte, widx *[32][4]uint16, n int,
	c *[17][4]uint64, conj *[8][8][4]uint64, pair *[4][8][4]uint64, scratch []byte,
)

//go:noescape
//faest:ct
func qsSboxFwd128VAESNI(
	s *qsState, bytes *qsByte, widx *[32][4]uint16, n int,
	c *[17][4]uint64, conj *[8][8][4]uint64, pair *[4][8][4]uint64, scratch []byte,
)

//go:noescape
//faest:ct
func qsSboxFwd192PAESNI(
	s *qsState, bytes *qsByte, widx *[32][4]uint16, n int,
	c *[17][4]uint64, conj *[8][8][4]uint64, pair *[4][8][4]uint64, scratch []byte,
)

//go:noescape
//faest:ct
func qsSboxFwd192VAESNI(
	s *qsState, bytes *qsByte, widx *[32][4]uint16, n int,
	c *[17][4]uint64, conj *[8][8][4]uint64, pair *[4][8][4]uint64, scratch []byte,
)

//go:noescape
//faest:ct
func qsSboxFwd256PAESNI(
	s *qsState, bytes *qsByte, widx *[32][4]uint16, n int,
	c *[17][4]uint64, conj *[8][8][4]uint64, pair *[4][8][4]uint64, scratch []byte,
)

//go:noescape
//faest:ct
func qsSboxFwd256VAESNI(
	s *qsState, bytes *qsByte, widx *[32][4]uint16, n int,
	c *[17][4]uint64, conj *[8][8][4]uint64, pair *[4][8][4]uint64, scratch []byte,
)

// qsSboxInv128PAESNI and its siblings absorb the inverse S-box constraints of
// the n bytes at bytes, whose weight is at the index of widx. n is at least 1.
//
//go:noescape
//faest:ct
func qsSboxInv128PAESNI(
	s *qsState, bytes *qsByte, widx *[32]uint16, n int, c *[17][4]uint64, conj *[8][8][4]uint64, scratch []byte,
)

//go:noescape
//faest:ct
func qsSboxInv128VAESNI(
	s *qsState, bytes *qsByte, widx *[32]uint16, n int, c *[17][4]uint64, conj *[8][8][4]uint64, scratch []byte,
)

//go:noescape
//faest:ct
func qsSboxInv192PAESNI(
	s *qsState, bytes *qsByte, widx *[32]uint16, n int, c *[17][4]uint64, conj *[8][8][4]uint64, scratch []byte,
)

//go:noescape
//faest:ct
func qsSboxInv192VAESNI(
	s *qsState, bytes *qsByte, widx *[32]uint16, n int, c *[17][4]uint64, conj *[8][8][4]uint64, scratch []byte,
)

//go:noescape
//faest:ct
func qsSboxInv256PAESNI(
	s *qsState, bytes *qsByte, widx *[32]uint16, n int, c *[17][4]uint64, conj *[8][8][4]uint64, scratch []byte,
)

//go:noescape
//faest:ct
func qsSboxInv256VAESNI(
	s *qsState, bytes *qsByte, widx *[32]uint16, n int, c *[17][4]uint64, conj *[8][8][4]uint64, scratch []byte,
)

// qsKeySched128PAESNI and its siblings absorb the constraints of the n S-boxes
// of the key schedule, whose input bytes are keys[in[k]] and output bytes tmp[k].
// n is at least 1.
//
//go:noescape
//faest:ct
func qsKeySched128PAESNI(s *qsState, in *[64]uint16, n int, conj *[8][8][4]uint64, scratch []byte)

//go:noescape
//faest:ct
func qsKeySched128VAESNI(s *qsState, in *[64]uint16, n int, conj *[8][8][4]uint64, scratch []byte)

//go:noescape
//faest:ct
func qsKeySched192PAESNI(s *qsState, in *[64]uint16, n int, conj *[8][8][4]uint64, scratch []byte)

//go:noescape
//faest:ct
func qsKeySched192VAESNI(s *qsState, in *[64]uint16, n int, conj *[8][8][4]uint64, scratch []byte)

//go:noescape
//faest:ct
func qsKeySched256PAESNI(s *qsState, in *[64]uint16, n int, conj *[8][8][4]uint64, scratch []byte)

//go:noescape
//faest:ct
func qsKeySched256VAESNI(s *qsState, in *[64]uint16, n int, conj *[8][8][4]uint64, scratch []byte)

// qsLinKeys128AESNI and its siblings absorb the linear constraints of the n
// round key bytes at first, with the weights from w, into accumulator 6. n is at
// least 1.
//
//go:noescape
//faest:ct
func qsLinKeys128AESNI(s *qsState, first *qsByte, w *[32]byte, n int, conj *[8][8][4]uint64, scratch []byte)

//go:noescape
//faest:ct
func qsLinKeys192AESNI(s *qsState, first *qsByte, w *[32]byte, n int, conj *[8][8][4]uint64, scratch []byte)

//go:noescape
//faest:ct
func qsLinKeys256AESNI(s *qsState, first *qsByte, w *[32]byte, n int, conj *[8][8][4]uint64, scratch []byte)

// qsLinEM128AESNI and its siblings do the same for the verifier of an EM set,
// whose round keys are the n public bytes at rk, into accumulator 7.
//
//go:noescape
//faest:ct
func qsLinEM128AESNI(s *qsState, rk *byte, w *[32]byte, n int, conj *[8][8][4]uint64, scratch []byte)

//go:noescape
//faest:ct
func qsLinEM192AESNI(s *qsState, rk *byte, w *[32]byte, n int, conj *[8][8][4]uint64, scratch []byte)

//go:noescape
//faest:ct
func qsLinEM256AESNI(s *qsState, rk *byte, w *[32]byte, n int, conj *[8][8][4]uint64, scratch []byte)

// checkScratchQS panics if scratch is shorter than the kernels need.
func checkScratchQS(scratch []byte) {
	if len(scratch) < scratchQS {
		panic("core: scratch is too short")
	}
}

// qsSetupAESNI is qsSetupGeneric with the weights computed in assembly. The
// rest is a few field products, which stay in Go.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func qsSetupAESNI(p *params.Params, s *qsState, chall2 []byte, prove bool, scratch []byte) {
	checkQSSetup(p, s, chall2)
	checkScratchQS(scratch)

	q := newQSMath(p, s, prove)
	m := qsSetupBegin(p, s)

	switch p.Lambda {
	case 128: //nolint:mnd // the supported field sizes
		qsWeights128AESNI(s, chall2, m, scratch)
	case 192: //nolint:mnd // as above
		qsWeights192AESNI(s, chall2, m, scratch)
	default:
		qsWeights256AESNI(s, chall2, m, scratch)
	}

	qsSetupPoints(&q, chall2)
}

// qsHornerAESNI is qsHornerGeneric with the evaluation of the rows in
// assembly. The few products after it stay in Go.
func qsHornerAESNI(p *params.Params, s *qsState, rows, w, d []byte, prove bool, scratch []byte) {
	qsHornerWith(false, p, s, rows, w, d, prove, scratch)
}

// qsHornerWith is qsHornerAESNI, with the kernel of the avx512 tier if wide is
// set. A flag picks it for the reason that qsRoundWith's does. The scratch that
// both need is that of scratchQS: the avx512 kernel lays out that of the vole
// hash, which is smaller.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func qsHornerWith(wide bool, p *params.Params, s *qsState, rows, w, d []byte, prove bool, scratch []byte) {
	checkQSHorner(p, s, rows, w, d, prove)
	checkScratchQS(scratch)

	q := newQSMath(p, s, prove)

	if !prove {
		addDeltaToRows(p, rows, d, q.delta)
	}

	var ys [4][32]byte

	if wide {
		qsHornerKernelAVX512(p.Lambda, &s.pts, rows, p.Ell, &ys, scratch)
	} else {
		qsHornerKernel(p.Lambda, &s.pts, rows, p.Ell, &ys, scratch)
	}

	var y [4]gf.Elem
	for i := range y {
		y[i] = loadElem(p.Lambda, &ys[i])
	}

	qsHornerFinish(&q, rows, w, &y)
}

// qsHornerKernel calls the kernel of lambda.
func qsHornerKernel(lambda int, pts *[4][32]byte, rows []byte, ell int, out *[4][32]byte, scratch []byte) {
	switch lambda {
	case 128: //nolint:mnd // the supported field sizes
		qsHorner128AESNI(pts, rows, ell, out, scratch)
	case 192: //nolint:mnd // as above
		qsHorner192AESNI(pts, rows, ell, out, scratch)
	default:
		qsHorner256AESNI(pts, rows, ell, out, scratch)
	}
}

// qsConstants returns the constants of the field of the set.
func qsConstants(p *params.Params) (*[17][4]uint64, *[8][8][4]uint64, *[4][8][4]uint64) {
	k := params.QSConstants()
	f := p.Lambda/64 - 2 //nolint:mnd // the field index of lambda 128, 192 and 256

	return &k.Const[f], &k.Conjugates[f], &k.PairBits[f]
}

// sboxFwd absorbs the S-box constraints of the first n bytes of state.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func sboxFwd(p *params.Params, s *qsState, widx *[32][4]uint16, n int, prove bool, scratch []byte) {
	c, conj, pair := qsConstants(p)

	switch {
	case p.Lambda == 128 && prove:
		qsSboxFwd128PAESNI(s, &s.state[0], widx, n, c, conj, pair, scratch)
	case p.Lambda == 128: //nolint:mnd // the supported field sizes
		qsSboxFwd128VAESNI(s, &s.state[0], widx, n, c, conj, pair, scratch)
	case p.Lambda == 192 && prove:
		qsSboxFwd192PAESNI(s, &s.state[0], widx, n, c, conj, pair, scratch)
	case p.Lambda == 192: //nolint:mnd // as above
		qsSboxFwd192VAESNI(s, &s.state[0], widx, n, c, conj, pair, scratch)
	case prove:
		qsSboxFwd256PAESNI(s, &s.state[0], widx, n, c, conj, pair, scratch)
	default:
		qsSboxFwd256VAESNI(s, &s.state[0], widx, n, c, conj, pair, scratch)
	}
}

// sboxInv absorbs the inverse S-box constraints of the first n bytes of
// shifted.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func sboxInv(p *params.Params, s *qsState, widx *[32]uint16, n int, prove bool, scratch []byte) {
	c, conj, _ := qsConstants(p)

	switch {
	case p.Lambda == 128 && prove:
		qsSboxInv128PAESNI(s, &s.shifted[0], widx, n, c, conj, scratch)
	case p.Lambda == 128: //nolint:mnd // the supported field sizes
		qsSboxInv128VAESNI(s, &s.shifted[0], widx, n, c, conj, scratch)
	case p.Lambda == 192 && prove:
		qsSboxInv192PAESNI(s, &s.shifted[0], widx, n, c, conj, scratch)
	case p.Lambda == 192: //nolint:mnd // as above
		qsSboxInv192VAESNI(s, &s.shifted[0], widx, n, c, conj, scratch)
	case prove:
		qsSboxInv256PAESNI(s, &s.shifted[0], widx, n, c, conj, scratch)
	default:
		qsSboxInv256VAESNI(s, &s.shifted[0], widx, n, c, conj, scratch)
	}
}

// qsKeyScheduleAESNI is qsKeyScheduleGeneric with the constraints of the
// S-boxes in assembly.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func qsKeyScheduleAESNI(p *params.Params, s *qsState, rows, w []byte, prove bool, scratch []byte) {
	checkQSKeySchedule(p, s, rows, w, prove)
	checkScratchQS(scratch)

	q := newQSMath(p, s, prove)

	expandKeys(&q, p, s, rows, w)

	in := scheduleSboxes(&q, p, s)
	_, conj, _ := qsConstants(p)

	qsKeySchedKernel(p, s, &in, conj, prove, scratch)
}

// qsKeySchedKernel calls the kernel of the set for the prover or the verifier.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func qsKeySchedKernel(
	set *params.Params, s *qsState, in *[64]uint16, conj *[8][8][4]uint64, prove bool, scratch []byte,
) {
	switch {
	case set.Lambda == 128 && prove:
		qsKeySched128PAESNI(s, in, set.SKE, conj, scratch)
	case set.Lambda == 128: //nolint:mnd // the supported field sizes
		qsKeySched128VAESNI(s, in, set.SKE, conj, scratch)
	case set.Lambda == 192 && prove:
		qsKeySched192PAESNI(s, in, set.SKE, conj, scratch)
	case set.Lambda == 192: //nolint:mnd // as above
		qsKeySched192VAESNI(s, in, set.SKE, conj, scratch)
	case prove:
		qsKeySched256PAESNI(s, in, set.SKE, conj, scratch)
	default:
		qsKeySched256VAESNI(s, in, set.SKE, conj, scratch)
	}
}

// linKeys absorbs the linear constraints of the n round key bytes of an AES
// set, or for the verifier of an EM set.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func linKeys(p *params.Params, s *qsState, rkIdx, w0, n int, prove bool, scratch []byte) {
	_, conj, _ := qsConstants(p)
	wp := &s.weight[w0]

	switch {
	case !p.EM && p.Lambda == 128:
		qsLinKeys128AESNI(s, &s.keys[rkIdx], wp, n, conj, scratch)
	case !p.EM && p.Lambda == 192:
		qsLinKeys192AESNI(s, &s.keys[rkIdx], wp, n, conj, scratch)
	case !p.EM:
		qsLinKeys256AESNI(s, &s.keys[rkIdx], wp, n, conj, scratch)
	case prove:
		return
	case p.Lambda == 128: //nolint:mnd // the supported field sizes
		qsLinEM128AESNI(s, &s.rkBytes[rkIdx], wp, n, conj, scratch)
	case p.Lambda == 192: //nolint:mnd // as above
		qsLinEM192AESNI(s, &s.rkBytes[rkIdx], wp, n, conj, scratch)
	default:
		qsLinEM256AESNI(s, &s.rkBytes[rkIdx], wp, n, conj, scratch)
	}
}

// qsRoundAESNI is qsRoundGeneric with the constraints in assembly: the S-boxes,
// the inverse S-boxes and the linear terms. What stays in Go is the work on the
// circuit bytes, which has no field products.
func qsRoundAESNI(
	p *params.Params, s *qsState, rows, w, owfIn, owfOut []byte, b, r int, prove bool, scratch []byte,
) {
	qsRoundWith(false, p, s, rows, w, owfIn, owfOut, b, r, prove, scratch)
}

// qsRoundWith is qsRoundAESNI, with the S-boxes on 4 lanes in the avx512 tier
// if wide is set. The tiers differ in the S-box kernels only, which a flag
// picks, because a call through a function value would make the weights escape
// to the heap.
//
//nolint:cyclop,funlen,mnd,varnamelen // a port of one iteration of qs_encryption
func qsRoundWith(
	wide bool, p *params.Params, s *qsState, rows, w, owfIn, owfOut []byte, b, r int, prove bool, scratch []byte,
) {
	checkQSRound(p, s, rows, w, owfIn, owfOut, b, r, prove)
	checkScratchQS(scratch)

	q := newQSMath(p, s, prove)
	nst := p.NSt
	bl := 4 * nst
	shifts := [4]int{0, 1, 2, 3}

	if nst == 8 {
		shifts = [4]int{0, 1, 3, 4}
	}

	first := (p.LKE + b*p.LEnc) / 8
	k0 := qsRoundBase(p, b, r)

	if r == 0 {
		q.setupBlock(rows, w, owfIn, owfOut, b)

		for i := range bl {
			q.addRoundKey(&s.state[i], &s.in[i], i)
		}
	}

	// The weights of the 4 constraints that go through the S-box of state byte
	// i are those of the bytes of its column and its row's shift.
	var fwd [32][4]uint16

	for i := range bl {
		rp := i % 4
		cc := (i/4 + nst - shifts[rp]) % nst

		for c := range fwd[i] {
			fwd[i][c] = uint16(k0 + 4*cc + (rp+4-c)%4) //nolint:gosec // an index of the 400 weights
		}
	}

	if wide {
		sboxFwdAVX512(p, s, &fwd, bl, prove, scratch)
	} else {
		sboxFwd(p, s, &fwd, bl, prove, scratch)
	}

	if !p.EM || !prove {
		linKeys(p, s, (2*r+1)*bl, k0, bl, prove, scratch)
	}

	for i := range bl {
		if r == p.Rounds/2-1 {
			q.addRoundKey(&s.shifted[i], &s.out[i], p.Rounds*bl+i)
		} else {
			q.qbLoad(&s.shifted[i], rows, w, first+r*bl+i)
		}
	}

	var inv [32]uint16

	for i := range bl {
		rp := i % 4
		cc := (i/4 + shifts[rp]) % nst
		inv[i] = uint16(k0 + 4*cc + rp) //nolint:gosec // as above
	}

	if wide {
		sboxInvAVX512(p, s, &inv, bl, prove, scratch)
	} else {
		sboxInv(p, s, &inv, bl, prove, scratch)
	}

	if r != p.Rounds/2-1 {
		q.mixColumns(r)
	}
}
