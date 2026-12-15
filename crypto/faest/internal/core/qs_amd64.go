//go:build !purego

package core

import (
	"encoding/binary"

	"go.dw1.io/x/crypto/faest/internal/aes"    //nolint:depguard // depguard has no allowlist without a config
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
	lb := p.LambdaBytes

	s.acc = [8][32]byte{}
	s.a = [7][32]byte{}

	m := 1 + 2*p.SKE + p.Beta*(p.Rounds/2)*4*p.NSt //nolint:mnd // the weights of a round are those of its 4*nst bytes

	switch p.Lambda {
	case 128: //nolint:mnd // the supported field sizes
		qsWeights128AESNI(s, chall2, m, scratch)
	case 192: //nolint:mnd // as above
		qsWeights192AESNI(s, chall2, m, scratch)
	default:
		qsWeights256AESNI(s, chall2, m, scratch)
	}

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

// qsHornerAESNI is qsHornerGeneric with the evaluation of the rows in
// assembly. The few products after it stay in Go.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func qsHornerAESNI(p *params.Params, s *qsState, rows, w, d []byte, prove bool, scratch []byte) {
	checkQSHorner(p, s, rows, w, d, prove)
	checkScratchQS(scratch)

	q := newQSMath(p, s, prove)

	if !prove {
		addDeltaToRows(p, rows, d, q.delta)
	}

	var ys [4][32]byte

	qsHornerKernel(p.Lambda, &s.pts, rows, p.Ell, &ys, scratch)

	var y [4]gf.Elem
	for i := range y {
		y[i] = loadElem(p.Lambda, &ys[i])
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

	addFirstConstraint(&q, p, s, rows, w, &a)

	for j := range a {
		storeElem(&s.a[j], a[j])
	}
}

// addDeltaToRows adds delta to each row whose bit of d is set, which is how
// the verifier takes the proof's rows to the points of the keys.
func addDeltaToRows(set *params.Params, rows, d []byte, delta gf.Elem) {
	lambdaBytes := set.LambdaBytes

	for i := range set.Ell {
		mask := -uint64(getBit(d, i))
		row := rows[i*lambdaBytes:][:lambdaBytes]

		for j := range lambdaBytes / 8 {
			v := binary.LittleEndian.Uint64(row[8*j:]) ^ delta[j]&mask
			binary.LittleEndian.PutUint64(row[8*j:], v)
		}
	}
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

// addFirstConstraint adds the constraint of the first two key bits, which are
// the first two rows, to a. w is the witness, which the verifier doesn't have.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func addFirstConstraint(q *qsMath, set *params.Params, s *qsState, rows, w []byte, a *[7]gf.Elem) {
	t0, t1 := gf.Load(set.Lambda, rows), gf.Load(set.Lambda, rows[set.LambdaBytes:])
	prod := q.mul(t0, t1)
	weight0 := loadElem(set.Lambda, &s.weight[0])

	if q.prove {
		m1, m0 := selectMask(w[0], 1), selectMask(w[0], 0)

		var lin gf.Elem
		for j := range lin {
			lin[j] = t0[j]&m1 ^ t1[j]&m0
		}

		a[params.DZK-2] = xorElem(a[params.DZK-2], q.mul(prod, weight0))
		a[params.DZK-1] = xorElem(a[params.DZK-1], q.mul(lin, weight0))

		return
	}

	prod = q.mul(prod, loadElem(set.Lambda, &s.deltaPow[5]))
	a[0] = xorElem(a[0], q.mul(prod, weight0))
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

// expandKeys loads the key bytes that the schedule takes from the witness, and
// derives the others by XOR.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func expandKeys(q *qsMath, p *params.Params, s *qsState, rows, w []byte) {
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
}

// scheduleSboxes sets tmp[n], the input of the S-box of schedule byte n before
// the affine map is undone, and returns in[n], the key byte that the S-box is
// applied to.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func scheduleSboxes(q *qsMath, p *params.Params, s *qsState) [64]uint16 {
	nk := p.NK

	var in [64]uint16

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
				in[n] = uint16(4*(word-1) + (r+1)%4) //nolint:gosec // an index of the 240 key bytes
			} else {
				in[n] = uint16(4*(word-1) + r) //nolint:gosec // as above
			}

			n++
		}
	}

	return in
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
//
//nolint:cyclop,funlen,mnd,varnamelen // a port of one iteration of qs_encryption
func qsRoundAESNI(
	p *params.Params, s *qsState, rows, w, owfIn, owfOut []byte, b, r int, prove bool, scratch []byte,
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

	kbase := 1
	if !p.EM {
		kbase += 2*p.SKE + b*(p.Rounds/2)*bl
	}

	first := (p.LKE + b*p.LEnc) / 8
	k0 := kbase + r*bl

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

	sboxFwd(p, s, &fwd, bl, prove, scratch)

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

	sboxInv(p, s, &inv, bl, prove, scratch)

	if r != p.Rounds/2-1 {
		q.mixColumns(r)
	}
}
