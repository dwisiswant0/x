package core

import (
	"go.dw1.io/x/crypto/faest/internal/gf"     //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config
)

// qsRun absorbs the whole AES circuit into the proof state and finishes
// the proof coefficients s.a (qs.h:812-960). The rows are the tags of the
// witness bits, v for the prover and q for the verifier. The prover passes its
// witness. The verifier passes delta and d, the correction that turns the
// prover's rows into its own.
//
//nolint:cyclop,varnamelen // a port of the cited C, whose names and numbers are kept
func (w *work) qsRun(prove bool, wit, owfIn, owfOut, chall2, delta, d []byte) {
	p, k, s := w.p, w.k, &w.qs
	rows := w.rows

	if !prove {
		// The bytes above lambda/8 must be zero: a tier may load all 32.
		s.delta = [32]byte{}
		copy(s.delta[:], delta[:p.LambdaBytes])
	}

	k.qsSetup(p, s, chall2, prove, w.scratch)
	k.qsHorner(p, s, rows, wit, d, prove, w.scratch)

	if !p.EM {
		k.qsKeySchedule(p, s, rows, wit, prove, w.scratch)
	}

	for b := range p.Beta {
		for r := range p.Rounds / 2 {
			k.qsRound(p, s, rows, wit, owfIn, owfOut, b, r, prove, w.scratch)
		}
	}

	// The verifier's accumulators 5 to 7 hold the terms of delta^5 to delta^7,
	// which it multiplies by now and adds to the constant term (qs.h:945-949).
	if !prove {
		acc := loadElem(p.Lambda, &s.acc[0])

		for j := 5; j < 8; j++ {
			acc = xorElem(acc, gf.Mul(p.Lambda, loadElem(p.Lambda, &s.acc[j]), loadElem(p.Lambda, &s.deltaPow[j])))
		}

		storeElem(&s.acc[0], acc)
	}

	for j := range s.a {
		if !prove && j > 0 {
			break
		}

		for i := range s.a[j] {
			s.a[j][i] ^= s.acc[j][i]
		}
	}
}

// prove computes the 7 coefficients of the proof, a (proof.h:1-30). The masks
// from the commitment hide them: the masks of the prover are in w.uBar and
// w.vBar, and the rows v in w.rows.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func (w *work) prove(witness, owfIn, owfOut, chall2 []byte, a *[params.DZK][32]byte) {
	lb := w.p.LambdaBytes

	w.qsRun(true, witness, owfIn, owfOut, chall2, nil, nil)

	for j := range params.DZK {
		for i := range lb {
			var m byte

			switch {
			case j == 0:
				m = w.vBar[0][i]
			case j < params.DZK-1:
				m = w.uBar[j-1][i] ^ w.vBar[j][i]
			default:
				m = w.uBar[params.DZK-2][i]
			}

			a[j][i] = w.qs.a[j][i] ^ m
		}
	}
}

// verifyProof computes the constant coefficient of the proof, a0, from the rows q
// in w.rows, the masks w.vBar (q_bar), and the coefficients aTilde that the
// signature carries (proof.h:32-67). It first applies d to the rows.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func (w *work) verifyProof(d, delta, owfIn, owfOut, chall2, aTilde, a0 []byte) {
	p := w.p
	lb := p.LambdaBytes

	w.qsRun(false, nil, owfIn, owfOut, chall2, delta, d)

	d0 := gf.Load(p.Lambda, delta)
	acc := xorElem(loadElem(p.Lambda, &w.qs.a[0]), loadElem(p.Lambda, &w.vBar[0]))
	pw := d0

	for j := range params.DZK - 1 {
		if j+1 < params.DZK-1 {
			acc = xorElem(acc, gf.Mul(p.Lambda, loadElem(p.Lambda, &w.vBar[j+1]), pw))
		}

		acc = xorElem(acc, gf.Mul(p.Lambda, gf.Load(p.Lambda, aTilde[j*lb:]), pw))
		pw = gf.Mul(p.Lambda, pw, d0)
	}

	acc.Put(p.Lambda, a0)
}
