package core

import (
	"go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config
)

// The four checks below are for the qs* kernels of a tier written in assembly.
// The generic kernels need none, because Go bounds-checks every access, but an
// assembly kernel reads through pointers, so its Go wrapper calls the check
// first. Each check panics unless every buffer is as long as the generic kernel
// of the same name reads, and no longer is needed: the tests run the generic
// kernels on buffers of exactly these sizes.
//
// The witness w is the prover's. A verifier passes nil, and a kernel doesn't
// read w when it verifies, so a check rejects a non-nil w there.

// checkQSSetup panics unless chall2 holds the points r_0, r_1 and z_0 of
// lambda/8 bytes each and the 8 bytes of z_1 (qsSetupGeneric reads
// chall2[:3*lb+8]), and s has a weight for each of the constraints.
func checkQSSetup(p *params.Params, s *qsState, chall2 []byte) {
	if s == nil || len(chall2) < 3*p.LambdaBytes+8 || qsConstraints(p) > len(s.weight) {
		panic("core: qsSetup size mismatch")
	}
}

// checkQSHorner panics unless rows holds the Ell rows of lambda/8 bytes that
// qsHornerGeneric evaluates. The prover also passes the first byte of its
// witness, and the verifier the Ell bits of the correction d.
func checkQSHorner(p *params.Params, s *qsState, rows, w, d []byte, prove bool) {
	if s == nil || len(rows) < p.Ell*p.LambdaBytes {
		panic("core: qsHorner size mismatch")
	}

	if prove && len(w) < 1 || !prove && (w != nil || len(d) < p.EllBytes) {
		panic("core: qsHorner witness mismatch")
	}
}

// checkQSKeySchedule panics unless rows, and for the prover w, hold the LKE/8
// bytes of the key schedule that qsKeyScheduleGeneric loads: the key and the
// bytes that the S-boxes of the schedule take. An EM set has no key schedule
// to prove, because its round keys are public.
func checkQSKeySchedule(p *params.Params, s *qsState, rows, w []byte, prove bool) {
	if s == nil || p.EM {
		panic("core: qsKeySchedule size mismatch")
	}

	checkQSWitness("qsKeySchedule", p, rows, w, prove, p.LKE/8) //nolint:mnd // bits to bytes
}

// checkQSRound panics unless the buffers hold what qsRoundGeneric reads in round
// r of block b: the witness bytes of qsRoundWitness and, in the first round, the
// cipher's input and output of qsRoundCipher.
func checkQSRound(set *params.Params, s *qsState, rows, w, owfIn, owfOut []byte, blk, rnd int, prove bool) {
	if s == nil || blk < 0 || blk >= set.Beta || rnd < 0 || rnd >= set.Rounds/2 {
		panic("core: qsRound block or round out of range")
	}

	checkQSWitness("qsRound", set, rows, w, prove, qsRoundWitness(set, blk, rnd))

	if rnd != 0 {
		return
	}

	in, out := qsRoundCipher(set, blk)
	if len(owfIn) < in || len(owfOut) < out {
		panic("core: qsRound cipher block too short")
	}
}

// qsRoundWitness returns the number of witness bytes that round r of block b
// reads. In every round but the last it loads the bytes that follow the round's:
// those of the next state, first+(r+1)*4*nst for the block's first byte first.
// The first round of an EM set also loads the input, the first 4*nst bytes,
// which that bound already covers.
func qsRoundWitness(set *params.Params, blk, rnd int) int {
	if rnd == set.Rounds/2-1 {
		return 0
	}

	block := 4 * set.NSt                  //nolint:mnd // a word is 4 bytes
	first := (set.LKE + blk*set.LEnc) / 8 //nolint:mnd // bits to bytes

	return first + (rnd+1)*block
}

// qsRoundCipher returns the lengths of owfIn and owfOut that the first round of
// block b reads. For AES it is 16 bytes of each, at offset 16*b for owfOut. For
// EM it is the key, lambda/8 bytes of owfIn, which the round expands, and the
// 4*nst bytes of the output block.
func qsRoundCipher(p *params.Params, blk int) (int, int) {
	if p.EM {
		return p.LambdaBytes, 4 * p.NSt //nolint:mnd // a word is 4 bytes
	}

	return blockBytes, blockBytes * (blk + 1)
}

// checkQSWitness panics unless rows holds the 8 rows of lambda/8 bytes of each
// of the first n witness bytes and, for the prover, w holds the bytes
// themselves. The verifier has no witness and passes nil.
func checkQSWitness(name string, p *params.Params, rows, w []byte, prove bool, n int) {
	if len(rows) < 8*n*p.LambdaBytes || prove && len(w) < n || !prove && w != nil {
		panic("core: " + name + " witness mismatch")
	}
}
