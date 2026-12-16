//go:build !purego

package core

import (
	"go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config
)

// scratchQS512 is the scratch, in bytes, that the avx512 QS kernels use: the
// prepared constants of a call, the polynomials of the 4 S-boxes of an
// iteration and the accumulators of its lanes. It must match scratchQS512 in
// _asm/amd64/qs512.go, which the tests there check.
const scratchQS512 = 40960

// The avx512 QS kernels are the S-box kernels of qs_amd64.go on zmm registers:
// each iteration takes 4 bytes of the circuit, one in each 128-bit lane, as
// upstream's avx512 build does with LANES 4 (qs.h:652-672). They have the same
// contracts, except that n is a multiple of 4. Like the aesni kernels, they
// reduce what they absorbed into s.acc before they return, with the lanes added
// up, so a call leaves the state as the generic kernel does.

// qsSboxFwd128PAVX512 and its siblings absorb the S-box constraints of the n
// bytes at bytes, whose 4 weights are at the indices of widx. P is the prover
// and V the verifier. n is a positive multiple of 4.
//
//go:noescape
//faest:ct
func qsSboxFwd128PAVX512(
	s *qsState, bytes *qsByte, widx *[32][4]uint16, n int,
	c *[17][4]uint64, conj *[8][8][4]uint64, pair *[4][8][4]uint64, scratch []byte,
)

//go:noescape
//faest:ct
func qsSboxFwd128VAVX512(
	s *qsState, bytes *qsByte, widx *[32][4]uint16, n int,
	c *[17][4]uint64, conj *[8][8][4]uint64, pair *[4][8][4]uint64, scratch []byte,
)

//go:noescape
//faest:ct
func qsSboxFwd192PAVX512(
	s *qsState, bytes *qsByte, widx *[32][4]uint16, n int,
	c *[17][4]uint64, conj *[8][8][4]uint64, pair *[4][8][4]uint64, scratch []byte,
)

//go:noescape
//faest:ct
func qsSboxFwd192VAVX512(
	s *qsState, bytes *qsByte, widx *[32][4]uint16, n int,
	c *[17][4]uint64, conj *[8][8][4]uint64, pair *[4][8][4]uint64, scratch []byte,
)

//go:noescape
//faest:ct
func qsSboxFwd256PAVX512(
	s *qsState, bytes *qsByte, widx *[32][4]uint16, n int,
	c *[17][4]uint64, conj *[8][8][4]uint64, pair *[4][8][4]uint64, scratch []byte,
)

//go:noescape
//faest:ct
func qsSboxFwd256VAVX512(
	s *qsState, bytes *qsByte, widx *[32][4]uint16, n int,
	c *[17][4]uint64, conj *[8][8][4]uint64, pair *[4][8][4]uint64, scratch []byte,
)

// qsSboxInv128PAVX512 and its siblings absorb the inverse S-box constraints of
// the n bytes at bytes, whose weight is at the index of widx. n is a positive
// multiple of 4.
//
//go:noescape
//faest:ct
func qsSboxInv128PAVX512(
	s *qsState, bytes *qsByte, widx *[32]uint16, n int, c *[17][4]uint64, conj *[8][8][4]uint64, scratch []byte,
)

//go:noescape
//faest:ct
func qsSboxInv128VAVX512(
	s *qsState, bytes *qsByte, widx *[32]uint16, n int, c *[17][4]uint64, conj *[8][8][4]uint64, scratch []byte,
)

//go:noescape
//faest:ct
func qsSboxInv192PAVX512(
	s *qsState, bytes *qsByte, widx *[32]uint16, n int, c *[17][4]uint64, conj *[8][8][4]uint64, scratch []byte,
)

//go:noescape
//faest:ct
func qsSboxInv192VAVX512(
	s *qsState, bytes *qsByte, widx *[32]uint16, n int, c *[17][4]uint64, conj *[8][8][4]uint64, scratch []byte,
)

//go:noescape
//faest:ct
func qsSboxInv256PAVX512(
	s *qsState, bytes *qsByte, widx *[32]uint16, n int, c *[17][4]uint64, conj *[8][8][4]uint64, scratch []byte,
)

//go:noescape
//faest:ct
func qsSboxInv256VAVX512(
	s *qsState, bytes *qsByte, widx *[32]uint16, n int, c *[17][4]uint64, conj *[8][8][4]uint64, scratch []byte,
)

// checkScratchQS512 panics if scratch is shorter than the kernels need.
func checkScratchQS512(scratch []byte) {
	if len(scratch) < scratchQS512 {
		panic("core: scratch is too short")
	}
}

// sboxLanes is the number of bytes in an iteration of an avx512 S-box kernel.
const sboxLanes = 4

// checkSboxBytes panics unless n is a positive multiple of sboxLanes, and the
// bytes are those of the state.
func checkSboxBytes(s *qsState, n int) {
	if n <= 0 || n%sboxLanes != 0 || n > len(s.state[:]) {
		panic("core: the S-box byte count is not a multiple of 4 up to the state")
	}
}

// sboxFwdAVX512 is sboxFwd on 4 lanes.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func sboxFwdAVX512(p *params.Params, s *qsState, widx *[32][4]uint16, n int, prove bool, scratch []byte) {
	checkSboxBytes(s, n)
	checkScratchQS512(scratch)

	c, conj, pair := qsConstants(p)

	switch {
	case p.Lambda == 128 && prove:
		qsSboxFwd128PAVX512(s, &s.state[0], widx, n, c, conj, pair, scratch)
	case p.Lambda == 128: //nolint:mnd // the supported field sizes
		qsSboxFwd128VAVX512(s, &s.state[0], widx, n, c, conj, pair, scratch)
	case p.Lambda == 192 && prove:
		qsSboxFwd192PAVX512(s, &s.state[0], widx, n, c, conj, pair, scratch)
	case p.Lambda == 192: //nolint:mnd // as above
		qsSboxFwd192VAVX512(s, &s.state[0], widx, n, c, conj, pair, scratch)
	case prove:
		qsSboxFwd256PAVX512(s, &s.state[0], widx, n, c, conj, pair, scratch)
	default:
		qsSboxFwd256VAVX512(s, &s.state[0], widx, n, c, conj, pair, scratch)
	}
}

// sboxInvAVX512 is sboxInv on 4 lanes.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func sboxInvAVX512(p *params.Params, s *qsState, widx *[32]uint16, n int, prove bool, scratch []byte) {
	checkSboxBytes(s, n)
	checkScratchQS512(scratch)

	c, conj, _ := qsConstants(p)

	switch {
	case p.Lambda == 128 && prove:
		qsSboxInv128PAVX512(s, &s.shifted[0], widx, n, c, conj, scratch)
	case p.Lambda == 128: //nolint:mnd // the supported field sizes
		qsSboxInv128VAVX512(s, &s.shifted[0], widx, n, c, conj, scratch)
	case p.Lambda == 192 && prove:
		qsSboxInv192PAVX512(s, &s.shifted[0], widx, n, c, conj, scratch)
	case p.Lambda == 192: //nolint:mnd // as above
		qsSboxInv192VAVX512(s, &s.shifted[0], widx, n, c, conj, scratch)
	case prove:
		qsSboxInv256PAVX512(s, &s.shifted[0], widx, n, c, conj, scratch)
	default:
		qsSboxInv256VAVX512(s, &s.shifted[0], widx, n, c, conj, scratch)
	}
}

// qsRoundAVX512 is qsRoundAESNI with the S-boxes on 4 lanes.
func qsRoundAVX512(
	p *params.Params, s *qsState, rows, w, owfIn, owfOut []byte, b, r int, prove bool, scratch []byte,
) {
	qsRoundWith(true, p, s, rows, w, owfIn, owfOut, b, r, prove, scratch)
}
