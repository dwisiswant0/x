//go:build !purego

package linalg

import "go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config

// ScratchAVX512 is the scratch, in bytes, that the avx512 lift uses: the
// planes of 32 groups of 8 columns for 512 rows, and 64 bytes of zeros. It must
// match scratchLift512 in _asm/amd64, which the tests there check. Lift takes
// ScratchSize(set) bytes, which is more for every set.
const ScratchAVX512 = 16448

// The widest matrix the kernels take: they keep the planes of at most 32
// groups, and need one whole group of columns.
const (
	minColsAVX512 = 8
	maxColsAVX512 = 256
)

// liftGFNI128AVX512 and its siblings are the bodies of LiftAVX512. columns are
// the ncols columns that stride bytes apart, of which they read
// 32*ceil(ell/256) bytes, as the contract of Lift allows. tbl is
// params.Tables.WCRTGFNI, with lambda/8 rows of blocks, and rows takes the ell
// rows of lambda/8 bytes. ncols is at least minColsAVX512 and at most
// maxColsAVX512, and ell is a multiple of 32.
//
//go:noescape
//faest:ct
func liftGFNI128AVX512(columns []byte, stride, ncols, ell int, tbl []uint64, rows, scratch []byte)

//go:noescape
//faest:ct
func liftGFNI192AVX512(columns []byte, stride, ncols, ell int, tbl []uint64, rows, scratch []byte)

//go:noescape
//faest:ct
func liftGFNI256AVX512(columns []byte, stride, ncols, ell int, tbl []uint64, rows, scratch []byte)

// checkScratchAVX512 panics if scratch is shorter than the kernels need.
func checkScratchAVX512(scratch []byte) {
	if len(scratch) < ScratchAVX512 {
		panic("linalg: scratch is too short")
	}
}

// LiftAVX512 is Lift with GFNI on zmm registers: it multiplies the 8 by 8 bit
// blocks of w_crt with the planes of the columns, as upstream's avx512 tier
// does, and writes the rows without a transpose in Go. It takes the scratch
// that Lift does. It panics, as Lift does, on lengths that don't fit the set,
// and also if the set has fewer than 8 or more than 256 columns or an Ell that
// is not a multiple of 32, which no parameter set has.
func LiftAVX512(set *params.Params, columns []byte, stride int, rows, scratch []byte) {
	checkLift(set, columns, stride, rows, scratch)
	checkScratchAVX512(scratch)

	if set.DeltaBits < minColsAVX512 || set.DeltaBits > maxColsAVX512 || set.Ell%chunkBytes != 0 {
		panic("linalg: lift shape is not supported")
	}

	blocks := set.Tables().WCRTGFNI()

	switch set.Lambda {
	case 128: //nolint:mnd // the supported field sizes
		liftGFNI128AVX512(columns, stride, set.DeltaBits, set.Ell, blocks, rows, scratch)
	case 192: //nolint:mnd // as above
		liftGFNI192AVX512(columns, stride, set.DeltaBits, set.Ell, blocks, rows, scratch)
	default:
		liftGFNI256AVX512(columns, stride, set.DeltaBits, set.Ell, blocks, rows, scratch)
	}
}
