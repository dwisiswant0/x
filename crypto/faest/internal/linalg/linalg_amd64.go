//go:build !purego

package linalg

import "go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config

// liftProductAESNI computes, for each of nchunks chunks of 32 bytes of the
// delta columns, the product that Lift needs: scratch holds the tables of the
// groups of 4 columns, and then the delta rows of nchunks*32 bytes, which are
// the lifted rows. offsets are the m4r offsets of the matrix, ceil(delta/4)
// for each of its delta rows. It reads 32 bytes of every column, as the
// contract of Lift allows. nchunks and delta are at least 1.
//
//go:noescape
//faest:ct
func liftProductAESNI(columns []byte, stride int, offsets []uint16, delta, nchunks int, scratch []byte)

// gateLabels128AESNI and its siblings write the first lambda/8 bytes of each
// of the n labels, which are 32 bytes apart: label e is the XOR of the columns
// that row e of g selects. g has the words of a row for each of its n rows.
// It reads 16 bytes of every column for lambda 128, and 32 for the others.
// delta and n are at least 1.
//
//go:noescape
//faest:ct
func gateLabels128AESNI(columns []byte, stride int, g []uint64, delta, n int, labels, scratch []byte)

//go:noescape
//faest:ct
func gateLabels192AESNI(columns []byte, stride int, g []uint64, delta, n int, labels, scratch []byte)

//go:noescape
//faest:ct
func gateLabels256AESNI(columns []byte, stride int, g []uint64, delta, n int, labels, scratch []byte)

// LiftAESNI is Lift on AVX2: the product is the kernel's, with the offsets
// that params derives, and the transpose is that of Lift. scratch is what Lift
// takes, ScratchSize(set) bytes.
func LiftAESNI(set *params.Params, columns []byte, stride int, rows, scratch []byte) {
	checkLift(set, columns, stride, rows, scratch)

	delta, nchunks := set.DeltaBits, (set.Ell+bitsPerByte*chunkBytes-1)/(bitsPerByte*chunkBytes)
	lifted := scratch[tablesSize32(delta) : tablesSize32(delta)+delta*nchunks*chunkBytes]

	liftProductAESNI(columns, stride, set.Tables().WCRTM4R(), delta, nchunks, scratch)
	transposeLifted(set, lifted, nchunks*chunkBytes, rows)
}

// GateLabelsAESNI is GateLabels on AVX2.
func GateLabelsAESNI(set *params.Params, columns []byte, stride int, labels, scratch []byte) {
	checkGateLabels(set, columns, stride, labels, scratch)

	matrix := set.Tables().G

	switch set.Lambda {
	case 128: //nolint:mnd // the supported field sizes
		gateLabels128AESNI(columns, stride, matrix, set.DeltaBits, set.NMult, labels, scratch)
	case 192: //nolint:mnd // as above
		gateLabels192AESNI(columns, stride, matrix, set.DeltaBits, set.NMult, labels, scratch)
	default:
		gateLabels256AESNI(columns, stride, matrix, set.DeltaBits, set.NMult, labels, scratch)
	}
}

// tablesSize32 returns the bytes of the m4r tables with 32-byte entries for
// ncols columns.
func tablesSize32(ncols int) int {
	return groups(ncols) * groupSize * chunkBytes
}
