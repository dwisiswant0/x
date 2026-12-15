package core

import (
	"go.dw1.io/x/crypto/faest/internal/aes"    //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/gf"     //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/keccak" //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config
)

// The generic tier keeps its secrets in the leaf packages' own frames, so these
// adapters call the exported kernels of aes, keccak and gf and drop scratch.
// Lift and GateLabels of linalg and the qs* kernels of qs.go already take it.

// noScratch is the scratchNeed of the generic tier.
func noScratch(*params.Params) int {
	return 0
}

func prgManyGeneric(
	lambda int, iv *[16]byte, keys []byte, keyStride int, tweaks []uint32, out []byte, outStride, outLen int, _ []byte,
) {
	aes.PRGMany(lambda, iv, keys, keyStride, tweaks, out, outStride, outLen)
}

func prgManyVartime(
	lambda int, iv *[16]byte, keys []byte, keyStride int, tweaks []uint32, out []byte, outStride, outLen int, _ []byte,
) {
	aes.PRGManyVartime(lambda, iv, keys, keyStride, tweaks, out, outStride, outLen)
}

func expandLevelGeneric(lambda int, iv *[16]byte, nodes []byte, first uint32, count int, _ []byte) {
	aes.ExpandLevel(lambda, iv, nodes, first, count)
}

func expandLevelVartime(lambda int, iv *[16]byte, nodes []byte, first uint32, count int, _ []byte) {
	aes.ExpandLevelVartime(lambda, iv, nodes, first, count)
}

func voleRowsGeneric(
	lambda int, iv *[16]byte, tweak uint32, seeds []byte, seedStride, nb int, acc []byte, stride int, total, _ []byte,
) {
	aes.VoleRows(lambda, iv, tweak, seeds, seedStride, nb, acc, stride, total)
}

func voleRowsVartime(
	lambda int, iv *[16]byte, tweak uint32, seeds []byte, seedStride, nb int, acc []byte, stride int, total, _ []byte,
) {
	aes.VoleRowsVartime(lambda, iv, tweak, seeds, seedStride, nb, acc, stride, total)
}

func voleFinishGeneric(acc []byte, stride int, columns, _ []byte) {
	aes.VoleFinish(acc, stride, columns)
}

func absorbGeneric(rate int, states [][25]uint64, data []byte, stride, nblocks int, _ []byte) {
	keccak.Absorb(rate, states, data, stride, nblocks)
}

func permuteGeneric(states [][25]uint64, _ []byte) {
	keccak.Permute(states)
}

func leafHashGeneric(lambda int, uhash *[96]byte, x, out, _ []byte) {
	gf.LeafHash(lambda, uhash, x, out)
}

func voleHashGeneric(lambda, ell int, chall1, bits, rows []byte, masks *[10][32]byte, out, _ []byte) {
	gf.VoleHash(lambda, ell, chall1, bits, rows, masks, out)
}
