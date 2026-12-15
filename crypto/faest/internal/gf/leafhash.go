package gf

import "encoding/binary"

// LeafHash hashes a batch of leaves. Let lambdaBytes be lambda/8. Each leaf
// takes 4*lambdaBytes bytes of leaves and gives 3*lambdaBytes bytes of out:
//
//	out_i = (leaf_i[:lambdaBytes] * uhash mod p_3lambda) XOR leaf_i[lambdaBytes:]
//
// The product is in GF(2^(3*lambda)). The first lambdaBytes of a leaf are a
// lambda-bit polynomial and the first 3*lambdaBytes of uhash are a
// 3*lambda-bit one, both little-endian bit strings as in Load. The batch size
// is n = len(out)/(3*lambdaBytes); leaves and out hold the leaves back to back
// and must not overlap. lambda is 128, 192 or 256. LeafHash panics if
// len(out) is not a multiple of 3*lambdaBytes or if len(leaves) is not
// n*4*lambdaBytes.
//
// The first lambdaBytes of a leaf are secret on the signing side, so the
// multiplication is constant time. It ports leaf_hash
// (src/faest/soft.c:139-153).
//
//nolint:mnd // The leaf is 4 field elements wide, of which the output keeps 3.
func LeafHash(lambda int, uhash *[96]byte, leaves, out []byte) {
	size := limbs(lambda)
	lambdaBytes := lambda / 8

	checkLeafHash(lambdaBytes, leaves, out)

	var hashKey [12]uint64

	loadLimbs(hashKey[:3*size], uhash[:])

	poly := modulus(3 * lambda)

	for ; len(out) > 0; leaves, out = leaves[4*lambdaBytes:], out[3*lambdaBytes:] {
		var seed [4]uint64

		loadLimbs(seed[:size], leaves)

		// The product has size+3*size limbs; reducing folds the top size
		// of them into the low 3*size.
		var prod [16]uint64

		mulPoly(prod[:4*size], seed[:size], hashKey[:3*size])
		reduce(prod[:4*size], 3*size, size, poly)

		for i := range 3 * size {
			binary.LittleEndian.PutUint64(out[bytesPerLimb*i:],
				prod[i]^binary.LittleEndian.Uint64(leaves[lambdaBytes+bytesPerLimb*i:]))
		}
	}
}

// checkLeafHash panics unless out is a whole number of 3*lambdaBytes outputs
// and leaves holds the 4*lambdaBytes bytes of each. lambdaBytes is lambda/8.
//
//nolint:mnd // The leaf is 4 field elements wide, of which the output keeps 3.
func checkLeafHash(lambdaBytes int, leaves, out []byte) {
	if len(out)%(3*lambdaBytes) != 0 || len(leaves) != len(out)/(3*lambdaBytes)*4*lambdaBytes {
		panic("gf: leaf hash size mismatch")
	}
}
