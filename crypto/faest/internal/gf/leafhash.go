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

	for ; len(out) > 0; leaves, out = leaves[4*lambdaBytes:], out[3*lambdaBytes:] {
		var seed [4]uint64

		loadLimbs(seed[:size], leaves)

		// The product has size+3*size limbs; reducing folds the top size
		// of them into the low 3*size.
		var prod [16]uint64

		leafProduct(lambda, &prod, &seed, &hashKey)

		for i := range 3 * size {
			binary.LittleEndian.PutUint64(out[bytesPerLimb*i:],
				prod[i]^binary.LittleEndian.Uint64(leaves[lambdaBytes+bytesPerLimb*i:]))
		}
	}
}

// leafProduct sets prod[:3*lambda/64] to seed*key modulo the polynomial of
// GF(2^(3*lambda)). It panics for a lambda other than 128, 192 and 256.
//
//nolint:mnd // The field sizes are the definition of the supported set.
func leafProduct(lambda int, prod *[16]uint64, seed *[4]uint64, key *[12]uint64) {
	switch lambda {
	case 128:
		p := (*[8]uint64)(prod[:8])

		mulPoly2x6(p, (*[2]uint64)(seed[:2]), (*[6]uint64)(key[:6]))
		reduce384(p)
	case 192:
		p := (*[12]uint64)(prod[:12])

		mulPoly3x9(p, (*[3]uint64)(seed[:3]), (*[9]uint64)(key[:9]))
		reduce576(p)
	case 256:
		mulPoly4x12(prod, (*[4]uint64)(seed[:4]), key)
		reduce768(prod)
	default:
		panic("gf: unsupported field size")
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
