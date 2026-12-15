package gf

import (
	"encoding/binary"

	"go.dw1.io/x/crypto/faest/internal/span" //nolint:depguard // depguard has no allowlist without a config
)

const (
	// voleOut is the number of lambda-bit words VoleHash outputs: u_tilde and
	// v_tilde are 4 words (params.h FAEST_P_D).
	voleOut = 4

	// voleStreams is the number of Horner streams: one per challenge point, and
	// a fifth with a 64-bit point.
	voleStreams = voleOut + 1

	// voleAbsorbed is the number of masks that enter the Horner streams as
	// extra coefficients (FAEST_D_ZK - 1 in soft.c:547). The other voleOut masks
	// are added to the output (soft.c:555-556).
	voleAbsorbed = 6

	// voleMasks is the number of masks (FAEST_N_MASK).
	voleMasks = voleAbsorbed + voleOut

	// chall1 is chall1Words field elements, r_0..r_3 then z_0..z_3
	// (soft.c:533-534), followed by chall1Tail bytes for z_4 (soft.c:536).
	chall1Words = 2 * voleOut
	chall1Tail  = 8

	bitsPerByte = 8
)

// VoleHash computes the universal hash of the VOLE-in-the-head consistency
// check. Let lb be lambda/8. The input is ell elements x_0..x_{ell-1} of
// GF(2^lambda), then the first 6 masks. It evaluates the 5 polynomials
//
//	y_k = sum_i x_i * z_k^(n-1-i)    n = ell + 6, k = 0..4
//
// by Horner's rule at the points z_0..z_3 and at a 64-bit z_4, and writes
//
//	out[i*lb:(i+1)*lb] = r_i * y_0 + y_{i+1} + masks[6+i]    i = 0..3
//
// so out is 4*lb bytes. chall1 is r_0..r_3, z_0..z_3 (lb bytes each) and then
// the 8 bytes of z_4, a little-endian 64-bit element: 8*lb+8 bytes in all.
// Exactly one of bits and rows is non-nil. With bits, x_i is bit i of bits,
// counted from the least significant bit of byte 0, as the element 0 or 1; this
// is the prover's u, ell bits. With rows, x_i is rows[i*lb:(i+1)*lb] loaded
// as in Load; this is v or q, ell rows of lb bytes. lambda is 128, 192 or 256.
// VoleHash panics if lambda is unsupported, if both or neither of bits and rows
// are set, or if a buffer is shorter than it needs; out may be longer.
//
// On the signing side the bits, rows and masks are secret, so every
// multiplication is Mul, which is constant time, and the bit of a coefficient
// enters as an element, never as a branch or an index. The shape, ell and
// lambda, is public. It ports vole_hash (src/faest/soft.c:524-560); the
// batched version of universal.h:68-228 evaluates the same polynomials.
func VoleHash(lambda, ell int, chall1, bits, rows []byte, masks *[voleMasks][32]byte, out []byte) {
	lambdaBytes := limbs(lambda) * bytesPerLimb

	checkVoleHash(lambdaBytes, ell, chall1, bits, rows, out)

	var points, zPoints [voleStreams]Elem

	for idx := range voleOut {
		points[idx] = Load(lambda, chall1[idx*lambdaBytes:])
		zPoints[idx] = Load(lambda, chall1[(voleOut+idx)*lambdaBytes:])
	}

	zPoints[voleOut][0] = binary.LittleEndian.Uint64(chall1[chall1Words*lambdaBytes:])

	// step is y_k = y_k*z_k + x for every k. The 64-bit z_4 goes through the
	// same Mul, with its upper limbs zero.
	var hashes [voleStreams]Elem

	step := func(x Elem) {
		for k := range hashes {
			prod := Mul(lambda, hashes[k], zPoints[k])

			for j := range prod {
				hashes[k][j] = prod[j] ^ x[j]
			}
		}
	}

	for idx := range ell {
		var coeff Elem

		if bits != nil {
			coeff[0] = uint64(bits[idx/bitsPerByte]>>(idx%bitsPerByte)) & 1
		} else {
			coeff = Load(lambda, rows[idx*lambdaBytes:])
		}

		step(coeff)
	}

	for j := range voleAbsorbed {
		step(Load(lambda, masks[j][:]))
	}

	for idx := range voleOut {
		word := Mul(lambda, points[idx], hashes[0])
		mask := Load(lambda, masks[voleAbsorbed+idx][:])

		for j := range word {
			word[j] ^= hashes[idx+1][j] ^ mask[j]
		}

		word.Put(lambda, out[idx*lambdaBytes:])
	}
}

// checkVoleHash panics unless exactly one of bits and rows is set and every
// buffer is long enough for the shape of VoleHash. lambdaBytes is lambda/8.
func checkVoleHash(lambdaBytes, ell int, chall1, bits, rows, out []byte) {
	if (bits == nil) == (rows == nil) {
		panic("gf: vole hash needs exactly one of bits and rows")
	}

	if ell < 0 || len(chall1) < chall1Words*lambdaBytes+chall1Tail || len(out) < voleOut*lambdaBytes {
		panic("gf: vole hash size mismatch")
	}

	// ell/bitsPerByte + min(ell%bitsPerByte, 1) is the ceiling of
	// ell/bitsPerByte. (ell+bitsPerByte-1)/bitsPerByte would overflow for ell
	// near the largest int.
	if bits != nil && len(bits) < ell/bitsPerByte+min(ell%bitsPerByte, 1) ||
		rows != nil && !span.Packed(len(rows), ell, lambdaBytes) {
		panic("gf: vole hash size mismatch")
	}
}
