package core

import (
	"crypto/sha3"
	"crypto/subtle"

	"go.dw1.io/x/crypto/faest/internal/aes"    //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config
)

// keyLabel is the domain separator of NewKey. It is upstream's own derivation,
// not part of the FAEST specification (sign.c:35-36).
const keyLabel = "FAEST key generation"

// ValidKey reports whether the secret key sk is one that FAEST signs with:
// the two low bits of the first byte of the OWF key must not both be set
// (sign.c:8-16). The answer is public, because a valid key always passes.
// sk must hold the OWF input and then the OWF key, SKLength bytes in all.
func ValidKey(p *params.Params, sk []byte) bool {
	return sk[p.OWFInputLength]&3 != 3 //nolint:mnd // upstream's test is (key[0] & 3) != 3
}

// owf computes the one-way function (soft.c:60-82): AES-128, AES-192 or
// AES-256 of the input under the key, in counter mode for the two-block
// output of the larger sets, or Even-Mansour for the EM sets. It runs in
// constant time, since the key is secret.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func owf(p *params.Params, key, input, out []byte) {
	var sched [120]uint32

	if p.EM {
		aes.ExpandKey(sched[:], input, p.NK, p.NK)
		copy(out, key[:p.LambdaBytes])
		aes.Encrypt(sched[:], p.NK, p.NK, out[:p.LambdaBytes])
		subtle.XORBytes(out[:p.LambdaBytes], out[:p.LambdaBytes], key[:p.LambdaBytes])

		return
	}

	aes.ExpandKey(sched[:], key, p.NK, 4) //nolint:mnd // an AES block is 4 words

	for i := range p.Beta {
		block := out[blockBytes*i : blockBytes*(i+1)]
		copy(block, input[:blockBytes])
		block[0] ^= byte(i)
		aes.Encrypt(sched[:], p.NK, 4, block) //nolint:mnd // an AES block is 4 words
	}

	clear(sched[:])
}

// PublicKey writes the public key of sk to pk. pk may overlap sk. It panics
// unless ValidKey(p, sk) holds and both keys have their sizes (sign.c:18-32).
//
//nolint:varnamelen // p is the parameter set, as everywhere in the package
func PublicKey(p *params.Params, pk, sk []byte) {
	if len(sk) != p.SKLength || len(pk) != p.PKLength || !ValidKey(p, sk) {
		panic("core: invalid secret key or key size")
	}

	// The OWF output is public. It goes to a local so that pk can overlap sk.
	var out [params.MaxLambdaBytes]byte

	owf(p, sk[p.OWFInputLength:], sk[:p.OWFInputLength], out[:p.OWFOutputLength])
	copy(pk, sk[:p.OWFInputLength])
	copy(pk[p.OWFInputLength:], out[:p.OWFOutputLength])
}

// NewKey derives a key pair from seed and writes it to sk and pk (sign.c:34-55).
// The derivation is SHAKE256 of the label, the name of the set and the seed.
// It squeezes keys until one is valid, then the OWF input.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func NewKey(p *params.Params, sk, pk []byte, seed *[32]byte) {
	if len(sk) != p.SKLength || len(pk) != p.PKLength {
		panic("core: key size")
	}

	// The zero SHAKE is SHAKE256. Unlike the hashes of the protocol, this one
	// has no domain byte (faest_hash_final_plain, keccak.c:179-185).
	var h sha3.SHAKE

	mustWrite(&h, []byte(keyLabel))
	mustWrite(&h, []byte(p.KeygenName))
	mustWrite(&h, seed[:])

	key := sk[p.OWFInputLength:]

	for {
		mustRead(&h, key[:p.LambdaBytes])

		if ValidKey(p, sk) {
			break
		}
	}

	mustRead(&h, sk[:p.OWFInputLength])
	h.Reset()
	PublicKey(p, pk, sk)
}

// mustWrite writes b to h. A SHAKE never fails to write.
func mustWrite(h *sha3.SHAKE, b []byte) {
	_, err := h.Write(b)
	if err != nil {
		panic(err)
	}
}

// mustRead fills b from h. A SHAKE never fails to read.
func mustRead(h *sha3.SHAKE, b []byte) {
	_, err := h.Read(b)
	if err != nil {
		panic(err)
	}
}
