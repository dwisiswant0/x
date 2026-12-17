package faest

import (
	"crypto/sha3"
	"io"

	"go.dw1.io/x/crypto/faest/internal/core"   //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config
)

// Signer signs a message that arrives in pieces. Write the message, then call
// [Signer.Sign]. It is the streaming form of [PrivateKey.Sign], and it gives
// the same signature as signing the concatenated pieces in one call.
//
// A Signer works with the secret bytes of the private key, and it isn't safe for
// concurrent use. Get one from [PrivateKey.NewSigner].
type Signer struct {
	tier *core.Tier
	key  *PrivateKey
	h    *sha3.SHAKE
}

// NewSigner returns a Signer for the key, with an empty message.
func (k *PrivateKey) NewSigner() *Signer {
	return k.newSigner(core.Default())
}

func (k *PrivateKey) newSigner(tier *core.Tier) *Signer {
	h := core.NewHash(k.params.p)

	mustWrite(h, k.pub.pk)

	return &Signer{tier: tier, key: k, h: h}
}

// Write adds p to the message. It always returns len(p) and a nil error.
func (s *Signer) Write(p []byte) (int, error) {
	mustWrite(s.h, p)

	return len(p), nil
}

// Sign signs the message written so far, with the noise of rand exactly as
// [PrivateKey.Sign] reads it: nil rand gives a deterministic signature.
//
// Sign signs a copy of the state, like [hash.Hash.Sum]. It doesn't change the
// message, so a later Sign gives a signature of the same message, and a Write
// after a Sign extends the message.
func (s *Signer) Sign(rand io.Reader) ([]byte, error) {
	return s.key.signHash(s.tier, cloneHash(s.key.params.p, s.h), rand)
}

// Verifier checks a signature of a message that arrives in pieces. Write the
// message, then call [Verifier.Verify]. It is the streaming form of [Verify].
//
// A Verifier isn't safe for concurrent use. Get one from
// [PublicKey.NewVerifier].
type Verifier struct {
	tier *core.Tier
	key  *PublicKey
	h    *sha3.SHAKE
}

// NewVerifier returns a Verifier for the key, with an empty message.
func (k *PublicKey) NewVerifier() *Verifier {
	return k.newVerifier(core.Default())
}

func (k *PublicKey) newVerifier(tier *core.Tier) *Verifier {
	h := core.NewHash(k.params.p)

	mustWrite(h, k.pk)

	return &Verifier{tier: tier, key: k, h: h}
}

// Write adds p to the message. It always returns len(p) and a nil error.
func (v *Verifier) Write(p []byte) (int, error) {
	mustWrite(v.h, p)

	return len(p), nil
}

// Verify reports whether sig is a valid signature of the message written so
// far, as [Verify] does. Like [Signer.Sign], it works on a copy of the state,
// so it can be called again and a Write after it extends the message.
func (v *Verifier) Verify(sig []byte) bool {
	set := v.key.params.p
	if len(sig) != set.SigLength {
		return false
	}

	return core.Verify(v.tier, set, sig, cloneHash(set, v.h), v.key.pk)
}

// cloneHash returns a copy of h. core.Sign and core.Verify consume the hash
// they get, and crypto/sha3 has no Clone, so the state goes through its
// binary encoding.
func cloneHash(set *params.Params, h *sha3.SHAKE) *sha3.SHAKE {
	state, err := h.MarshalBinary()
	if err != nil {
		panic(err)
	}

	clone := core.NewHash(set)

	err = clone.UnmarshalBinary(state)
	if err != nil {
		panic(err)
	}

	return clone
}
