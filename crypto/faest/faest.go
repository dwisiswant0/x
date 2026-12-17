package faest

import (
	"crypto"
	cryptorand "crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"errors"
	"io"

	"go.dw1.io/x/crypto/faest/internal/core"   //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config
)

// SeedSize is the size in bytes of the seed that [Params.NewKeyFromSeed] takes.
const SeedSize = 32

var (
	errSeedSize   = errors.New("faest: invalid seed size")
	errPrivSize   = errors.New("faest: invalid private key size")
	errPrivKey    = errors.New("faest: invalid private key")
	errPubSize    = errors.New("faest: invalid public key size")
	errSignerOpts = errors.New("faest: opts must not name a hash function")
)

// Params is one of the 12 FAEST parameter sets. Get one from [FAEST128s] and its
// siblings. A Params is immutable and safe for concurrent use, and two values
// are equal exactly when they are the same set.
//
// The "s" sets give the smaller signatures and the "f" sets the faster signing.
// The "EM" sets build the one-way function from Even-Mansour instead of AES.
// The number is the security level in bits.
type Params struct {
	name string
	p    *params.Params
}

// The 12 singletons. Keys and Signers keep a pointer to theirs, so that Equal
// can compare sets by identity.
//
//nolint:gochecknoglobals // the sets are read-only singletons, as crypto/ecdh's curves are
var (
	faest128s   = &Params{"FAEST-128s", params.FAEST128s}
	faest128f   = &Params{"FAEST-128f", params.FAEST128f}
	faest192s   = &Params{"FAEST-192s", params.FAEST192s}
	faest192f   = &Params{"FAEST-192f", params.FAEST192f}
	faest256s   = &Params{"FAEST-256s", params.FAEST256s}
	faest256f   = &Params{"FAEST-256f", params.FAEST256f}
	faestEM128s = &Params{"FAEST-EM-128s", params.FAESTEM128s}
	faestEM128f = &Params{"FAEST-EM-128f", params.FAESTEM128f}
	faestEM192s = &Params{"FAEST-EM-192s", params.FAESTEM192s}
	faestEM192f = &Params{"FAEST-EM-192f", params.FAESTEM192f}
	faestEM256s = &Params{"FAEST-EM-256s", params.FAESTEM256s}
	faestEM256f = &Params{"FAEST-EM-256f", params.FAESTEM256f}
)

// FAEST128s returns the FAEST-128s parameter set.
func FAEST128s() *Params { return faest128s }

// FAEST128f returns the FAEST-128f parameter set.
func FAEST128f() *Params { return faest128f }

// FAEST192s returns the FAEST-192s parameter set.
func FAEST192s() *Params { return faest192s }

// FAEST192f returns the FAEST-192f parameter set.
func FAEST192f() *Params { return faest192f }

// FAEST256s returns the FAEST-256s parameter set.
func FAEST256s() *Params { return faest256s }

// FAEST256f returns the FAEST-256f parameter set.
func FAEST256f() *Params { return faest256f }

// FAESTEM128s returns the FAEST-EM-128s parameter set.
//
//nolint:revive // the name follows the parameter set, FAEST-EM-128s
func FAESTEM128s() *Params { return faestEM128s }

// FAESTEM128f returns the FAEST-EM-128f parameter set.
//
//nolint:revive // the name follows the parameter set, FAEST-EM-128f
func FAESTEM128f() *Params { return faestEM128f }

// FAESTEM192s returns the FAEST-EM-192s parameter set.
//
//nolint:revive // the name follows the parameter set, FAEST-EM-192s
func FAESTEM192s() *Params { return faestEM192s }

// FAESTEM192f returns the FAEST-EM-192f parameter set.
//
//nolint:revive // the name follows the parameter set, FAEST-EM-192f
func FAESTEM192f() *Params { return faestEM192f }

// FAESTEM256s returns the FAEST-EM-256s parameter set.
//
//nolint:revive // the name follows the parameter set, FAEST-EM-256s
func FAESTEM256s() *Params { return faestEM256s }

// FAESTEM256f returns the FAEST-EM-256f parameter set.
//
//nolint:revive // the name follows the parameter set, FAEST-EM-256f
func FAESTEM256f() *Params { return faestEM256f }

// String returns the name of the set, such as "FAEST-128s" or "FAEST-EM-128s".
// It is for display only: don't parse it, and don't expect it to stay the same
// between versions.
func (p *Params) String() string { return p.name }

// PublicKeySize returns the size in bytes of a public key.
func (p *Params) PublicKeySize() int { return p.p.PKLength }

// PrivateKeySize returns the size in bytes of a private key.
func (p *Params) PrivateKeySize() int { return p.p.SKLength }

// SignatureSize returns the size in bytes of a signature.
func (p *Params) SignatureSize() int { return p.p.SigLength }

// GenerateKey generates a private key from a seed that it reads from
// crypto/rand. It takes no [io.Reader], like crypto/mlkem, so that a weak
// reader can't make a weak key. A test that needs a repeatable key calls
// [Params.NewKeyFromSeed], or sets the reader with testing/cryptotest.
func (p *Params) GenerateKey() (*PrivateKey, error) {
	var seed [SeedSize]byte

	defer clear(seed[:])

	_, err := cryptorand.Read(seed[:])
	if err != nil {
		return nil, err //nolint:wrapcheck // crypto/rand's error says it all
	}

	return p.NewKeyFromSeed(seed[:])
}

// NewKeyFromSeed returns the private key that the SeedSize-byte seed derives.
// The same seed always gives the same key.
//
// It derives the same keys as libfaest's faestXXX_keypair at commit 2bb864c.
// FAEST doesn't specify key generation from a seed, so this package fixes the
// derivation, and keeps it even if libfaest changes its own. The seed is a
// secret: it can recompute the key. Use a seed from a cryptographic random
// source, or call [Params.GenerateKey].
func (p *Params) NewKeyFromSeed(seed []byte) (*PrivateKey, error) {
	if len(seed) != SeedSize {
		return nil, errSeedSize
	}

	var buf [SeedSize]byte

	defer clear(buf[:])

	copy(buf[:], seed)

	sk := make([]byte, p.p.SKLength)
	pk := make([]byte, p.p.PKLength)

	core.NewKey(p.p, sk, pk, &buf)

	return &PrivateKey{params: p, sk: sk, pub: &PublicKey{params: p, pk: pk}}, nil
}

// NewPrivateKey returns the private key that key encodes, in the form
// [PrivateKey.Bytes] returns. It rejects a key of the wrong size, and a key
// that FAEST can't sign with: one whose OWF key has both low bits of its first
// byte set. It derives the public key from key, so the caller doesn't pass one.
func (p *Params) NewPrivateKey(key []byte) (*PrivateKey, error) {
	if len(key) != p.p.SKLength {
		return nil, errPrivSize
	}

	if !core.ValidKey(p.p, key) {
		return nil, errPrivKey
	}

	sk := append([]byte(nil), key...)
	pk := make([]byte, p.p.PKLength)

	core.PublicKey(p.p, pk, sk)

	return &PrivateKey{params: p, sk: sk, pub: &PublicKey{params: p, pk: pk}}, nil
}

// NewPublicKey returns the public key that key encodes, in the form
// [PublicKey.Bytes] returns. It checks only the size, as libfaest does: any
// string of the right size is a public key, and a signature under a key that
// has no private key can't verify.
func (p *Params) NewPublicKey(key []byte) (*PublicKey, error) {
	if len(key) != p.p.PKLength {
		return nil, errPubSize
	}

	return &PublicKey{params: p, pk: append([]byte(nil), key...)}, nil
}

// PrivateKey is a FAEST private key. It is immutable and safe for concurrent
// use. It implements [crypto.Signer] and [crypto.MessageSigner].
type PrivateKey struct {
	params *Params
	sk     []byte
	pub    *PublicKey
}

var (
	_ crypto.Signer        = (*PrivateKey)(nil)
	_ crypto.MessageSigner = (*PrivateKey)(nil)
)

// Bytes returns a copy of the encoding of the key. [Params.NewPrivateKey]
// reads it back. The bytes are secret.
func (k *PrivateKey) Bytes() []byte { return append([]byte(nil), k.sk...) }

// Params returns the parameter set of the key.
func (k *PrivateKey) Params() *Params { return k.params }

// Public returns the public key as a *[PublicKey], to satisfy [crypto.Signer].
func (k *PrivateKey) Public() crypto.PublicKey { return k.pub }

// PublicKey returns the public key.
func (k *PrivateKey) PublicKey() *PublicKey { return k.pub }

// Equal reports whether x is a *[PrivateKey] of the same set with the same
// bytes. It takes the same time for any two keys of the same set.
func (k *PrivateKey) Equal(x crypto.PrivateKey) bool {
	other, ok := x.(*PrivateKey)
	if !ok || other == nil || k.params != other.params {
		return false
	}

	return subtle.ConstantTimeCompare(k.sk, other.sk) == 1
}

// Sign signs msg and returns the signature. It implements [crypto.Signer], with
// msg where that interface says digest: FAEST signs the whole message, so opts
// must be nil or name no hash, that is, opts.HashFunc() must be 0. Any other
// opts is an error.
//
// If rand is nil, the signature is deterministic: the same key and message
// always give the same bytes. Otherwise Sign reads exactly lambda/8 bytes of
// noise from rand (16, 24 or 32 bytes), and returns the read's error if it
// fails. A hedged signature of the same message differs from call to call,
// and it still verifies.
//
// Unlike [Params.GenerateKey], Sign takes its reader as an argument, and a weak
// or malicious reader is safe to pass: the noise is hashed together with the
// secret key and the message, so the reader can't make the signature leak the
// key. A bad reader costs only the hedge.
func (k *PrivateKey) Sign(rand io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	return k.sign(core.Default(), rand, msg, opts)
}

// SignMessage signs msg, exactly as [PrivateKey.Sign] does. It implements
// [crypto.MessageSigner], so [crypto.SignMessage] can call it.
func (k *PrivateKey) SignMessage(rand io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	return k.sign(core.Default(), rand, msg, opts)
}

func (k *PrivateKey) sign(tier *core.Tier, rand io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != nil && opts.HashFunc() != 0 {
		return nil, errSignerOpts
	}

	h := core.NewHash(k.params.p)

	mustWrite(h, k.pub.pk)
	mustWrite(h, msg)

	return k.signHash(tier, h, rand)
}

// signHash signs the message that hash has absorbed after the public key. It
// consumes hash.
func (k *PrivateKey) signHash(tier *core.Tier, hash *sha3.SHAKE, rand io.Reader) ([]byte, error) {
	set := k.params.p
	sig := make([]byte, set.SigLength)

	defer hash.Reset() // core leaves its scratch in the hash

	// A zero noise gives the deterministic signature, as NULL does upstream
	// (faest.c:167-187).
	var noise [params.MaxLambdaBytes]byte

	rho := noise[:set.LambdaBytes]

	if rand != nil {
		// Read into sig, which is on the heap anyway, so that noise stays on the
		// stack: a slice that goes to an io.Reader escapes. core.Sign
		// overwrites every byte of sig.
		_, err := io.ReadFull(rand, sig[:len(rho)])
		if err != nil {
			return nil, err //nolint:wrapcheck // the reader's error says it all
		}

		copy(rho, sig)

		defer clear(noise[:])
	}

	core.Sign(tier, set, sig, hash, k.sk, k.pub.pk, rho)

	return sig, nil
}

// PublicKey is a FAEST public key. It is immutable and safe for concurrent use.
type PublicKey struct {
	params *Params
	pk     []byte
}

// Bytes returns a copy of the encoding of the key. [Params.NewPublicKey] reads
// it back.
func (k *PublicKey) Bytes() []byte { return append([]byte(nil), k.pk...) }

// Params returns the parameter set of the key.
func (k *PublicKey) Params() *Params { return k.params }

// Equal reports whether x is a *[PublicKey] of the same set with the same
// bytes.
func (k *PublicKey) Equal(x crypto.PublicKey) bool {
	other, ok := x.(*PublicKey)
	if !ok || other == nil || k.params != other.params {
		return false
	}

	return subtle.ConstantTimeCompare(k.pk, other.pk) == 1
}

// Verify reports whether sig is a valid signature of msg under pub. It returns
// false for a nil key, a signature of the wrong size, and a signature that
// doesn't verify. It handles only public data, so it takes variable time.
func Verify(pub *PublicKey, msg, sig []byte) bool {
	return verify(core.Default(), pub, msg, sig)
}

func verify(tier *core.Tier, pub *PublicKey, msg, sig []byte) bool {
	if pub == nil || len(sig) != pub.params.p.SigLength {
		return false
	}

	h := core.NewHash(pub.params.p)

	mustWrite(h, pub.pk)
	mustWrite(h, msg)

	return core.Verify(tier, pub.params.p, sig, h, pub.pk)
}

// mustWrite writes b to h. A SHAKE never fails to write.
func mustWrite(h *sha3.SHAKE, b []byte) {
	_, err := h.Write(b)
	if err != nil {
		panic(err)
	}
}
