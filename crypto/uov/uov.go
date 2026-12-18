package uov

import (
	"crypto"
	cryptorand "crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"errors"
	"fmt"
	"hash"
	"io"
	"slices"

	"go.dw1.io/x/crypto/uov/internal/gf" //nolint:depguard // depguard has no allowlist without a config
)

var (
	errParams         = errors.New("uov: invalid parameters")
	errSeedSize       = errors.New("uov: invalid seed size")
	errPubSize        = errors.New("uov: invalid public key size")
	errZeroPrivateKey = errors.New("uov: zero private key")
	errPublicKey      = errors.New("uov: nil or zero public key")
	errSignerOpts     = errors.New("uov: opts must not name a hash function")
	errSigningFailed  = errors.New("uov: no vinegar gave an invertible system, which takes a broken XOF")
	errSignature      = errors.New("uov: invalid signature")
)

// PrivateKey is a UOV private key. It is immutable and safe for concurrent use.
// It implements [crypto.Signer].
type PrivateKey struct {
	params *Params
	seed   [SeedSize]byte
	pkSeed [pkSeedSize]byte
	o      []byte // the secret matrix O, column by column
	p1     []byte // P1, shared with pub
	s      []byte // S = (P1 + P1ᵀ)·O + P2
	pub    *PublicKey
}

var _ crypto.Signer = (*PrivateKey)(nil)

// GenerateKey generates a private key with the given parameters from a seed
// that it reads from rand, or from crypto/rand if rand is nil. The key is only
// as strong as rand, so pass nil unless you need a repeatable key, as a test
// does.
func GenerateKey(params *Params, rand io.Reader) (*PrivateKey, error) {
	if !params.known() {
		return nil, errParams
	}

	var seed [SeedSize]byte

	defer clear(seed[:])

	err := readRand(rand, seed[:])
	if err != nil {
		return nil, err
	}

	return newKey(gf.Default(), params, &seed), nil
}

// NewKeyFromSeed returns the private key with the given parameters that the
// SeedSize-byte seed derives, as rust-uov's keypair_from_seed and pqov's key
// generation do. The same seed always gives the same key. The seed is a
// secret: it can recompute the key.
func NewKeyFromSeed(params *Params, seed []byte) (*PrivateKey, error) {
	if !params.known() {
		return nil, errParams
	}

	if len(seed) != SeedSize {
		return nil, errSeedSize
	}

	return newKey(gf.Default(), params, (*[SeedSize]byte)(seed)), nil
}

// Params returns the parameter set of the key.
func (k *PrivateKey) Params() *Params { return k.params }

// Public returns the public key of k, as a *[PublicKey]. It implements
// [crypto.Signer].
func (k *PrivateKey) Public() crypto.PublicKey { return k.pub }

// PublicKey returns the public key of k.
func (k *PrivateKey) PublicKey() *PublicKey { return k.pub }

// Seed returns the seed that derives k, which is all that needs to be stored:
// [NewKeyFromSeed] derives the same key from it. It is the private key of
// pqov's pkc-skc variant. It is a secret.
func (k *PrivateKey) Seed() []byte { return slices.Clone(k.seed[:]) }

// Bytes returns the expanded private key: the seed, then O, P1 and S. It is
// the private key of pqov's classic and pkc variants, and rust-uov's
// SecretKey.as_bytes. Its first SeedSize bytes are the seed, which is all
// that [NewKeyFromSeed] needs to load it.
func (k *PrivateKey) Bytes() []byte {
	b := make([]byte, 0, k.params.PrivateKeySize())
	b = append(b, k.seed[:]...)
	b = append(b, k.o...)
	b = append(b, k.p1...)

	return append(b, k.s...)
}

// CompressedPublicKey returns the public key of k in compressed form: the
// public-key seed, then P3. [NewPublicKey] loads it.
func (k *PrivateKey) CompressedPublicKey() []byte {
	b := make([]byte, 0, k.params.CompressedPublicKeySize())
	b = append(b, k.pkSeed[:]...)

	return append(b, k.pub.pk[k.params.p12Len():]...)
}

// Equal reports whether x is a *PrivateKey of the same set and seed as k.
func (k *PrivateKey) Equal(x crypto.PrivateKey) bool {
	xx, ok := x.(*PrivateKey)

	return ok && xx != nil && k.params == xx.params && subtle.ConstantTimeCompare(k.seed[:], xx.seed[:]) == 1
}

// Sign signs message, which it reads whole, as UOV signs the message itself,
// not a digest of it. It reads a 16-byte salt from rand, or from crypto/rand
// if rand is nil. opts must be nil, an [*Options], or any other
// [crypto.SignerOpts] whose HashFunc returns 0; an [*Options] can replace
// SHAKE256.
//
// The salt needs to be unique, not secret. A reader that repeats a salt only
// makes Sign repeat its signature of the same message, and can't leak the key.
func (k *PrivateKey) Sign(rand io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	return k.sign(gf.Default(), rand, message, opts)
}

func (k *PrivateKey) sign(tier *gf.Tier, rand io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if k.params == nil {
		return nil, errZeroPrivateKey
	}

	if opts != nil && opts.HashFunc() != 0 {
		return nil, errSignerOpts
	}

	var salt [saltSize]byte

	err := readRand(rand, salt[:])
	if err != nil {
		return nil, err
	}

	o, _ := opts.(*Options)
	sig := make([]byte, k.params.SignatureSize())

	err = sign(tier, k, message, &salt, o.newXOF(), sig)
	if err != nil {
		return nil, err
	}

	return sig, nil
}

// readRand fills buf from rand, or from crypto/rand if rand is nil.
func readRand(rand io.Reader, buf []byte) error {
	if rand == nil {
		_, _ = cryptorand.Read(buf) // it never fails

		return nil
	}

	_, err := io.ReadFull(rand, buf)

	return err //nolint:wrapcheck // the reader's error says it all
}

// PublicKey is a UOV public key. It is immutable and safe for concurrent use.
type PublicKey struct {
	params *Params
	pk     []byte // P1‖P2‖P3, row by row
}

// NewPublicKey returns the public key with the given parameters that key
// encodes, either expanded, in the form [PublicKey.Bytes] returns, or
// compressed, in the form [PrivateKey.CompressedPublicKey] returns. It expands
// a compressed key, with AES-128. It checks only the size, as rust-uov and
// pqov do, so get the key from a source you trust.
func NewPublicKey(params *Params, key []byte) (*PublicKey, error) {
	if !params.known() {
		return nil, errParams
	}

	switch len(key) {
	case params.PublicKeySize():
		return &PublicKey{params: params, pk: slices.Clone(key)}, nil
	case params.CompressedPublicKeySize():
		expanded := make([]byte, params.PublicKeySize())
		expandP12(params, (*[pkSeedSize]byte)(key), expanded)
		copy(expanded[params.p12Len():], key[pkSeedSize:])

		return &PublicKey{params: params, pk: expanded}, nil
	default:
		return nil, errPubSize
	}
}

// Params returns the parameter set of the key.
func (k *PublicKey) Params() *Params { return k.params }

// Bytes returns the expanded public key: P1, P2 and P3. It is the public key
// of pqov's classic variant, and rust-uov's PublicKey.as_bytes.
func (k *PublicKey) Bytes() []byte { return slices.Clone(k.pk) }

// Equal reports whether x is a *PublicKey of the same set and encoding as k.
func (k *PublicKey) Equal(x crypto.PublicKey) bool {
	xx, ok := x.(*PublicKey)

	return ok && xx != nil && k.params == xx.params && subtle.ConstantTimeCompare(k.pk, xx.pk) == 1
}

// Options can replace SHAKE256 in signing and verifying. Pass an *Options to
// [PrivateKey.Sign] and [VerifyWithOptions]. A nil *Options, or a nil NewXOF,
// selects SHAKE256.
type Options struct {
	// NewXOF returns a new XOF to use in place of SHAKE256: for the target,
	// which hashes the message and the salt, and for the vinegar, which also
	// hashes the secret seed. It must return a cryptographic XOF whose time
	// doesn't depend on its input, such as TurboSHAKE or KT128 at level 1, or
	// TurboSHAKE256 or KT256 at levels 3 and 5.
	//
	// The signatures verify only with the same XOF, and no other UOV
	// implementation accepts them. A faster XOF makes Sign and Verify faster
	// for long messages, and changes little for short ones. If the XOF
	// implements [encoding.BinaryAppender] and [encoding.BinaryUnmarshaler],
	// Sign hashes the message once; otherwise it hashes it again for each
	// vinegar it tries.
	//
	// The XOF's output must not run out: Sign and VerifyWithOptions fail if
	// Read stops early, as [hash.XOF] allows, or if Write fails.
	NewXOF func() hash.XOF
}

var _ crypto.SignerOpts = (*Options)(nil)

// HashFunc returns 0, to implement [crypto.SignerOpts]: UOV signs the message
// itself.
func (*Options) HashFunc() crypto.Hash { return 0 }

// newXOF returns the XOF constructor that o selects.
func (o *Options) newXOF() func() hash.XOF {
	if o == nil || o.NewXOF == nil {
		return newSHAKE256
	}

	return o.NewXOF
}

func newSHAKE256() hash.XOF { return sha3.NewSHAKE256() }

// absorb writes each part to h. Unlike hash.Hash, hash.XOF doesn't promise
// that Write never fails.
func absorb(h hash.XOF, parts ...[]byte) error {
	for _, part := range parts {
		_, err := h.Write(part)
		if err != nil {
			return fmt.Errorf("uov: the XOF failed to absorb its input: %w", err)
		}
	}

	return nil
}

// squeeze fills out from h. hash.XOF lets Read stop early, with io.EOF, and
// Sign must not go on then: the vinegar would keep a tail of zeros, and the
// same bytes of the signature would be O·x, which leaks O.
func squeeze(h hash.XOF, out []byte) error {
	_, err := io.ReadFull(h, out)
	if err != nil {
		return fmt.Errorf("uov: the XOF gave too little output: %w", err)
	}

	return nil
}

// Verify reports whether sig is a valid signature of message under pub.
func Verify(pub *PublicKey, message, sig []byte) bool {
	return VerifyWithOptions(pub, message, sig, nil) == nil
}

// VerifyWithOptions checks that sig is a valid signature of message under pub,
// with the XOF that opts selects, and returns nil if it is. A nil opts selects
// SHAKE256.
func VerifyWithOptions(pub *PublicKey, message, sig []byte, opts *Options) error {
	return verifyWith(gf.Default(), pub, message, sig, opts)
}

func verifyWith(tier *gf.Tier, pub *PublicKey, message, sig []byte, opts *Options) error {
	if pub == nil || pub.params == nil {
		return errPublicKey
	}

	if !verify(tier, pub, message, sig, opts.newXOF()) {
		return errSignature
	}

	return nil
}
