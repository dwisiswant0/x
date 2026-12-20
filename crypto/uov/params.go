package uov

import "go.dw1.io/x/crypto/uov/internal/gf" //nolint:depguard // depguard has no allowlist without a config

const (
	// SeedSize is the size in bytes of the seed that [NewKeyFromSeed] takes
	// and [PrivateKey.Seed] returns.
	SeedSize = 32

	pkSeedSize = 16
	saltSize   = 16
)

// Params is one of the four UOV parameter sets. Get one from [IS], [IP], [III]
// or [V]. A Params is immutable and safe for concurrent use, and two values
// are equal exactly when they are the same set.
type Params struct {
	name string // as String returns it
	ov   string // pqov's name, which heads its known-answer files
	bits int    // per field element
	n    int    // variables
	m    int    // equations, and oil variables
}

// The four singletons. Keys keep a pointer to theirs, so that Equal can compare
// sets by identity.
//
//nolint:gochecknoglobals,mnd // the sets of the specification are read-only singletons, as crypto/ecdh's curves are
var (
	paramsIS  = &Params{name: "UOV-Is", ov: "OV(16,160,64)", bits: 4, n: 160, m: 64}
	paramsIP  = &Params{name: "UOV-Ip", ov: "OV(256,119,45)", bits: 8, n: 119, m: 45}
	paramsIII = &Params{name: "UOV-III", ov: "OV(256,193,72)", bits: 8, n: 193, m: 72}
	paramsV   = &Params{name: "UOV-V", ov: "OV(256,259,96)", bits: 8, n: 259, m: 96}
)

// IS returns the UOV-Is parameter set: NIST level 1, over GF(16), with the
// smallest signatures. Use it if you're not sure which set you need.
func IS() *Params { return paramsIS }

// IP returns the UOV-Ip parameter set: NIST level 1, over GF(256). It is
// faster than [IS], with a smaller public key and larger signatures.
func IP() *Params { return paramsIP }

// III returns the UOV-III parameter set: NIST level 3, over GF(256).
func III() *Params { return paramsIII }

// V returns the UOV-V parameter set: NIST level 5, over GF(256).
func V() *Params { return paramsV }

// String returns the name of the set, such as "UOV-Is". It is for display
// only: don't parse it, and don't expect it to stay the same between versions.
func (p *Params) String() string { return p.name }

// PublicKeySize returns the size in bytes of an expanded public key, the form
// that [PublicKey.Bytes] returns.
func (p *Params) PublicKeySize() int { return p.mb() * triangle(p.n) }

// CompressedPublicKeySize returns the size in bytes of a compressed public
// key, the form that [PrivateKey.CompressedPublicKey] returns.
func (p *Params) CompressedPublicKeySize() int { return pkSeedSize + p.PublicKeySize() - p.p12Len() }

// PrivateKeySize returns the size in bytes of an expanded private key, the
// form that [PrivateKey.Bytes] returns.
func (p *Params) PrivateKeySize() int { return SeedSize + p.oLen() + p.p12Len() }

// SignatureSize returns the size in bytes of a signature.
func (p *Params) SignatureSize() int { return p.packedLen(p.n) + saltSize }

// known reports whether p is one of the four sets. Params is exported, so a
// caller can make a zero one, or copy a set, and neither is a set that this
// package knows.
func (p *Params) known() bool {
	switch p {
	case paramsIS, paramsIP, paramsIII, paramsV:
		return true
	default:
		return false
	}
}

// v returns the number of vinegar variables.
func (p *Params) v() int { return p.n - p.m }

// mb returns the size in bytes of an m-vector, and of a packed vector of oil
// variables.
func (p *Params) mb() int { return p.packedLen(p.m) }

// vb returns the size in bytes of a packed vector of vinegar variables.
func (p *Params) vb() int { return p.packedLen(p.v()) }

// oLen returns the size in bytes of the secret matrix O, which has v rows and
// m columns and is stored column by column.
func (p *Params) oLen() int { return p.vb() * p.m }

// p1Len returns the size in bytes of P1, the v×v upper-triangular block of the
// public map.
func (p *Params) p1Len() int { return p.mb() * triangle(p.v()) }

// p12Len returns the size in bytes of P1 and P2, the v×m block that follows
// it, which the public-key seed expands to.
func (p *Params) p12Len() int { return p.p1Len() + p.mb()*p.v()*p.m }

// packedLen returns the size in bytes of n packed elements.
func (p *Params) packedLen(n int) int { return n * p.bits / 8 } //nolint:mnd // 8 bits to a byte

// triangle returns the number of entries of an n×n upper-triangular matrix.
func triangle(n int) int { return n * (n + 1) / 2 } //nolint:mnd // the formula

// field returns the kernels of tier for the field of p.
func (p *Params) field(tier *gf.Tier) *gf.Field { return tier.Field(p.bits) }
