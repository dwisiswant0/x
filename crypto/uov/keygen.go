package uov

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha3"
	"crypto/subtle"
	"slices"

	"go.dw1.io/x/crypto/uov/internal/gf" //nolint:depguard // depguard has no allowlist without a config
)

// The names in this file and in sign.go and verify.go are those of the UOV
// specification: n variables, of which v are vinegar and o oil, m equations,
// and the matrices O, P1, P2, P3 and S. mb is the size in bytes of an
// m-vector.

// newKey derives the key pair of seed, as rust-uov's keypair_from_seed does:
//
//   - SHAKE256(seed) gives the public-key seed, then the secret matrix O;
//   - the public-key seed expands to P1 and P2;
//   - a = P1·O + P2, S = a + P1ᵀ·O and P3 = UT(Oᵀ·a), where UT folds a square
//     matrix into an upper-triangular one.
//
//nolint:varnamelen // the names are the specification's, as the top of keygen.go says
func newKey(tier *gf.Tier, p *Params, seed *[SeedSize]byte) *PrivateKey {
	var pkSeed [pkSeedSize]byte

	oBytes := make([]byte, p.oLen())

	h := sha3.NewSHAKE256()
	_, _ = h.Write(seed[:])
	_, _ = h.Read(pkSeed[:])
	_, _ = h.Read(oBytes)
	h.Reset()

	pk := make([]byte, p.PublicKeySize())
	expandP12(p, &pkSeed, pk)
	p1, p2, p3 := pk[:p.p1Len()], pk[p.p1Len():p.p12Len()], pk[p.p12Len():]

	f := p.field(tier)
	elemsLen, preparedLen := f.Sizes(len(oBytes))
	elems, prepared := make([]byte, elemsLen), make([]byte, preparedLen)
	oMat := f.NewMultipliers(prepared, elems, oBytes)

	a := slices.Clone(p2)
	mulAddP1O(p, oMat, p1, a)

	column := make([]byte, p.v()*p.mb())
	foldOtA(p, oMat, a, p3, column)

	// S is a + P1ᵀ·O, and P3 was the last use of a, so S takes its place.
	s := a
	mulAddP1tO(p, oMat, p1, s, column)

	clear(elems)
	clear(prepared)
	clear(column)

	return &PrivateKey{
		params: p,
		seed:   *seed,
		pkSeed: pkSeed,
		o:      oBytes,
		p1:     p1,
		s:      s,
		pub:    &PublicKey{params: p, pk: pk},
	}
}

// mulAddP1O adds P1·O to a. Row i of P1 holds its entries i to v-1, and O is
// stored column by column, so its entry (j, r) is element r*v + j.
//
//nolint:varnamelen // the names are the specification's, as the top of keygen.go says
func mulAddP1O(p *Params, oMat gf.Multipliers, p1, a []byte) {
	v, mb := p.v(), p.mb()
	row := p.m * mb

	for i := range v {
		oMat.MulAdd(i, v, p1[:(v-i)*mb], a[i*row:(i+1)*row], mb)
		p1 = p1[(v-i)*mb:]
	}
}

// mulAddP1tO adds P1ᵀ·O to s. Column c of P1 holds its entries 0 to c, which
// mulAddP1tO gathers in column, of v m-vectors.
//
//nolint:varnamelen // the names are the specification's, as the top of keygen.go says
func mulAddP1tO(p *Params, oMat gf.Multipliers, p1, s, column []byte) {
	v, mb := p.v(), p.mb()
	row := p.m * mb

	for c := range v {
		for i := range c + 1 {
			copy(column[i*mb:], p1[(i*(2*v-i-1)/2+c)*mb:][:mb])
		}

		oMat.MulAdd(0, v, column[:(c+1)*mb], s[c*row:(c+1)*row], mb)
	}
}

// foldOtA writes UT(Oᵀ·a) to p3, using column, of v m-vectors, as scratch.
//
//nolint:varnamelen // the names are the specification's, as the top of keygen.go says
func foldOtA(p *Params, oMat gf.Multipliers, a, p3, column []byte) {
	v, o, mb := p.v(), p.m, p.mb()
	row := o * mb

	// Row j of ota holds column j of Oᵀ·a. Gathering each column of a costs a
	// copy, but keeps MulAdd on rows of mb bytes, which its kernels take
	// several at a time. One MulAdd over whole rows of a runs the kernels one
	// row at a time, and measured 5 to 12% slower on UOV-Is and UOV-V.
	ota := make([]byte, o*row)
	defer clear(ota)

	for j := range o {
		for i := range v {
			copy(column[i*mb:], a[i*row+j*mb:][:mb])
		}

		oMat.MulAdd(0, v, column, ota[j*row:(j+1)*row], mb)
	}

	for r := range o {
		for c := r; c < o; c++ {
			if c == r {
				copy(p3, ota[(r*o+c)*mb:][:mb])
			} else {
				subtle.XORBytes(p3, ota[(r*o+c)*mb:][:mb], ota[(c*o+r)*mb:][:mb])
			}

			p3 = p3[mb:]
		}
	}
}

// expandP12 fills the first p.p12Len() bytes of pk, which must be zero, with P1
// and P2: AES-128 in counter mode under the public-key seed, with a 128-bit
// big-endian counter from 0.
func expandP12(p *Params, pkSeed *[pkSeedSize]byte, pk []byte) { //nolint:varnamelen // pk, as the specification says
	block, err := aes.NewCipher(pkSeed[:])
	if err != nil {
		panic("uov: " + err.Error()) // unreachable: the key is 16 bytes
	}

	var iv [aes.BlockSize]byte

	cipher.NewCTR(block, iv[:]).XORKeyStream(pk[:p.p12Len()], pk[:p.p12Len()])
}
