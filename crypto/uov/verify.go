package uov

import (
	"crypto/subtle"
	"hash"

	"go.dw1.io/x/crypto/uov/internal/gf" //nolint:depguard // depguard has no allowlist without a config
)

// verify reports whether sig is a signature of msg under pub, as rust-uov's
// verify_with_xof does: the public map P = (P1 P2; 0 P3), evaluated at the
// signature's w, must equal the hash of msg‖salt.
//
//nolint:varnamelen // the names are the specification's, as the top of keygen.go says
func verify(tier *gf.Tier, pub *PublicKey, msg, sig []byte, newXOF func() hash.XOF) bool {
	p := pub.params
	if len(sig) != p.SignatureSize() {
		return false
	}

	f := p.field(tier)
	v, n, mb := p.v(), p.n, p.mb()
	w, salt := sig[:p.packedLen(n)], sig[p.packedLen(n):]

	elemsLen, preparedLen := f.Sizes(len(w))
	buf := make([]byte, elemsLen+preparedLen+n*mb+2*mb)
	elems, rest := buf[:elemsLen], buf[elemsLen:]
	prepared, rest := rest[:preparedLen], rest[preparedLen:]
	px, rest := rest[:n*mb], rest[n*mb:]
	y, digest := rest[:mb], rest[mb:]

	x := f.NewMultipliers(prepared, elems, w)

	// Row i of px is row i of P times w. The rows of P1, then of P2, then of
	// P3, follow each other in the key, and those of P1 and P3 start on the
	// diagonal. The loops call MulAdd themselves, because a helper around it
	// is too big to inline and would add a call per row.
	entries := pub.pk
	for i := range v {
		row := entries[:(v-i)*mb]
		x.MulAdd(i, 0, row, px[i*mb:(i+1)*mb], mb)
		entries = entries[len(row):]
	}

	for i := range v {
		row := entries[:(n-v)*mb]
		x.MulAdd(v, 0, row, px[i*mb:(i+1)*mb], mb)
		entries = entries[len(row):]
	}

	for i := v; i < n; i++ {
		row := entries[:(n-i)*mb]
		x.MulAdd(i, 0, row, px[i*mb:(i+1)*mb], mb)
		entries = entries[len(row):]
	}

	x.MulAdd(0, n, px, y, mb)

	h := newXOF()
	if absorb(h, msg, salt) != nil || squeeze(h, digest) != nil {
		return false
	}

	return subtle.ConstantTimeCompare(y, digest) == 1
}
