package faest

import (
	"bytes"
	"crypto/aes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"go.dw1.io/x/crypto/faest/internal/core"      //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/faesttest" //nolint:depguard // depguard has no allowlist without a config
)

// katDigests are the SHA-256 digests of the ten signatures of each set, from
// kat_sha256 in src/test/vectors.h.
//
//nolint:gochecknoglobals // read-only test data
var katDigests = map[string]string{
	"FAEST-128s":    "8cc25b2cc36708d2d3a1593a6ff926979aad12d6b1f090e5610f24a5b69f09f4",
	"FAEST-128f":    "b3ea979be573b92590feff731001c4c007cc534af05ba7531dade5b4f92e2d90",
	"FAEST-192s":    "d32ac4dfa193cff352ea3ff52b396dd1e57f51a3ad04a08eddbfefc11e683259",
	"FAEST-192f":    "f43b3e949d0fef282292dcf60e2e40febb2f5cb8b61f0a36576233281f2a96e4",
	"FAEST-256s":    "35e3a566efbf9180f6fc497fc2e7c2c5100203c7097bd9e3876ef8c34b6fdcb8",
	"FAEST-256f":    "b7e3bd455d15b7226713f917f9ca8f6c635b0d364c3e342efce7e3347a125da9",
	"FAEST-EM-128s": "9830f93e6614ffdc84c89c2108a26dbba9e66e3b0176115a7b6f661e54296d41",
	"FAEST-EM-128f": "b8a58fda73120eb6e70fce55e3b56e4b93dac104c544a4185e5eb1c1056da487",
	"FAEST-EM-192s": "a74741c9ffe461a0c44f9146e46d4de4ccfa9701d37dffdcc7456a7af8914c39",
	"FAEST-EM-192f": "12c97fe66473287be4b6a392adbf0f089bd68e0af052a932f854cfda4ff7dcd8",
	"FAEST-EM-256s": "84e526289784ea865e3885fbcddffd051be646545ff8abf930ea6b0b9114a673",
	"FAEST-EM-256f": "c7ddab0d53a21c1fcfc017bb6ff3746ec97e0e7682eb95a646c32fc4f835d61f",
}

// drbg is the AES-256 counter-mode DRBG of src/test/test.c:127-190, which
// derives the keys, messages and noise of the known-answer test.
type drbg struct {
	key [32]byte
	v   [16]byte
}

func newDRBG(seed []byte) *drbg {
	d := new(drbg)
	d.update(seed)

	return d
}

// keystream fills out with the blocks of the counter, which it increments
// before each block (test.c:127-152).
func (d *drbg) keystream(out []byte) {
	block, err := aes.NewCipher(d.key[:])
	if err != nil {
		panic(err)
	}

	var blk [16]byte

	for len(out) > 0 {
		for i := len(d.v) - 1; i >= 0; i-- {
			d.v[i]++

			if d.v[i] != 0 {
				break
			}
		}

		block.Encrypt(blk[:], d.v[:])
		out = out[copy(out, blk[:]):]
	}
}

// update mixes provided, if any, into the key and the counter (test.c:154-166).
func (d *drbg) update(provided []byte) {
	var mixed [48]byte

	d.keystream(mixed[:])

	for i := range provided {
		mixed[i] ^= provided[i]
	}

	copy(d.key[:], mixed[:32])
	copy(d.v[:], mixed[32:])
}

// fill fills out and then advances the state (test.c:175-180).
func (d *drbg) fill(out []byte) {
	d.keystream(out)
	d.update(nil)
}

// TestKAT ports the known-answer test of src/test/test.c:270-310 to the public
// API: ten signatures per set, from keys, messages and noise that a DRBG
// derives, must hash to the digest of vectors.h. Each signature must also
// verify, and must not verify once changed.
func TestKAT(t *testing.T) {
	t.Parallel()

	for _, tier := range testTiers(t) {
		t.Run(tier.Name, func(t *testing.T) {
			t.Parallel()

			for _, set := range allSets() {
				// The generic tier runs only the f sets when time is short, as
				// upstream's soft test does (test.c:256-258).
				if faesttest.Quick() && tier.Name == "generic" && !strings.HasSuffix(set.String(), "f") {
					continue
				}

				t.Run(set.String(), func(t *testing.T) {
					t.Parallel()

					runKAT(t, tier, set)
				})
			}
		})
	}
}

// runKAT signs the ten messages of one set and compares the digest of the
// signatures with vectors.h.
func runKAT(t *testing.T, tier *core.Tier, set *Params) {
	t.Helper()

	entropy := make([]byte, 48)
	for i := range entropy {
		entropy[i] = byte(i)
	}

	requests := newDRBG(entropy)
	digest := sha256.New()

	for idx := range 10 {
		seed := make([]byte, 48)
		requests.fill(seed)

		msg := make([]byte, 33*(idx+1))
		requests.fill(msg)

		key, rho := katKey(t, set, seed)

		sig, err := key.sign(tier, bytes.NewReader(rho), msg, nil)
		if err != nil {
			t.Fatalf("sign %d: %v", idx, err)
		}

		digest.Write(sig)

		if !verify(tier, key.PublicKey(), msg, sig) {
			t.Errorf("signature %d doesn't verify", idx)
		}

		sig[len(sig)/2] ^= 1

		if verify(tier, key.PublicKey(), msg, sig) {
			t.Errorf("signature %d verifies after a change", idx)
		}
	}

	if got, want := hex.EncodeToString(digest.Sum(nil)), katDigests[set.String()]; got != want {
		t.Errorf("sha256 of the signatures = %s, want %s", got, want)
	}
}

// katKey derives the key and the noise of one known-answer run from seed, as
// test.c:287-294 does: OWF keys until one is valid, then the OWF input.
//
//nolint:varnamelen // test code uses short names and literals
func katKey(t *testing.T, set *Params, seed []byte) (*PrivateKey, []byte) {
	t.Helper()

	gen := newDRBG(seed)
	sk := make([]byte, set.PrivateKeySize())
	rho := make([]byte, set.p.LambdaBytes)

	for {
		gen.fill(sk[set.p.OWFInputLength:])

		if sk[set.p.OWFInputLength]&3 != 3 {
			break
		}
	}

	gen.fill(sk[:set.p.OWFInputLength])
	gen.fill(rho)

	key, err := set.NewPrivateKey(sk)
	if err != nil {
		t.Fatalf("NewPrivateKey: %v", err)
	}

	return key, rho
}
