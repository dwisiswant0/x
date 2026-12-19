package uov

import (
	"crypto/aes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"slices"
	"testing"

	"go.dw1.io/x/crypto/uov/internal/gf" //nolint:depguard // depguard has no allowlist without a config
)

// katDigests are the SHA-256 digests of pqov's known-answer files, in the
// order classic, pkc, pkc-skc, from SHA256SUMS at pqov commit 7409e038.
// rust-uov's tests/kat.rs checks the first two of each set.
//
//nolint:gochecknoglobals // read-only test data
var katDigests = map[*Params][3]string{
	paramsIS: {
		"009a5a002c1e385055e596cb1d2a5100718770378255a15fa08884f6cb84e00d",
		"5a8219aaed55759825e86b78991fcb25d09985aaa9ffbb0001b2e6e0c9c5a944",
		"461679a78490f47c7b5b91024868828274946a798d55d52718166ab882155ed4",
	},
	paramsIP: {
		"0ff65c2284215009dfecf873128d6dafa35d4b73d1873da27c9eb87a36a478dd",
		"cf1de4ef6b4ec3476b36889b355423fa1dc01f18853d239fea5925028153f592",
		"8249d5c417e8b7fc906102244f1339f0e8a95a875777e08272d8b648c6204a98",
	},
	paramsIII: {
		"908facfe4f24e549693cbb67507c14a07fab8f0f8cf5d654998a19d27567eecc",
		"a03105ede4ed28ab5fea8d477768066022da2a5fc81341b1b300c791ef7ac288",
		"17db0e5c11722f22707cb1af77b8883007ff7f20beb309f4ebb294cffb3d4839",
	},
	paramsV: {
		"5bb6ce23a48242e941ed39a28df90d600f5c7b8a00f4150eba04a778d6f2eda9",
		"7f15d71bafdf154dbd2fe2daacf1307179d905434a21f58009e5dc4deb17bdcd",
		"0c363914e0f78e50b55fec7bba373a6a37de40be3094a987ad31186d20a9beac",
	},
}

// drbg is the AES-256 counter-mode DRBG of NIST's PQCgenKAT_sign, as
// rust-uov's tests/kat.rs implements it. Read fills its argument, then
// advances the state, so each call is one randombytes call.
type drbg struct {
	key [32]byte
	v   [16]byte
}

func newDRBG(seed *[48]byte) *drbg {
	d := new(drbg)
	d.update(seed)

	return d
}

func (d *drbg) Read(out []byte) (int, error) {
	d.keystream(out)
	d.update(new([48]byte))

	return len(out), nil
}

// keystream fills out with the blocks of the counter, which it increments
// before each block.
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

// update mixes provided into the key and the counter.
func (d *drbg) update(provided *[48]byte) {
	var mixed [48]byte

	d.keystream(mixed[:])

	for i := range provided {
		mixed[i] ^= provided[i]
	}

	copy(d.key[:], mixed[:32])
	copy(d.v[:], mixed[32:])
}

// katFiles returns the SHA-256 digests of the classic, pkc and pkc-skc
// known-answer files of p, which PQCgenKAT_sign would write with the keys and
// signatures of tier. The three files share their keys, messages and
// signatures, and differ in the forms of the keys they print.
//
//nolint:varnamelen // test code uses short names and literals
func katFiles(t *testing.T, tier *gf.Tier, p *Params) [3]string {
	t.Helper()

	var files [3]hash.Hash

	for i, variant := range []string{"classic", "pkc", "pkc-skc"} {
		files[i] = sha256.New()
		_, _ = fmt.Fprintf(files[i], "# %s-%s\n\n", p.ov, variant)
	}

	var entropySeed [48]byte
	for i := range entropySeed {
		entropySeed[i] = byte(i)
	}

	entropy := newDRBG(&entropySeed)

	for count := range 100 {
		var seed [48]byte

		_, _ = entropy.Read(seed[:])
		msg := make([]byte, 33*(count+1))
		_, _ = entropy.Read(msg)

		k, sig := katSign(t, tier, p, newDRBG(&seed), msg, count)

		sk := k.Bytes()
		sm := slices.Concat(msg, sig)
		keys := [3][2][]byte{{k.pub.pk, sk}, {k.CompressedPublicKey(), sk}, {k.CompressedPublicKey(), k.Seed()}}

		for i, f := range files {
			_, _ = fmt.Fprintf(f, "count = %d\nseed = %X\nmlen = %d\nmsg = %X\npk = %X\nsk = %X\nsmlen = %d\nsm = %X\n\n",
				count, seed, len(msg), msg, keys[i][0], keys[i][1], len(sm), sm)
		}
	}

	var digests [3]string
	for i, f := range files {
		digests[i] = hex.EncodeToString(f.Sum(nil))
	}

	return digests
}

// katSign derives the key of p from rng, and signs msg with it, as
// PQCgenKAT_sign does for test count. The signature must verify, and must stop
// verifying when a bit of it flips.
//
//nolint:varnamelen // test code uses short names and literals
func katSign(t *testing.T, tier *gf.Tier, p *Params, rng *drbg, msg []byte, count int) (*PrivateKey, []byte) {
	t.Helper()

	var seed [SeedSize]byte

	_, _ = rng.Read(seed[:])
	k := newKey(tier, p, &seed)

	sig, err := k.sign(tier, rng, msg, nil)
	if err != nil {
		t.Fatalf("count %d: %v", count, err)
	}

	if verifyWith(tier, k.pub, msg, sig, nil) != nil {
		t.Fatalf("count %d: the signature doesn't verify", count)
	}

	sig[count%len(sig)] ^= 1 << (count % 8)
	if verifyWith(tier, k.pub, msg, sig, nil) == nil {
		t.Fatalf("count %d: a changed signature verifies", count)
	}

	sig[count%len(sig)] ^= 1 << (count % 8)

	return k, sig
}

// TestKAT reproduces pqov's known-answer files for every parameter set, as
// rust-uov's tests/kat.rs does, and checks their digests. With -short or the
// race detector it covers IS and IP only.
func TestKAT(t *testing.T) {
	t.Parallel()

	for _, tier := range testTiers(t) {
		t.Run(tier.Name, func(t *testing.T) {
			t.Parallel()

			for _, p := range testSets() {
				t.Run(p.String(), func(t *testing.T) {
					t.Parallel()

					if got, want := katFiles(t, tier, p), katDigests[p]; got != want {
						t.Errorf("digests (classic, pkc, pkc-skc) = %v, want %v", got, want)
					}
				})
			}
		})
	}
}
