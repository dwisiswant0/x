package faest

import (
	"bytes"
	"crypto"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"testing"
	"testing/cryptotest"
	"testing/iotest"

	"go.dw1.io/x/crypto/faest/internal/faesttest" //nolint:depguard // depguard has no allowlist without a config
)

// moduleRoot is the module directory, relative to this test.
const moduleRoot = "."

// apiSets are the sets that the API tests sign with: one of each kind of
// one-way function, both with fast signing.
//
//nolint:gochecknoglobals // read-only test data
var apiSets = []*Params{FAEST128f(), FAESTEM128f()}

var testMsg = []byte("a message, in several pieces") //nolint:gochecknoglobals // read-only test data

var errBoom = errors.New("boom")

// seedOf returns a seed of SeedSize bytes, all b.
func seedOf(b byte) []byte {
	return bytes.Repeat([]byte{b}, SeedSize)
}

func mustKey(tb testing.TB, p *Params, b byte) *PrivateKey {
	tb.Helper()

	key, err := p.NewKeyFromSeed(seedOf(b))
	if err != nil {
		tb.Fatalf("%s.NewKeyFromSeed: %v", p, err)
	}

	return key
}

func mustSign(tb testing.TB, key *PrivateKey, rand io.Reader, msg []byte) []byte {
	tb.Helper()

	sig, err := key.Sign(rand, msg, nil)
	if err != nil {
		tb.Fatalf("Sign: %v", err)
	}

	return sig
}

func TestParams(t *testing.T) {
	t.Parallel()

	sets := allSets()
	if len(sets) != 12 {
		t.Fatalf("allSets() has %d sets, want 12", len(sets))
	}

	// The sizes of the 12 sets (pk, sk, sig), from the *_PUBLICKEYBYTES,
	// *_SECRETKEYBYTES and *_SIGBYTES of src/include/faest*.h.
	want := map[string][3]int{
		"FAEST-128s":    {32, 32, 4066},
		"FAEST-128f":    {32, 32, 5170},
		"FAEST-192s":    {48, 40, 9410},
		"FAEST-192f":    {48, 40, 11738},
		"FAEST-256s":    {48, 48, 16626},
		"FAEST-256f":    {48, 48, 20856},
		"FAEST-EM-128s": {32, 32, 3466},
		"FAEST-EM-128f": {32, 32, 4170},
		"FAEST-EM-192s": {48, 48, 7874},
		"FAEST-EM-192f": {48, 48, 9818},
		"FAEST-EM-256s": {64, 64, 14554},
		"FAEST-EM-256f": {64, 64, 18084},
	}

	seen := map[*Params]bool{}

	for _, set := range sets {
		if seen[set] {
			t.Errorf("%s appears twice", set)
		}

		seen[set] = true

		sizes, ok := want[set.String()]
		if !ok {
			t.Errorf("unexpected set %q", set)

			continue
		}

		got := [3]int{set.PublicKeySize(), set.PrivateKeySize(), set.SignatureSize()}
		if got != sizes {
			t.Errorf("%s: sizes (pk, sk, sig) = %v, want %v", set, got, sizes)
		}
	}
}

// TestNewKeyFromSeedGolden freezes NewKeyFromSeed: its keys must be those of
// faest_generic_keypair in libfaest at the pinned commit.
//
//nolint:varnamelen // test code uses short names and literals
func TestNewKeyFromSeedGolden(t *testing.T) {
	t.Parallel()

	vectors := faesttest.Load(t, moduleRoot)
	if len(vectors.Keygen) != 24 {
		t.Fatalf("the golden file has %d keygen entries, want 24", len(vectors.Keygen))
	}

	for i, kg := range vectors.Keygen {
		t.Run(fmt.Sprintf("%s/%d", kg.Name, i%2), func(t *testing.T) {
			t.Parallel()

			p := setByName(t, kg.Name)

			key, err := p.NewKeyFromSeed(kg.Seed)
			if err != nil {
				t.Fatal(err)
			}

			if !bytes.Equal(key.Bytes(), kg.SK) {
				t.Errorf("sk = %x, want %x", key.Bytes(), []byte(kg.SK))
			}

			if !bytes.Equal(key.PublicKey().Bytes(), kg.PK) {
				t.Errorf("pk = %x, want %x", key.PublicKey().Bytes(), []byte(kg.PK))
			}

			loaded, err := p.NewPrivateKey(kg.SK)
			if err != nil {
				t.Fatal(err)
			}

			if !loaded.Equal(key) || !loaded.PublicKey().Equal(key.PublicKey()) {
				t.Error("NewPrivateKey(sk) differs from NewKeyFromSeed(seed)")
			}
		})
	}
}

// TestSignVectors signs the golden vectors of the sets with lambda 128
// through the public API, with the vector's rho as the noise.
//
//nolint:varnamelen // test code uses short names and literals
func TestSignVectors(t *testing.T) {
	t.Parallel()

	vectors := faesttest.Load(t, moduleRoot)
	count := 0

	for i := range vectors.SignatureVectors {
		vec := &vectors.SignatureVectors[i]
		p := setByName(t, vec.Name)

		// The vectors' rho is 16 bytes, which is the noise of lambda 128.
		if len(vec.Rho) != p.p.LambdaBytes {
			continue
		}

		count++

		t.Run(vec.Name, func(t *testing.T) {
			t.Parallel()

			key, err := p.NewPrivateKey(vec.SK)
			if err != nil {
				t.Fatal(err)
			}

			if !bytes.Equal(key.PublicKey().Bytes(), vec.PK) {
				t.Fatalf("pk = %x, want %x", key.PublicKey().Bytes(), []byte(vec.PK))
			}

			sig := mustSign(t, key, bytes.NewReader(vec.Rho), vec.Msg)

			if sum := sha256.Sum256(sig); !bytes.Equal(sum[:], vec.SignatureSHA256) {
				t.Errorf("sha256(sig) = %x, want %x", sum, []byte(vec.SignatureSHA256))
			}

			if !Verify(key.PublicKey(), vec.Msg, sig) {
				t.Error("the signature doesn't verify")
			}
		})
	}

	if count != 4 {
		t.Errorf("found %d vectors with lambda 128, want 4", count)
	}
}

func TestSignVariants(t *testing.T) {
	t.Parallel()

	for _, set := range apiSets {
		t.Run(set.String(), func(t *testing.T) {
			t.Parallel()

			key := mustKey(t, set, 1)
			det := mustSign(t, key, nil, testMsg)

			for name, check := range map[string]func(*testing.T, *PrivateKey, []byte){
				"deterministic": testDeterministic,
				"hedged":        testHedged,
				"SignMessage":   testSignMessage,
				"opts":          testSignOpts,
			} {
				t.Run(name, func(t *testing.T) {
					t.Parallel()

					check(t, key, det)
				})
			}
		})
	}
}

// testDeterministic checks that a nil rand is the zero noise, as upstream's
// NULL is (faest.c:167-187), and that it repeats.
func testDeterministic(t *testing.T, key *PrivateKey, det []byte) {
	t.Helper()

	zero := mustSign(t, key, bytes.NewReader(make([]byte, key.Params().p.LambdaBytes)), testMsg)
	if !bytes.Equal(det, zero) {
		t.Error("Sign(nil) differs from Sign with lambda/8 zero bytes")
	}

	if again := mustSign(t, key, nil, testMsg); !bytes.Equal(det, again) {
		t.Error("two Sign(nil) calls differ")
	}
}

// testHedged checks that noise changes the signature, and that a hedged
// signature verifies.
func testHedged(t *testing.T, key *PrivateKey, det []byte) {
	t.Helper()

	noise := bytes.Repeat([]byte{9}, key.Params().p.LambdaBytes)
	hedged := mustSign(t, key, bytes.NewReader(noise), testMsg)

	if bytes.Equal(det, hedged) {
		t.Error("the noise didn't change the signature")
	}

	if !Verify(key.PublicKey(), testMsg, hedged) {
		t.Error("the hedged signature doesn't verify")
	}

	first := mustSign(t, key, cryptorand.Reader, testMsg)
	second := mustSign(t, key, cryptorand.Reader, testMsg)

	if bytes.Equal(first, second) {
		t.Error("two hedged signatures from crypto/rand are equal")
	}
}

// testSignMessage checks that SignMessage is Sign, by method and through
// crypto.SignMessage.
func testSignMessage(t *testing.T, key *PrivateKey, det []byte) {
	t.Helper()

	byMethod, err := key.SignMessage(nil, testMsg, nil)
	if err != nil || !bytes.Equal(byMethod, det) {
		t.Errorf("SignMessage = (%d bytes, %v), want the signature of Sign", len(byMethod), err)
	}

	byFunc, err := crypto.SignMessage(key, nil, testMsg, nil)
	if err != nil || !bytes.Equal(byFunc, det) {
		t.Errorf("crypto.SignMessage = (%d bytes, %v), want the signature of Sign", len(byFunc), err)
	}
}

// testSignOpts checks that opts must name no hash: nil and a zero hash are
// fine, a real hash isn't.
func testSignOpts(t *testing.T, key *PrivateKey, det []byte) {
	t.Helper()

	zeroHash, err := key.Sign(nil, testMsg, crypto.Hash(0))
	if err != nil || !bytes.Equal(zeroHash, det) {
		t.Errorf("Sign with crypto.Hash(0) = (%d bytes, %v), want the signature of Sign", len(zeroHash), err)
	}

	for _, hash := range []crypto.Hash{crypto.SHA256, crypto.SHA512} {
		_, err = key.Sign(nil, testMsg, hash)
		if err == nil {
			t.Errorf("Sign with opts %v succeeded", hash)
		}

		_, err = key.SignMessage(nil, testMsg, hash)
		if err == nil {
			t.Errorf("SignMessage with opts %v succeeded", hash)
		}
	}
}

func TestSignNoise(t *testing.T) {
	t.Parallel()

	key := mustKey(t, FAEST128f(), 1)
	noiseSize := key.Params().p.LambdaBytes

	// Sign reads exactly lambda/8 bytes.
	reader := bytes.NewReader(make([]byte, noiseSize+5))
	mustSign(t, key, reader, testMsg)

	if reader.Len() != 5 {
		t.Errorf("Sign left %d bytes in the reader, want 5", reader.Len())
	}

	for _, size := range []int{0, noiseSize - 1} {
		_, err := key.Sign(bytes.NewReader(make([]byte, size)), testMsg, nil)
		if err == nil {
			t.Errorf("Sign with %d bytes of noise succeeded", size)
		}
	}

	// The reader's own error comes back.
	_, err := key.Sign(iotest.ErrReader(errBoom), testMsg, nil)
	if !errors.Is(err, errBoom) {
		t.Errorf("Sign with a failing reader returned %v, want %v", err, errBoom)
	}
}

func TestStreaming(t *testing.T) {
	t.Parallel()

	for _, tier := range testTiers(t) {
		for _, set := range apiSets {
			t.Run(tier.Name+"/"+set.String(), func(t *testing.T) {
				t.Parallel()

				key := mustKey(t, set, 2)
				want := mustSign(t, key, nil, testMsg)
				longerMsg := append(bytes.Clone(testMsg), " and more"...)
				longer := mustSign(t, key, nil, longerMsg)

				testSigner(t, key.newSigner(tier), want, longer)
				testVerifier(t, key.PublicKey().newVerifier(tier), want, longer)
			})
		}
	}
}

// testSigner checks that the pieces add up to one-shot Sign, that Sign
// repeats, and that a Write after a Sign goes on with the message.
func testSigner(t *testing.T, signer *Signer, want, longer []byte) {
	t.Helper()

	// An empty piece among the others changes nothing.
	write(t, signer, testMsg[:5], nil, testMsg[5:12], testMsg[12:])

	for i := range 2 {
		sig, err := signer.Sign(nil)
		if err != nil || !bytes.Equal(sig, want) {
			t.Fatalf("Signer.Sign #%d = (%d bytes, %v), want the signature of Sign", i, len(sig), err)
		}
	}

	write(t, signer, []byte(" and more"))

	sig, err := signer.Sign(nil)
	if err != nil || !bytes.Equal(sig, longer) {
		t.Errorf("Signer.Sign after a Write = (%d bytes, %v), want the signature of the longer message", len(sig), err)
	}
}

// testVerifier is testSigner for verifying.
func testVerifier(t *testing.T, verifier *Verifier, want, longer []byte) {
	t.Helper()

	write(t, verifier, testMsg[:7], testMsg[7:])

	for i := range 2 {
		if !verifier.Verify(want) {
			t.Errorf("Verifier.Verify #%d rejects the signature", i)
		}
	}

	if verifier.Verify(longer) {
		t.Error("Verifier.Verify accepts the signature of another message")
	}

	write(t, verifier, []byte(" and more"))

	if verifier.Verify(want) || !verifier.Verify(longer) {
		t.Error("Verifier.Verify after a Write doesn't check the longer message")
	}

	if verifier.Verify(longer[:len(longer)-1]) {
		t.Error("Verifier.Verify accepts a signature of the wrong size")
	}
}

// write writes each piece to w and fails the test if one write fails.
func write(tb testing.TB, w io.Writer, pieces ...[]byte) {
	tb.Helper()

	for _, piece := range pieces {
		n, err := w.Write(piece)
		if n != len(piece) || err != nil {
			tb.Fatalf("Write(%d bytes) = (%d, %v)", len(piece), n, err)
		}
	}
}

func TestInvalidKeys(t *testing.T) {
	t.Parallel()

	for _, set := range allSets() {
		t.Run(set.String(), func(t *testing.T) {
			t.Parallel()

			key := mustKey(t, set, 3)
			secret, pub := key.Bytes(), key.PublicKey().Bytes()

			// Wrong sizes.
			for _, size := range []int{0, 1, len(secret) - 1, len(secret) + 1} {
				_, err := set.NewPrivateKey(make([]byte, size))
				if err == nil {
					t.Errorf("NewPrivateKey accepted %d bytes", size)
				}
			}

			for _, size := range []int{0, 1, len(pub) - 1, len(pub) + 1} {
				_, err := set.NewPublicKey(make([]byte, size))
				if err == nil {
					t.Errorf("NewPublicKey accepted %d bytes", size)
				}
			}

			for _, size := range []int{0, SeedSize - 1, SeedSize + 1} {
				_, err := set.NewKeyFromSeed(make([]byte, size))
				if err == nil {
					t.Errorf("NewKeyFromSeed accepted %d bytes", size)
				}
			}

			testKeyBits(t, set, secret)

			// A public key of the right size is a public key, as in libfaest.
			_, err := set.NewPublicKey(make([]byte, len(pub)))
			if err != nil {
				t.Errorf("NewPublicKey rejected a key of the right size: %v", err)
			}
		})
	}
}

// testKeyBits checks the one rule on the bits of a private key: the first
// byte of the OWF key must not have both low bits set (test.c:342).
func testKeyBits(t *testing.T, set *Params, secret []byte) {
	t.Helper()

	first := set.p.OWFInputLength

	bad := bytes.Clone(secret)
	bad[first] |= 3

	_, err := set.NewPrivateKey(bad)
	if err == nil {
		t.Error("NewPrivateKey accepted a key with (sk[owf_input_length] & 3) == 3")
	}

	for low := range byte(3) {
		good := bytes.Clone(secret)
		good[first] = good[first]&^3 | low

		_, err = set.NewPrivateKey(good)
		if err != nil {
			t.Errorf("NewPrivateKey rejected a key with low bits %d: %v", low, err)
		}
	}
}

// TestKeysAreCopies checks that keys own their bytes: Bytes returns a copy, and
// the New functions copy their argument.
func TestKeysAreCopies(t *testing.T) {
	t.Parallel()

	set := FAEST128f()
	key := mustKey(t, set, 4)
	pub := key.PublicKey()

	sk, pk := key.Bytes(), pub.Bytes()
	sk[0] ^= 1
	pk[0] ^= 1

	if bytes.Equal(sk, key.Bytes()) || bytes.Equal(pk, pub.Bytes()) {
		t.Error("Bytes returned the key's own storage")
	}

	skIn := key.Bytes()

	loaded, err := set.NewPrivateKey(skIn)
	if err != nil {
		t.Fatal(err)
	}

	skIn[0] ^= 1

	if !loaded.Equal(key) {
		t.Error("NewPrivateKey kept its argument")
	}

	pkIn := pub.Bytes()

	loadedPub, err := set.NewPublicKey(pkIn)
	if err != nil {
		t.Fatal(err)
	}

	pkIn[0] ^= 1

	if !loadedPub.Equal(pub) {
		t.Error("NewPublicKey kept its argument")
	}
}

func TestVerifyRejects(t *testing.T) {
	t.Parallel()

	for _, set := range apiSets {
		t.Run(set.String(), func(t *testing.T) {
			t.Parallel()

			key := mustKey(t, set, 5)
			pub := key.PublicKey()
			sig := mustSign(t, key, nil, testMsg)

			if !Verify(pub, testMsg, sig) {
				t.Fatal("the signature doesn't verify")
			}

			if Verify(pub, testMsg[:len(testMsg)-1], sig) {
				t.Error("verified for another message")
			}

			if Verify(mustKey(t, set, 6).PublicKey(), testMsg, sig) {
				t.Error("verified under another key")
			}

			if Verify(nil, testMsg, sig) {
				t.Error("verified under a nil key")
			}

			testVerifySizes(t, pub, sig)
			testVerifyTampered(t, set, pub, sig)
		})
	}
}

// testVerifySizes checks that Verify rejects a signature of the wrong size.
func testVerifySizes(t *testing.T, pub *PublicKey, sig []byte) {
	t.Helper()

	for _, size := range []int{0, 1, len(sig) - 1, len(sig) + 1} {
		if Verify(pub, testMsg, make([]byte, size)) {
			t.Errorf("verified a zero signature of %d bytes", size)
		}
	}

	if Verify(pub, testMsg, sig[:len(sig)-1]) || Verify(pub, testMsg, append(bytes.Clone(sig), 0)) {
		t.Error("verified a signature of the wrong size")
	}
}

// testVerifyTampered checks that a change to any field of the signature, from
// the first byte to the last, makes it fail.
func testVerifyTampered(t *testing.T, set *Params, pub *PublicKey, sig []byte) {
	t.Helper()

	layout := set.p

	for _, pos := range []int{
		0, layout.OffCMult, layout.OffUTilde, layout.OffD, layout.OffATilde, layout.OffDecom,
		layout.OffChall3, layout.OffIVPre, layout.OffCtr, len(sig) - 1,
	} {
		bad := bytes.Clone(sig)
		bad[pos] ^= 1

		if Verify(pub, testMsg, bad) {
			t.Errorf("verified a signature changed at byte %d", pos)
		}
	}
}

// TestGenerateKey can't run in parallel: SetGlobalRandom changes the source of
// the whole process.
//
//nolint:paralleltest // see above
func TestGenerateKey(t *testing.T) {
	for _, set := range allSets() {
		t.Run(set.String(), func(t *testing.T) {
			cryptotest.SetGlobalRandom(t, 1)

			key, err := set.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}

			checkGenerated(t, set, key)

			// The same random stream gives the same key, and the next call another.
			cryptotest.SetGlobalRandom(t, 1)

			same, err := set.GenerateKey()
			if err != nil || !same.Equal(key) {
				t.Errorf("GenerateKey from the same random stream differs: %v", err)
			}

			next, err := set.GenerateKey()
			if err != nil || next.Equal(key) {
				t.Errorf("the next GenerateKey repeats the key: %v", err)
			}
		})
	}
}

// checkGenerated checks the set and the sizes of a generated key, and that it
// survives Bytes and NewPrivateKey.
func checkGenerated(t *testing.T, set *Params, key *PrivateKey) {
	t.Helper()

	if key.Params() != set || len(key.Bytes()) != set.PrivateKeySize() ||
		len(key.PublicKey().Bytes()) != set.PublicKeySize() {
		t.Fatalf("GenerateKey returned a key with sizes (%d, %d) of set %v",
			len(key.Bytes()), len(key.PublicKey().Bytes()), key.Params())
	}

	loaded, err := set.NewPrivateKey(key.Bytes())
	if err != nil || !loaded.Equal(key) {
		t.Errorf("the key doesn't survive Bytes and NewPrivateKey: %v", err)
	}
}

func TestGenerateKeyRandom(t *testing.T) {
	t.Parallel()

	set := FAEST128f()

	first, errFirst := set.GenerateKey()
	second, errSecond := set.GenerateKey()

	if errFirst != nil || errSecond != nil {
		t.Fatalf("GenerateKey: %v, %v", errFirst, errSecond)
	}

	if first.Equal(second) {
		t.Error("two GenerateKey calls gave the same key")
	}
}

func TestInterfaces(t *testing.T) {
	t.Parallel()

	for _, set := range allSets() {
		key := mustKey(t, set, 7)

		var signer crypto.Signer = key

		pub, ok := signer.Public().(*PublicKey)
		if !ok {
			t.Fatalf("%s: Public() is a %T, want *PublicKey", set, signer.Public())
		}

		if !pub.Equal(key.PublicKey()) || !key.PublicKey().Equal(pub) {
			t.Errorf("%s: Public() differs from PublicKey()", set)
		}

		if pub.Params() != set || key.Params() != set {
			t.Errorf("%s: Params() = %v, %v", set, pub.Params(), key.Params())
		}

		var _ crypto.MessageSigner = key
	}
}

func TestEqual(t *testing.T) {
	t.Parallel()

	set := FAEST128f()
	key, same, other := mustKey(t, set, 8), mustKey(t, set, 8), mustKey(t, set, 9)

	if !key.Equal(same) || key.Equal(other) {
		t.Error("PrivateKey.Equal doesn't compare the bytes")
	}

	if !key.PublicKey().Equal(same.PublicKey()) || key.PublicKey().Equal(other.PublicKey()) {
		t.Error("PublicKey.Equal doesn't compare the bytes")
	}

	// The same bytes under another set are another key.
	small, err := FAEST128s().NewPrivateKey(key.Bytes())
	if err != nil {
		t.Fatal(err)
	}

	if key.Equal(small) || small.Equal(key) || key.PublicKey().Equal(small.PublicKey()) {
		t.Error("keys of different sets are equal")
	}
}

// TestEqualTypes checks that only a non-nil pointer of the same type can be
// equal.
func TestEqualTypes(t *testing.T) {
	t.Parallel()

	key := mustKey(t, FAEST128f(), 8)

	for _, x := range []any{nil, key.Bytes(), *key.PublicKey(), key.PublicKey(), (*PrivateKey)(nil)} {
		if key.Equal(x) {
			t.Errorf("PrivateKey.Equal(%T) is true", x)
		}
	}

	for _, x := range []any{nil, key.PublicKey().Bytes(), *key, key, (*PublicKey)(nil)} {
		if key.PublicKey().Equal(x) {
			t.Errorf("PublicKey.Equal(%T) is true", x)
		}
	}
}
