package uov

import (
	"bytes"
	"crypto"
	"crypto/sha3"
	"errors"
	"hash"
	"io"
	"sync"
	"testing"
)

// fixedReader returns a reader that repeats b, for repeatable salts.
func fixedReader(b byte) io.Reader { return bytes.NewReader(bytes.Repeat([]byte{b}, 1<<10)) }

// testKey returns the key of a seed of repeated b.
func testKey(tb testing.TB, p *Params, b byte) *PrivateKey {
	tb.Helper()

	k, err := NewKeyFromSeed(p, bytes.Repeat([]byte{b}, SeedSize))
	if err != nil {
		tb.Fatal(err)
	}

	return k
}

func TestParams(t *testing.T) {
	t.Parallel()

	names := []string{"UOV-Is", "UOV-Ip", "UOV-III", "UOV-V"}
	for i, p := range allSets() {
		if p.String() != names[i] {
			t.Errorf("String() = %q, want %q", p, names[i])
		}
	}

	if first, second := IS(), IS(); first != second || first == IP() {
		t.Error("the sets aren't singletons")
	}
}

//nolint:varnamelen // test code uses short names and literals
func TestSizes(t *testing.T) {
	t.Parallel()

	// pqov's OV_PK_UNCOMPRESSED_BYTES, OV_PK_COMPRESSED_BYTES,
	// OV_SK_UNCOMPRESSED_BYTES and OV_SIGNATUREBYTES, from src/params.h.
	want := map[*Params][4]int{
		IS():  {412160, 66576, 348704, 96},
		IP():  {321300, 46591, 278087, 135},
		III(): {1347912, 189232, 1167440, 209},
		V():   {3232320, 446992, 2801024, 275},
	}

	for _, p := range testSets() {
		got := [4]int{p.PublicKeySize(), p.CompressedPublicKeySize(), p.PrivateKeySize(), p.SignatureSize()}
		if got != want[p] {
			t.Errorf("%s: sizes (pk, cpk, sk, sig) = %v, want %v", p, got, want[p])
		}

		k := testKey(t, p, 7)

		sig, err := k.Sign(nil, []byte("msg"), nil)
		if err != nil {
			t.Fatal(err)
		}

		got = [4]int{len(k.pub.Bytes()), len(k.CompressedPublicKey()), len(k.Bytes()), len(sig)}
		if got != want[p] {
			t.Errorf("%s: encoded sizes (pk, cpk, sk, sig) = %v, want %v", p, got, want[p])
		}
	}
}

//nolint:varnamelen // test code uses short names and literals
func TestPrivateKeyEncodings(t *testing.T) {
	t.Parallel()

	for _, p := range testSets() {
		k := testKey(t, p, 7)

		if !bytes.Equal(k.Bytes()[:SeedSize], k.Seed()) {
			t.Errorf("%s: Bytes() doesn't start with Seed()", p)
		}

		again, err := NewKeyFromSeed(p, k.Seed())
		if err != nil {
			t.Fatal(err)
		}

		if !k.Equal(again) || !bytes.Equal(k.Bytes(), again.Bytes()) {
			t.Errorf("%s: NewKeyFromSeed(Seed()) gives another key", p)
		}
	}
}

//nolint:varnamelen // test code uses short names and literals
func TestPublicKeyEncodings(t *testing.T) {
	t.Parallel()

	for _, p := range testSets() {
		t.Run(p.String(), func(t *testing.T) {
			t.Parallel()

			k := testKey(t, p, 7)

			pub, ok := k.Public().(*PublicKey)
			if !ok || pub.Params() != p || k.Params() != p {
				t.Fatalf("Public() = %T, want a *PublicKey of %v", k.Public(), p)
			}

			expanded, err := NewPublicKey(p, pub.Bytes())
			if err != nil {
				t.Fatal(err)
			}

			compressed, err := NewPublicKey(p, k.CompressedPublicKey())
			if err != nil {
				t.Fatal(err)
			}

			if !pub.Equal(expanded) || !pub.Equal(compressed) {
				t.Error("NewPublicKey doesn't round-trip the expanded and compressed keys")
			}
		})
	}
}

//nolint:varnamelen // test code uses short names and literals
func TestEqual(t *testing.T) {
	t.Parallel()

	k, other, ip := testKey(t, IS(), 7), testKey(t, IS(), 8), testKey(t, IP(), 7)

	for _, c := range []struct {
		name string
		got  bool
	}{
		{"keys of different seeds", k.Equal(other) || k.pub.Equal(other.pub)},
		{"keys of different sets", k.Equal(ip) || k.pub.Equal(ip.pub)},
		{"a private and a public key", k.Equal(k.pub) || k.pub.Equal(k)},
		{"a key and a typed nil", k.Equal((*PrivateKey)(nil)) || k.pub.Equal((*PublicKey)(nil))},
	} {
		if c.got {
			t.Errorf("Equal reports %s equal", c.name)
		}
	}

	// The results of Bytes and Seed are copies.
	k.Bytes()[0] ^= 1
	k.Seed()[0] ^= 1
	k.pub.Bytes()[0] ^= 1

	if again := testKey(t, IS(), 7); !k.Equal(again) || !k.pub.Equal(again.pub) {
		t.Error("changing the result of Bytes or Seed changes the key")
	}
}

//nolint:varnamelen // test code uses short names and literals
func TestKeyErrors(t *testing.T) {
	t.Parallel()

	p := IS()

	for _, n := range []int{0, SeedSize - 1, SeedSize + 1} {
		_, err := NewKeyFromSeed(p, make([]byte, n))
		if !errors.Is(err, errSeedSize) {
			t.Errorf("NewKeyFromSeed with %d bytes: err = %v, want %v", n, err, errSeedSize)
		}
	}

	for _, n := range []int{0, pkSeedSize, p.CompressedPublicKeySize() - 1, p.PublicKeySize() + 1} {
		_, err := NewPublicKey(p, make([]byte, n))
		if !errors.Is(err, errPubSize) {
			t.Errorf("NewPublicKey with %d bytes: err = %v, want %v", n, err, errPubSize)
		}
	}

	_, err := NewPublicKey(IP(), testKey(t, p, 7).CompressedPublicKey())
	if !errors.Is(err, errPubSize) {
		t.Errorf("NewPublicKey(IP(), a compressed IS key): err = %v, want %v", err, errPubSize)
	}

	_, err = GenerateKey(p, bytes.NewReader(make([]byte, SeedSize-1)))
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("GenerateKey with a short reader: err = %v, want %v", err, io.ErrUnexpectedEOF)
	}

	// Only the four sets work. A copy of one is not that set.
	for _, bad := range []*Params{nil, new(Params), new(*IS())} {
		_, err1 := GenerateKey(bad, nil)
		_, err2 := NewKeyFromSeed(bad, make([]byte, SeedSize))
		_, err3 := NewPublicKey(bad, make([]byte, p.PublicKeySize()))

		for _, err := range []error{err1, err2, err3} {
			if !errors.Is(err, errParams) {
				t.Errorf("a constructor with params %p: err = %v, want %v", bad, err, errParams)
			}
		}
	}
}

//nolint:varnamelen // test code uses short names and literals
func TestSignErrors(t *testing.T) {
	t.Parallel()

	k := testKey(t, IS(), 7)

	_, err := k.Sign(bytes.NewReader(make([]byte, saltSize-1)), nil, nil)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("Sign with a short reader: err = %v, want %v", err, io.ErrUnexpectedEOF)
	}

	_, err = k.Sign(nil, nil, crypto.SHA512)
	if !errors.Is(err, errSignerOpts) {
		t.Errorf("Sign with crypto.SHA512: err = %v, want %v", err, errSignerOpts)
	}

	_, err = new(PrivateKey).Sign(nil, nil, nil)
	if !errors.Is(err, errZeroPrivateKey) {
		t.Errorf("Sign with a zero key: err = %v, want %v", err, errZeroPrivateKey)
	}

	for _, opts := range []crypto.SignerOpts{nil, crypto.Hash(0), (*Options)(nil), &Options{NewXOF: nil}} {
		_, err := k.Sign(nil, nil, opts)
		if err != nil {
			t.Errorf("Sign with opts %#v: %v", opts, err)
		}
	}
}

//nolint:varnamelen // test code uses short names and literals
func TestVerifyErrors(t *testing.T) {
	t.Parallel()

	k := testKey(t, IS(), 7)

	sig, err := k.Sign(nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	for _, s := range [][]byte{nil, sig[1:], append(sig, 0)} {
		if Verify(k.pub, nil, s) {
			t.Errorf("Verify accepted a signature of %d bytes", len(s))
		}
	}

	if Verify(nil, nil, sig) || Verify(new(PublicKey), nil, sig) || Verify(testKey(t, IP(), 7).pub, nil, sig) {
		t.Error("Verify accepted a nil key, a zero key or a key of another set")
	}

	err = VerifyWithOptions(k.pub, []byte{1}, sig, nil)
	if !errors.Is(err, errSignature) {
		t.Errorf("VerifyWithOptions of another message: err = %v, want %v", err, errSignature)
	}
}

//nolint:varnamelen // test code uses short names and literals
func TestGenerateKey(t *testing.T) {
	t.Parallel()

	k1, err := GenerateKey(IS(), nil)
	if err != nil {
		t.Fatal(err)
	}

	k2, err := GenerateKey(IS(), nil)
	if err != nil {
		t.Fatal(err)
	}

	if k1.Equal(k2) {
		t.Error("two keys from crypto/rand are equal")
	}

	k3, err := GenerateKey(IS(), bytes.NewReader(bytes.Repeat([]byte{7}, SeedSize)))
	if err != nil {
		t.Fatal(err)
	}

	if !k3.Equal(testKey(t, IS(), 7)) {
		t.Error("GenerateKey doesn't derive the key from the seed it reads")
	}
}

// TestConcurrentSign signs with one key from several goroutines, which the
// race detector checks, as PrivateKey says that it is safe for concurrent use.
//
//nolint:varnamelen // test code uses short names and literals
func TestConcurrentSign(t *testing.T) {
	t.Parallel()

	k := testKey(t, IS(), 7)

	var wg sync.WaitGroup

	for i := range byte(8) {
		wg.Go(func() {
			msg := []byte{i}

			sig, err := k.Sign(nil, msg, nil)
			if err != nil || !Verify(k.PublicKey(), msg, sig) {
				t.Errorf("goroutine %d: the signature doesn't verify (err %v)", i, err)
			}
		})
	}

	wg.Wait()
}

func TestSalt(t *testing.T) {
	t.Parallel()

	k := testKey(t, IS(), 7)

	sign := func(salt byte) []byte {
		t.Helper()

		sig, err := k.Sign(fixedReader(salt), nil, nil)
		if err != nil {
			t.Fatal(err)
		}

		return sig
	}

	if !bytes.Equal(sign(1), sign(1)) || bytes.Equal(sign(1), sign(2)) {
		t.Error("signatures don't follow the salt")
	}
}

// plainXOF hides every method of a XOF but those of hash.XOF, so that Sign
// can't save its state.
type plainXOF struct{ hash.XOF }

//nolint:varnamelen // test code uses short names and literals
func TestOptions(t *testing.T) {
	t.Parallel()

	for _, p := range testSets() {
		t.Run(p.String(), func(t *testing.T) {
			t.Parallel()

			k := testKey(t, p, 7)
			msg := []byte("message")

			sign := func(opts crypto.SignerOpts) []byte {
				t.Helper()

				sig, err := k.Sign(fixedReader(3), msg, opts)
				if err != nil {
					t.Fatal(err)
				}

				return sig
			}

			want := sign(nil)

			shake := &Options{NewXOF: func() hash.XOF { return sha3.NewSHAKE256() }}
			if !bytes.Equal(sign(shake), want) {
				t.Error("an explicit SHAKE256 gives another signature")
			}

			// Without a saved state, Sign hashes the message again for each
			// vinegar, and must get the same vinegars.
			plain := &Options{NewXOF: func() hash.XOF { return plainXOF{sha3.NewSHAKE256()} }}
			if !bytes.Equal(sign(plain), want) {
				t.Error("a SHAKE256 that can't save its state gives another signature")
			}

			other := &Options{NewXOF: func() hash.XOF { return sha3.NewCSHAKE256(nil, []byte("uov test")) }}

			sig := sign(other)
			if bytes.Equal(sig, want) {
				t.Error("cSHAKE256 gives the signature of SHAKE256")
			}

			err := VerifyWithOptions(k.pub, msg, sig, other)
			if err != nil {
				t.Errorf("a cSHAKE256 signature doesn't verify with cSHAKE256: %v", err)
			}

			if Verify(k.pub, msg, sig) {
				t.Error("a cSHAKE256 signature verifies with SHAKE256")
			}
		})
	}
}
