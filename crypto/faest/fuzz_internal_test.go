package faest

import (
	"bytes"
	"crypto/sha256"
	"testing"
)

// fit returns b cut or zero-padded to n bytes, so that a fuzzer's input
// reaches the code behind the size checks.
func fit(b []byte, n int) []byte {
	return append(make([]byte, 0, n), b...)[:n]
}

// fuzzSeedSets are the indices in allSets of the sets that seed FuzzVerify:
// FAEST-128f and FAEST-EM-128f, one of each kind of one-way function. Signing
// is slow under the race detector, and the fuzzer picks any set itself.
//
//nolint:gochecknoglobals // read-only test data
var fuzzSeedSets = []uint8{1, 7}

// fuzzInput is one input of FuzzVerify, cut or padded to the sizes of its set
// so that it gets past the size checks.
type fuzzInput struct {
	set *Params
	pk  []byte
	msg []byte
	sig []byte
}

func newFuzzInput(sets []*Params, which uint8, pk, msg, sig []byte) fuzzInput {
	set := sets[int(which)%len(sets)]

	return fuzzInput{set: set, pk: fit(pk, set.PublicKeySize()), msg: msg, sig: fit(sig, set.SignatureSize())}
}

// digest identifies the input, so that the genuine ones can be recognised.
func (input fuzzInput) digest() [sha256.Size]byte {
	hash := sha256.New()

	hash.Write([]byte(input.set.String()))
	hash.Write(input.pk)
	hash.Write(input.msg)
	hash.Write(input.sig)

	var sum [sha256.Size]byte

	hash.Sum(sum[:0])

	return sum
}

// FuzzVerify checks that Verify never panics, and never accepts anything but
// the real signatures of the seed corpus. The inputs are cut or padded to the
// sizes of a public key and a signature of the set, so that they get past the
// size checks.
//
//nolint:varnamelen // test code uses short names and literals
func FuzzVerify(f *testing.F) {
	sets := allSets()
	genuine := map[[sha256.Size]byte]bool{}

	for _, which := range fuzzSeedSets {
		key := mustKey(f, sets[which], which)
		msg := []byte("a message")
		sig := mustSign(f, key, nil, msg)
		pk := key.PublicKey().Bytes()

		genuine[newFuzzInput(sets, which, pk, msg, sig).digest()] = true

		f.Add(which, pk, msg, sig)

		// A signature of another message, and one that is cut short.
		f.Add(which, pk, []byte("another message"), sig)
		f.Add(which, pk, msg, sig[:len(sig)/2])
	}

	f.Fuzz(func(t *testing.T, which uint8, pk, msg, sig []byte) {
		in := newFuzzInput(sets, which, pk, msg, sig)

		pub, err := in.set.NewPublicKey(in.pk)
		if err != nil {
			t.Fatal(err)
		}

		ok := Verify(pub, in.msg, in.sig)
		if ok && !genuine[in.digest()] {
			t.Fatalf("%s: Verify accepted a signature that no key made", in.set)
		}

		// The streaming form agrees with the one-shot form.
		verifier := pub.NewVerifier()
		write(t, verifier, in.msg)

		if verifier.Verify(in.sig) != ok {
			t.Fatal("Verifier and Verify disagree")
		}

		// The raw signature, with whatever size it has, doesn't panic, and is
		// accepted only at the right size.
		if Verify(pub, in.msg, sig) && len(sig) != in.set.SignatureSize() {
			t.Fatal("Verify accepted a signature of the wrong size")
		}
	})
}

// FuzzNewPrivateKey checks that NewPrivateKey never panics, and that a key it
// accepts has the right size and bits, derives a public key, and comes back
// from Bytes unchanged.
func FuzzNewPrivateKey(f *testing.F) {
	sets := allSets()

	for idx, set := range sets {
		key := mustKey(f, set, byte(idx+1))

		f.Add(uint8(idx), key.Bytes())

		bad := key.Bytes()
		bad[set.p.OWFInputLength] |= 3

		f.Add(uint8(idx), bad)
	}

	f.Add(uint8(0), []byte(nil))

	f.Fuzz(func(t *testing.T, which uint8, raw []byte) {
		set := sets[int(which)%len(sets)]
		orig := bytes.Clone(raw)

		key, err := set.NewPrivateKey(raw)

		if !bytes.Equal(raw, orig) {
			t.Fatal("NewPrivateKey changed its argument")
		}

		valid := len(raw) == set.PrivateKeySize() && raw[set.p.OWFInputLength]&3 != 3
		if err != nil {
			if valid {
				t.Fatalf("NewPrivateKey rejected a valid key: %v", err)
			}

			return
		}

		if !valid {
			t.Fatal("NewPrivateKey accepted an invalid key")
		}

		checkAccepted(t, set, key, raw)
	})
}

// checkAccepted checks a key that NewPrivateKey took from in.
func checkAccepted(t *testing.T, set *Params, key *PrivateKey, raw []byte) {
	t.Helper()

	if !bytes.Equal(key.Bytes(), raw) {
		t.Fatal("Bytes differs from the key that NewPrivateKey took")
	}

	pk := key.PublicKey().Bytes()
	if len(pk) != set.PublicKeySize() {
		t.Fatal("the public key has the wrong size")
	}

	if !bytes.Equal(pk[:set.p.OWFInputLength], raw[:set.p.OWFInputLength]) {
		t.Fatal("the public key doesn't start with the OWF input")
	}
}
