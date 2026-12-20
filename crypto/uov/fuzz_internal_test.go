package uov

import (
	"bytes"
	"testing"
)

// FuzzVerify checks that Verify never panics, and that every tier agrees on
// what verifies, under the key of each set. The corpus starts with a valid
// signature of each set, which the fuzzer then changes.
func FuzzVerify(f *testing.F) {
	msg := []byte("fuzz")

	keys := make([]*PrivateKey, 0, len(allSets()))

	for _, p := range allSets() {
		k := testKey(f, p, 7)
		keys = append(keys, k)

		sig, err := k.Sign(fixedReader(1), msg, nil)
		if err != nil {
			f.Fatal(err)
		}

		f.Add(msg, sig)
	}

	tiers := testTiers(f)

	f.Fuzz(func(t *testing.T, message, sig []byte) {
		for _, key := range keys {
			want := verifyWith(tiers[0], key.pub, message, sig, nil) == nil

			for _, tier := range tiers[1:] {
				if got := verifyWith(tier, key.pub, message, sig, nil) == nil; got != want {
					t.Fatalf("%s: %s verifies %v, %s verifies %v", key.params, tiers[0].Name, want, tier.Name, got)
				}
			}

			if want && !bytes.Equal(message, msg) {
				t.Fatalf("%s: a signature of %q verifies for %q", key.params, msg, message)
			}
		}
	})
}
