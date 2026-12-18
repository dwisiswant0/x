package uov

import (
	"testing"
)

// The benchmarks mirror rust-uov's benches/benchmark.rs: key generation,
// signing and verifying a 32-byte message, and loading a compressed public
// key, for every set.

func BenchmarkKeyGen(b *testing.B) {
	for _, p := range allSets() {
		b.Run(p.String(), func(b *testing.B) {
			seed := make([]byte, SeedSize)

			for b.Loop() {
				_, err := NewKeyFromSeed(p, seed)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkSign(b *testing.B) {
	msg := make([]byte, 32)

	for _, p := range allSets() {
		b.Run(p.String(), func(b *testing.B) {
			k := testKey(b, p, 7)

			for b.Loop() {
				_, err := k.Sign(nil, msg, nil)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

//nolint:varnamelen // test code uses short names and literals
func BenchmarkVerify(b *testing.B) {
	msg := make([]byte, 32)

	for _, p := range allSets() {
		b.Run(p.String(), func(b *testing.B) {
			k := testKey(b, p, 7)

			sig, err := k.Sign(nil, msg, nil)
			if err != nil {
				b.Fatal(err)
			}

			for b.Loop() {
				if !Verify(k.pub, msg, sig) {
					b.Fatal("the signature doesn't verify")
				}
			}
		})
	}
}

func BenchmarkNewPublicKeyCompressed(b *testing.B) {
	for _, p := range allSets() {
		b.Run(p.String(), func(b *testing.B) {
			cpk := testKey(b, p, 7).CompressedPublicKey()

			for b.Loop() {
				_, err := NewPublicKey(p, cpk)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
