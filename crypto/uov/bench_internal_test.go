package uov

import (
	"testing"
)

// The benchmarks sign and verify a 256-byte message of zeros, as rust-uov's
// benches/benchmark.rs does, and also time key generation and the loading of a
// compressed public key. Each one but the last runs every tier that testTiers
// selects, as Benchmark<Op>/<tier>/<set>, so that _bench/compare.sh can pick
// a tier. NewPublicKey has no tier: AES-128-CTR is all its work.

// benchMessage is the message that the benchmarks sign.
//
//nolint:gochecknoglobals // read-only test data
var benchMessage = make([]byte, 256)

func BenchmarkKeyGen(b *testing.B) {
	for _, tier := range testTiers(b) {
		for _, p := range allSets() {
			b.Run(tier.Name+"/"+p.String(), func(b *testing.B) {
				var seed [SeedSize]byte

				for b.Loop() {
					newKey(tier, p, &seed)
				}
			})
		}
	}
}

func BenchmarkSign(b *testing.B) {
	for _, tier := range testTiers(b) {
		for _, p := range allSets() {
			b.Run(tier.Name+"/"+p.String(), func(b *testing.B) {
				k := testKey(b, p, 7)

				for b.Loop() {
					_, err := k.sign(tier, nil, benchMessage, nil)
					if err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

//nolint:varnamelen // test code uses short names and literals
func BenchmarkVerify(b *testing.B) {
	for _, tier := range testTiers(b) {
		for _, p := range allSets() {
			b.Run(tier.Name+"/"+p.String(), func(b *testing.B) {
				k := testKey(b, p, 7)

				sig, err := k.Sign(nil, benchMessage, nil)
				if err != nil {
					b.Fatal(err)
				}

				for b.Loop() {
					err := verifyWith(tier, k.pub, benchMessage, sig, nil)
					if err != nil {
						b.Fatal(err)
					}
				}
			})
		}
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
