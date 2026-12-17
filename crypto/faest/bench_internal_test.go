package faest

import (
	"bytes"
	"encoding/binary"
	"testing"

	"go.dw1.io/x/crypto/faest/internal/core" //nolint:depguard // depguard has no allowlist without a config
)

// benchKeys is the number of keys, as KEYS in src/test/benchmark.c.
const benchKeys = 16

// benchKit is what benchmark.c sets up for one parameter set: 16 keys from the
// seeds memset(k + 1), 64-byte messages memset(k), and a signature of each.
type benchKit struct {
	keys [benchKeys]*PrivateKey
	sk   [benchKeys][]byte
	msgs [benchKeys][]byte
	sigs [benchKeys][]byte
}

func newBenchKit(tb testing.TB, set *Params) *benchKit {
	tb.Helper()

	kit := new(benchKit)

	for k := range benchKeys {
		kit.keys[k] = mustKey(tb, set, byte(k+1))
		kit.sk[k] = kit.keys[k].Bytes()
		kit.msgs[k] = bytes.Repeat([]byte{byte(k)}, 64)
	}

	return kit
}

// BenchmarkFAEST mirrors src/test/benchmark.c: pubkey is sk_to_pk, sign signs
// a message of its own for each iteration with no noise, and verify checks
// the signatures of the kit.
func BenchmarkFAEST(b *testing.B) {
	for _, tier := range testTiers(b) {
		for _, set := range allSets() {
			b.Run(tier.Name+"/"+set.String(), func(b *testing.B) {
				kit := newBenchKit(b, set)

				b.Run("pubkey", func(b *testing.B) { benchPubkey(b, set, kit) })
				b.Run("sign", func(b *testing.B) { benchSign(b, tier, kit) })
				b.Run("verify", func(b *testing.B) { benchVerify(b, tier, kit) })
			})
		}
	}
}

func benchPubkey(b *testing.B, set *Params, kit *benchKit) {
	b.Helper()

	iter := 0

	for b.Loop() {
		_, err := set.NewPrivateKey(kit.sk[iter%benchKeys])
		if err != nil {
			b.Fatal(err)
		}

		iter++
	}
}

func benchSign(b *testing.B, tier *core.Tier, kit *benchKit) {
	b.Helper()

	msg := make([]byte, 64)
	iter := 0

	for b.Loop() {
		// Signing time varies with the message, so each iteration has its own.
		binary.LittleEndian.PutUint32(msg, uint32(iter))

		_, err := kit.keys[iter%benchKeys].sign(tier, nil, msg, nil)
		if err != nil {
			b.Fatal(err)
		}

		iter++
	}
}

func benchVerify(b *testing.B, tier *core.Tier, kit *benchKit) {
	b.Helper()

	for idx := range benchKeys {
		sig, err := kit.keys[idx].sign(tier, nil, kit.msgs[idx], nil)
		if err != nil {
			b.Fatal(err)
		}

		kit.sigs[idx] = sig
	}

	iter := 0

	for b.Loop() {
		idx := iter % benchKeys
		if !verify(tier, kit.keys[idx].PublicKey(), kit.msgs[idx], kit.sigs[idx]) {
			b.Fatal("the signature doesn't verify")
		}

		iter++
	}
}
