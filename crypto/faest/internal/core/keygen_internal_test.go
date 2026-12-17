package core

import (
	"bytes"
	"testing"

	"go.dw1.io/x/crypto/faest/internal/faesttest" //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/params"    //nolint:depguard // depguard has no allowlist without a config
)

// moduleRoot is the module root, seen from this package.
const moduleRoot = "../.."

// setByName returns the parameter set that libfaest calls name.
func setByName(tb testing.TB, name string) *params.Params {
	tb.Helper()

	for _, p := range params.All {
		if p.KeygenName == name {
			return p
		}
	}

	tb.Fatalf("no parameter set %q", name)

	return nil
}

//nolint:varnamelen // test code uses short names and literals
func TestKeygenGolden(t *testing.T) {
	t.Parallel()

	vectors := faesttest.Load(t, moduleRoot)

	if got := len(vectors.Keygen); got != 24 {
		t.Fatalf("the golden file has %d keygen entries, want 24", got)
	}

	for i, kg := range vectors.Keygen {
		p := setByName(t, kg.Name)

		t.Run(kg.Name+"/"+string(rune('0'+i%2)), func(t *testing.T) {
			t.Parallel()

			var seed [32]byte

			copy(seed[:], kg.Seed)

			sk := make([]byte, p.SKLength)
			pk := make([]byte, p.PKLength)

			NewKey(p, sk, pk, &seed)

			if !bytes.Equal(sk, kg.SK) {
				t.Errorf("sk = %x, want %x", sk, kg.SK)
			}

			if !bytes.Equal(pk, kg.PK) {
				t.Errorf("pk = %x, want %x", pk, kg.PK)
			}

			// PublicKey from the secret key alone, and over the secret key.
			again := make([]byte, p.PKLength)

			PublicKey(p, again, kg.SK)

			if !bytes.Equal(again, kg.PK) {
				t.Errorf("PublicKey = %x, want %x", again, kg.PK)
			}

			// The public key may overwrite the secret key. It can be longer.
			shared := make([]byte, max(p.SKLength, p.PKLength))
			copy(shared, kg.SK)

			PublicKey(p, shared[:p.PKLength], shared[:p.SKLength])

			if !bytes.Equal(shared[:p.PKLength], kg.PK) {
				t.Errorf("PublicKey over the secret key = %x, want %x", shared[:p.PKLength], kg.PK)
			}
		})
	}
}

//nolint:varnamelen // test code uses short names and literals
func TestValidKey(t *testing.T) {
	t.Parallel()

	for _, p := range params.All {
		sk := make([]byte, p.SKLength)

		for low := range byte(4) {
			// The other bits of the byte are not part of the test.
			for _, high := range []byte{0x00, 0xfc, 0xa4} {
				sk[p.OWFInputLength] = high | low

				if got, want := ValidKey(p, sk), low != 3; got != want {
					t.Errorf("%s: ValidKey(first key byte %#02x) = %v, want %v", p.KeygenName, sk[p.OWFInputLength], got, want)
				}
			}
		}

		sk[p.OWFInputLength] = 3

		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: PublicKey of an invalid key didn't panic", p.KeygenName)
				}
			}()

			PublicKey(p, make([]byte, p.PKLength), sk)
		}()
	}
}
