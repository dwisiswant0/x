package core

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha3"
	"runtime/debug"
	"strings"
	"testing"

	"go.dw1.io/x/crypto/faest/internal/faesttest" //nolint:depguard // depguard has no allowlist without a config
)

// TestSignIsolation signs with a tier whose verify table is empty, so that
// any call from the signer into the variable-time table panics on a nil
// function. The signature must still be the golden one.
//
//nolint:varnamelen // test code uses short names and literals
func TestSignIsolation(t *testing.T) {
	t.Parallel()

	vectors := faesttest.Load(t, moduleRoot)
	isolated := &Tier{Name: "isolated", usable: nil, sign: generic.sign, verify: new(kernels)}

	for i := range vectors.SignatureVectors {
		vec := &vectors.SignatureVectors[i]

		if faesttest.Quick() && !strings.HasSuffix(vec.Name, "f") {
			continue
		}

		t.Run(vec.Name, func(t *testing.T) {
			t.Parallel()

			p := setByName(t, vec.Name)
			sig := make([]byte, p.SigLength)
			h := NewHash(p)

			mustWrite(h, vec.PK)
			mustWrite(h, vec.Msg)
			Sign(isolated, p, sig, h, vec.SK, vec.PK, vec.Rho)

			if sum := sha256.Sum256(sig); !bytes.Equal(sum[:], vec.SignatureSHA256) {
				t.Errorf("sha256(sig) = %x, want %x", sum, vec.SignatureSHA256)
			}
		})
	}
}

// TestSignAllocs counts the allocations of Sign and Verify after warm-up: none.
// The work value and its slab come from a pool, and a run makes nothing else.
//
//nolint:paralleltest,varnamelen // it turns the collector off, which would affect the tests that run beside it
func TestSignAllocs(t *testing.T) {
	if faesttest.Race {
		t.Skip("the race detector allocates, and its pools drop values")
	}

	vectors := faesttest.Load(t, moduleRoot)
	vec := &vectors.SignatureVectors[1] // FAEST-128f
	p := setByName(t, vec.Name)
	sig := make([]byte, p.SigLength)

	// A collection starts goroutines, which allocate and would be counted.
	defer debug.SetGCPercent(debug.SetGCPercent(-1))

	// AllocsPerRun calls the function once to warm up, then runs times more.
	// The test's own warm-up runs first, long enough for every pattern of the
	// poisoner, which has a pool of its own, to have been used.
	const runs, warm = 3, 4

	run := func(f func(h *sha3.SHAKE)) float64 {
		// The hashes are made up front so that their allocations aren't counted.
		hashes := make([]*sha3.SHAKE, warm+runs+1)
		for i := range hashes {
			hashes[i] = NewHash(p)

			mustWrite(hashes[i], vec.PK)
			mustWrite(hashes[i], vec.Msg)
		}

		next := 0

		for range warm {
			f(hashes[next])

			next++
		}

		return testing.AllocsPerRun(runs, func() {
			f(hashes[next])

			next++
		})
	}

	if got := run(func(h *sha3.SHAKE) { Sign(generic, p, sig, h, vec.SK, vec.PK, vec.Rho) }); got != 0 {
		t.Errorf("Sign makes %v allocations, want 0", got)
	}

	if got := run(func(h *sha3.SHAKE) { Verify(generic, p, sig, h, vec.PK) }); got != 0 {
		t.Errorf("Verify makes %v allocations, want 0", got)
	}
}
