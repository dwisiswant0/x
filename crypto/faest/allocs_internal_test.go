package faest

import (
	"bytes"
	"runtime/debug"
	"testing"

	"go.dw1.io/x/crypto/faest/internal/faesttest" //nolint:depguard // depguard has no allowlist without a config
)

// TestAllocs counts the allocations of the one-shot Sign and Verify after
// warm-up. Core makes none for a run, because its work value comes from a pool.
// Sign makes one for the signature; the hash and the noise stay on the stack.
// The design allows four for Sign and three for Verify.
//
//nolint:paralleltest,varnamelen // it turns the collector off, which would affect the tests that run beside it
func TestAllocs(t *testing.T) {
	if faesttest.Race {
		t.Skip("the race detector allocates")
	}

	// A collection starts goroutines, which allocate and would be counted.
	defer debug.SetGCPercent(debug.SetGCPercent(-1))

	// AllocsPerRun calls the function once to warm up, then runs times more.
	// The test's own warm-up runs first, long enough for every pattern of the
	// work poisoner, which has a pool of its own, to have been used.
	const runs, warm = 3, 4

	key := mustKey(t, FAEST128f(), 1)
	pub := key.PublicKey()
	sig := mustSign(t, key, nil, testMsg)

	// The reader is made up front so that its allocation isn't counted.
	noise := bytes.NewReader(make([]byte, 64*(warm+runs+1)))

	for _, tc := range []struct {
		name string
		max  float64
		f    func()
	}{
		{"Sign", 1, func() { mustSign(t, key, nil, testMsg) }},
		{"SignHedged", 1, func() { mustSign(t, key, noise, testMsg) }},
		{"Verify", 0, func() {
			if !Verify(pub, testMsg, sig) {
				t.Fatal("the signature doesn't verify")
			}
		}},
	} {
		for range warm {
			tc.f()
		}

		got := testing.AllocsPerRun(runs, tc.f)
		t.Logf("%s: %v allocations", tc.name, got)

		if got > tc.max {
			t.Errorf("%s makes %v allocations, want at most %v", tc.name, got, tc.max)
		}
	}
}
