package uov

import (
	"runtime/debug"
	"testing"
)

// constReader is an io.Reader of one repeated byte, which doesn't allocate.
type constReader byte

func (r constReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(r)
	}

	return len(p), nil
}

// TestAllocs freezes the allocations of Sign and Verify, as measured when
// they were written. Sign allocates its scratch once, whatever the number of
// vinegars it tries, and Verify allocates its scratch and the XOF.
//
//nolint:paralleltest,varnamelen // it turns the collector off, which would affect the tests that run beside it
func TestAllocs(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector allocates")
	}

	// A collection starts goroutines, which allocate and would be counted.
	defer debug.SetGCPercent(debug.SetGCPercent(-1))

	const signAllocs, verifyAllocs = 11, 2

	msg := make([]byte, 32)

	for _, p := range allSets() {
		k := testKey(t, p, 7)

		sig, err := k.Sign(nil, msg, nil)
		if err != nil {
			t.Fatal(err)
		}

		if n := testing.AllocsPerRun(10, func() { _, _ = k.Sign(constReader(1), msg, nil) }); n > signAllocs {
			t.Errorf("%s: Sign allocates %v times, want at most %d", p, n, signAllocs)
		}

		if n := testing.AllocsPerRun(10, func() { Verify(k.pub, msg, sig) }); n > verifyAllocs {
			t.Errorf("%s: Verify allocates %v times, want at most %d", p, n, verifyAllocs)
		}
	}
}
