package uov

import (
	"bytes"
	"crypto/sha3"
	"errors"
	"hash"
	"io"
	"testing"
)

// errRefused is what the failing test XOFs return.
var errRefused = errors.New("refused by the test XOF")

// cappedXOF is SHAKE256 with at most limit bytes of output after each Reset.
// With pad unset, Read then returns io.EOF, as hash.XOF allows. With pad set,
// it returns zeros instead, which is what a short read leaves in a zeroed
// buffer.
type cappedXOF struct {
	hash.XOF

	limit, left int
	pad         bool
}

func newCappedXOF(limit int, pad bool) *cappedXOF {
	return &cappedXOF{XOF: sha3.NewSHAKE256(), limit: limit, left: limit, pad: pad}
}

func (x *cappedXOF) Reset() {
	x.XOF.Reset()
	x.left = x.limit
}

//nolint:varnamelen // p and n are io.Reader's names
func (x *cappedXOF) Read(p []byte) (int, error) {
	n, _ := x.XOF.Read(p[:min(len(p), x.left)]) // SHAKE256 never fails
	x.left -= n

	switch {
	case n == len(p):
		return n, nil
	case x.pad:
		clear(p[n:])

		return len(p), nil
	case n == 0:
		return 0, io.EOF
	default:
		return n, nil
	}
}

// failingWriteXOF is SHAKE256 whose Write absorbs nothing and fails.
type failingWriteXOF struct{ hash.XOF }

func (failingWriteXOF) Write([]byte) (int, error) { return 0, errRefused }

// TestShortXOF checks that Sign and VerifyWithOptions fail when the XOF stops
// early or refuses input. Sign used to ignore both: with output capped at 32
// bytes, the last 16 bytes of every IS vinegar stayed 0, so those bytes of the
// signature were O·x, and the signatures leaked rows of O.
//
//nolint:varnamelen // test code uses short names and literals
func TestShortXOF(t *testing.T) {
	t.Parallel()

	k := testKey(t, IS(), 7)
	msg := []byte("message")

	// IS has 32-byte targets and 48-byte vinegars.
	for _, c := range []struct {
		name string
		xof  func() hash.XOF
	}{
		{"output capped below the vinegar", func() hash.XOF { return newCappedXOF(32, false) }},
		{"output capped below the target", func() hash.XOF { return newCappedXOF(16, false) }},
		{"a failing Write", func() hash.XOF { return failingWriteXOF{sha3.NewSHAKE256()} }},
	} {
		_, err := k.Sign(nil, msg, &Options{NewXOF: c.xof})
		if err == nil {
			t.Errorf("Sign with %s succeeded", c.name)
		}
	}

	// A signature that is valid if the missing output counts as zeros.
	padded := &Options{NewXOF: func() hash.XOF { return newCappedXOF(16, true) }}

	sig, err := k.Sign(nil, msg, padded)
	if err != nil {
		t.Fatal(err)
	}

	err = VerifyWithOptions(k.pub, msg, sig, padded)
	if err != nil {
		t.Fatalf("the zero-padded signature doesn't verify with its XOF: %v", err)
	}

	capped := &Options{NewXOF: func() hash.XOF { return newCappedXOF(16, false) }}
	if VerifyWithOptions(k.pub, msg, sig, capped) == nil {
		t.Error("VerifyWithOptions accepted a signature with a XOF that stopped early")
	}
}

// TestBrokenXOF checks that Sign gives up after maxAttempts vinegars when no
// vinegar gives an invertible system, as with a XOF that outputs only zeros.
func TestBrokenXOF(t *testing.T) {
	t.Parallel()

	zeros := &Options{NewXOF: func() hash.XOF { return newCappedXOF(0, true) }}

	_, err := testKey(t, IS(), 7).Sign(nil, nil, zeros)
	if !errors.Is(err, errSigningFailed) {
		t.Errorf("Sign with an all-zero XOF: err = %v, want %v", err, errSigningFailed)
	}
}

// failingStateXOF is SHAKE256 whose AppendBinary or UnmarshalBinary fails on
// the calls that failAppend or failUnmarshal pick, counted from 1. A failing
// UnmarshalBinary leaves the state corrupt.
type failingStateXOF struct {
	*sha3.SHAKE

	failAppend, failUnmarshal func(call int) bool
	appends, unmarshals       int
}

func newFailingStateXOF(failAppend, failUnmarshal func(call int) bool) *failingStateXOF {
	return &failingStateXOF{
		SHAKE:      sha3.NewSHAKE256(),
		failAppend: failAppend, failUnmarshal: failUnmarshal,
		appends: 0, unmarshals: 0,
	}
}

func (x *failingStateXOF) AppendBinary(state []byte) ([]byte, error) {
	x.appends++
	if x.failAppend(x.appends) {
		return append(state, 1, 2, 3), errRefused
	}

	return x.SHAKE.AppendBinary(state) //nolint:wrapcheck // a test double passes the error on
}

func (x *failingStateXOF) UnmarshalBinary(state []byte) error {
	x.unmarshals++
	if x.failUnmarshal(x.unmarshals) {
		x.Reset()
		_, _ = x.Write([]byte("corrupt"))

		return errRefused
	}

	return x.SHAKE.UnmarshalBinary(state) //nolint:wrapcheck // a test double passes the error on
}

// TestXOFStateFallback checks that Sign gives the signature of SHAKE256 when
// saving or restoring the XOF state fails at any step. Sign saves the state
// after msg‖salt, reads the target, restores that state, absorbs the seed and
// saves again: two AppendBinary calls and one UnmarshalBinary. Each vinegar
// then restores the second state. Some of the salts need more than one
// vinegar, so that the later restores run.
//
//nolint:varnamelen // test code uses short names and literals
func TestXOFStateFallback(t *testing.T) {
	t.Parallel()

	k := testKey(t, IS(), 7)
	msg := []byte("message")
	never := func(int) bool { return false }

	cases := []struct {
		name                      string
		failAppend, failUnmarshal func(int) bool
	}{
		{"the first save", func(c int) bool { return c == 1 }, never},
		{"the second save", func(c int) bool { return c == 2 }, never},
		{"the rewind after the target", never, func(c int) bool { return c == 1 }},
		{"the first vinegar's restore", never, func(c int) bool { return c == 2 }},
		{"the second vinegar's restore", never, func(c int) bool { return c == 3 }},
		{"every vinegar's restore", never, func(c int) bool { return c >= 2 }},
	}

	retried := false

	for salt := range 32 {
		want, err := k.Sign(fixedReader(byte(salt)), msg, nil)
		if err != nil {
			t.Fatal(err)
		}

		// A XOF that never fails counts the restores: the rewind, then one
		// per vinegar.
		counter := newFailingStateXOF(never, never)

		_, err = k.Sign(fixedReader(byte(salt)), msg, &Options{NewXOF: func() hash.XOF { return counter }})
		if err != nil {
			t.Fatal(err)
		}

		retried = retried || counter.unmarshals > 2

		for _, c := range cases {
			opts := &Options{NewXOF: func() hash.XOF { return newFailingStateXOF(c.failAppend, c.failUnmarshal) }}

			got, err := k.Sign(fixedReader(byte(salt)), msg, opts)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("salt %d, a failure of %s: the signature differs from SHAKE256's (err %v)", salt, c.name, err)
			}
		}
	}

	if !retried {
		t.Error("no salt needed a second vinegar, so the later restores didn't run")
	}
}
