package uov

import (
	"encoding"
	"hash"

	"go.dw1.io/x/crypto/uov/internal/gf" //nolint:depguard // depguard has no allowlist without a config
)

const (
	// maxAttempts is the number of vinegars that sign tries, as in rust-uov.
	maxAttempts = 255

	// sRows is the number of rows of S that one step of vᵀ·S adds, which
	// rust-uov found to suit both an M4 and a Zen 4.
	sRows = 16
)

// sign writes the signature of msg under k, with the given salt, to sig, as
// rust-uov's sign_with_xof does. For each vinegar, it solves L·x = y - vᵀ·P1·v
// for the oil variables x, where L = vᵀ·S, v is the vinegar and y the target.
// The signature is (v + O·x)‖x‖salt. sign fails if the XOF does, or if none of
// the vinegars gives an invertible L.
//
//nolint:varnamelen // the names are the specification's, as the top of keygen.go says
func sign(tier *gf.Tier, priv *PrivateKey, msg []byte, salt *[saltSize]byte, newXOF func() hash.XOF, sig []byte) error {
	p := priv.params
	f := p.field(tier)
	v, o, mb, vb := p.v(), p.m, p.mb(), p.vb()

	w := newSignWork(f, p)
	defer w.wipe()

	vh, err := newVinegarHash(newXOF(), msg, salt[:], priv.seed[:], w.y)
	defer vh.wipe()

	if err != nil {
		return err
	}

	l, rhs := w.l[:o*mb], w.l[o*mb:]

	for ctr := range maxAttempts {
		err := vh.vinegar(byte(ctr), w.vinegar)
		if err != nil {
			return err
		}

		vinegar := f.NewMultipliers(w.vinegarPrepared, w.vinegarElems, w.vinegar)

		// L = vᵀ·S, sRows rows of S at a time.
		clear(l)

		for i := 0; i < v; i += sRows {
			vinegar.MulAdd(i, v, priv.s[i*o*mb:min(i+sRows, v)*o*mb], l, o*mb)
		}

		copy(rhs, w.y)
		clear(w.px)

		entries := priv.p1
		for i := range v {
			entries = addRowProduct(vinegar, entries, w.px[i*mb:(i+1)*mb], i, v-i)
		}

		vinegar.MulAdd(0, v, w.px, rhs, mb)

		if !w.solver.Solve(w.l, w.x) {
			continue
		}

		x := f.NewMultipliers(w.xPrepared, w.xElems, w.x)
		x.MulAdd(0, o, priv.o, w.vinegar, vb)

		copy(sig, w.vinegar)
		copy(sig[vb:], w.x)
		copy(sig[vb+mb:], salt[:])

		return nil
	}

	return errSigningFailed
}

// addRowProduct adds to out the product of x by the first count entries of
// entries, which are m-vectors, with x's elements from first on. It returns
// the entries after those.
func addRowProduct(x gf.Multipliers, entries, out []byte, first, count int) []byte {
	mb := len(out)
	x.MulAdd(first, 0, entries[:count*mb], out, mb)

	return entries[count*mb:]
}

// signWork is the scratch of one signature. Everything in it derives from the
// vinegar or the secret key, so wipe clears it before it goes.
type signWork struct {
	buf    []byte // holds the slices below
	solver *gf.Solver

	y, vinegar, vinegarElems, vinegarPrepared []byte
	l, px, x, xElems, xPrepared               []byte
}

//nolint:varnamelen // the names are the specification's
func newSignWork(f *gf.Field, p *Params) *signWork {
	v, o, mb, vb := p.v(), p.m, p.mb(), p.vb()
	vElems, vPrepared := f.Sizes(vb)
	xElems, xPrepared := f.Sizes(mb)

	buf := make([]byte, mb+vb+vElems+vPrepared+(o+1)*mb+v*mb+mb+xElems+xPrepared)
	rest := buf
	take := func(n int) []byte {
		b := rest[:n:n]
		rest = rest[n:]

		return b
	}

	return &signWork{
		buf:             buf,
		solver:          gf.NewSolver(f, o, mb),
		y:               take(mb),
		vinegar:         take(vb),
		vinegarElems:    take(vElems),
		vinegarPrepared: take(vPrepared),
		l:               take((o + 1) * mb),
		px:              take(v * mb),
		x:               take(mb),
		xElems:          take(xElems),
		xPrepared:       take(xPrepared),
	}
}

func (w *signWork) wipe() {
	clear(w.buf)
	w.solver.Wipe()
}

// xofState is what a XOF needs to save and restore its state.
type xofState interface {
	encoding.BinaryAppender
	encoding.BinaryUnmarshaler
}

// vinegarHash hashes msg‖salt for the target, then msg‖salt‖seed‖ctr for the
// vinegar of each attempt. If its XOF can save its state, as SHAKE256 can, it
// absorbs msg‖salt‖seed once and restores that state for each attempt.
// Otherwise it absorbs them again each time.
type vinegarHash struct {
	h               hash.XOF
	msg, salt, seed []byte

	// saved is h's state after msg‖salt‖seed, or nil. It is as secret as the
	// seed.
	saved []byte

	ctr [1]byte // the attempt, in a field so that Write doesn't allocate it
}

// newVinegarHash hashes msg‖salt with xof into y, the target, and returns the
// hash of the vinegars. It returns the hash even with an error, for the caller
// to wipe.
//
//nolint:varnamelen // y, as the specification says
func newVinegarHash(xof hash.XOF, msg, salt, seed, y []byte) (*vinegarHash, error) {
	vh := &vinegarHash{h: xof, msg: msg, salt: salt, seed: seed, saved: nil, ctr: [1]byte{}}

	err := absorb(xof, msg, salt)
	if err != nil {
		return vh, err
	}

	return vh, vh.readTarget(y)
}

// readTarget reads y from h, which has absorbed msg‖salt. If h can save its
// state, readTarget saves the state after msg‖salt‖seed for the vinegars to
// restore.
func (vh *vinegarHash) readTarget(y []byte) error { //nolint:varnamelen // y, as the specification says
	saver, ok := vh.h.(xofState)
	if !ok {
		return squeeze(vh.h, y)
	}

	state, saveErr := saver.AppendBinary(nil)

	err := squeeze(vh.h, y)
	if err != nil || saveErr != nil || saver.UnmarshalBinary(state) != nil {
		clear(state)

		return err
	}

	err = absorb(vh.h, vh.seed)
	if err != nil {
		clear(state)

		return err
	}

	// The saved state is as secret as the seed. On an error, it may be
	// partly written, and each vinegar hashes msg‖salt‖seed again instead.
	saved, err := saver.AppendBinary(state[:0])
	if err != nil {
		clear(state)
		clear(saved)

		saved = nil
	}

	vh.saved = saved

	return nil
}

// vinegar writes the vinegar of attempt ctr to out.
func (vh *vinegarHash) vinegar(ctr byte, out []byte) error {
	if !vh.restore() {
		vh.h.Reset()

		err := absorb(vh.h, vh.msg, vh.salt, vh.seed)
		if err != nil {
			return err
		}
	}

	vh.ctr[0] = ctr

	err := absorb(vh.h, vh.ctr[:])
	if err != nil {
		return err
	}

	return squeeze(vh.h, out)
}

// restore restores the saved state of h, and reports whether it could.
func (vh *vinegarHash) restore() bool {
	s, ok := vh.h.(xofState)

	return ok && vh.saved != nil && s.UnmarshalBinary(vh.saved) == nil
}

func (vh *vinegarHash) wipe() {
	clear(vh.saved)
	vh.h.Reset()
}
