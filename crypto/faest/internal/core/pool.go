package core

import (
	"slices"
	"sync"

	"go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config
)

// A work value is the size of a megabyte or so, and the runtime would zero it
// on every run and the collector would scan it, so runs take one from a pool
// and give it back. There is one pool for each kernel table and parameter set,
// because the size of a work value depends on both: the set sizes the slab, and
// the table sets the size of its scratch. A signer and a verifier that share a
// table share the pool. Neither can tell which of them used a value before, and
// neither may depend on it: what a pooled value holds is undefined, either
// public data of a verifier or zeros from a signer's wipe.
//
// A pool lives as long as the process. The collector frees a value that stays
// in it through two collections, so an idle process doesn't keep the memory.

// workPools maps a *kernels to its pools, a [len(params.All)]sync.Pool indexed by
// the position of the set in params.All. A pointer key doesn't allocate when it
// becomes an any, and the map only grows by one entry for each table that ever
// runs, which is the case sync.Map is for. A field of kernels would make every
// copy of a table, which the tests make, copy its pools.
//
//nolint:gochecknoglobals // a cache keyed by the process's kernel tables
var workPools sync.Map

// poisonWork, when it isn't nil, is called with every work value that a run
// takes, before the run sees it. The tests set it to overwrite the value with
// garbage, to show that no run depends on the content of a pooled value. It is
// set before any run starts and not changed after, so it has no lock.
//
//nolint:gochecknoglobals // a test hook, set once before the tests run
var poisonWork func(w any)

// SetWorkPoison installs f as the hook that gets every work value that a run
// takes (see poisonWork). It exists for the tests of this module, which call it
// before any run starts. It isn't safe to call during a run.
func SetWorkPoison(f func(w any)) {
	poisonWork = f
}

// poolFor returns the pool of the set p and the table. It returns nil for a
// set that isn't in params.All, whose work values aren't pooled.
func poolFor(p *params.Params, table *kernels) *sync.Pool {
	idx := slices.Index(params.All[:], p)
	if idx < 0 {
		return nil
	}

	pools, ok := workPools.Load(table)
	if !ok {
		pools, _ = workPools.LoadOrStore(table, new([len(params.All)]sync.Pool))
	}

	return &pools.(*[len(params.All)]sync.Pool)[idx] //nolint:forcetypeassert // only this function stores into the map
}

// getWork returns a work value for a run of the set with the kernel table. Its
// content is undefined. The caller gives it back with putSecret or putPublic.
func getWork(set *params.Params, table *kernels) *work {
	var got *work

	if pool := poolFor(set, table); pool != nil {
		got, _ = pool.Get().(*work)
	}

	if got == nil {
		got = newWork(set, table)
	}

	if poisonWork != nil {
		poisonWork(got)
	}

	return got
}

// putSecret wipes w and gives it back to its pool. A signer defers it, so that
// a panic wipes the value too.
func (w *work) putSecret() {
	w.wipe()
	w.put()
}

// putPublic gives back a value that held public data only, without wiping it.
// A wipe would clear 0.5 to 1.2 MB on every verification. It drops the
// slice of the caller's signature that the opening holds, so that the pool
// doesn't keep it alive.
func (w *work) putPublic() {
	w.rv.opening = nil
	w.put()
}

// put gives w back to its pool. It drops the tracer first, a func that the
// pool would keep alive and that a later run would call.
func (w *work) put() {
	w.trace = nil

	if pool := poolFor(w.p, w.k); pool != nil {
		pool.Put(w)
	}
}
