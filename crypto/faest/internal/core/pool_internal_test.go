package core

import (
	"bytes"
	"crypto/sha3"
	"os"
	"reflect"
	"runtime"
	"runtime/debug"
	"slices"
	"testing"

	"go.dw1.io/x/crypto/faest/internal/faesttest" //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/params"    //nolint:depguard // depguard has no allowlist without a config
)

// TestMain poisons the work value of every Sign and Verify of these tests, so
// that the golden-vector, trace and kernel tests show that no run depends on the
// content of a pooled work value.
func TestMain(m *testing.M) {
	os.Exit(faesttest.RunPoisoned(m, SetWorkPoison))
}

// signedVector returns a set, the fields of its golden signature vector, and a
// function that hashes the message into a fresh state.
func signedVector(tb testing.TB) (*params.Params, *faesttest.SignatureVector, func() *sha3.SHAKE) {
	tb.Helper()

	vectors := faesttest.Load(tb, moduleRoot)
	vec := &vectors.SignatureVectors[1] // FAEST-128f
	set := setByName(tb, vec.Name)

	return set, vec, func() *sha3.SHAKE {
		h := NewHash(set)

		mustWrite(h, vec.PK)
		mustWrite(h, vec.Msg)

		return h
	}
}

// pooled returns the work value that the last run of the set and the table gave
// back, and drops it from the pool. It needs the collector off, one P and no
// other run in the pool, so a test that calls it neither runs in parallel nor
// under the race detector, whose pools drop a quarter of what they are given.
//
// A Put stores the value in the private slot of the P that the goroutine runs
// on, and a Get on another P can't take it: it only steals from the shared
// queues. A goroutine that the scheduler moves to another P between the run and
// the Get, as a preemption of a slow run does, would miss the value. With one P
// there is no other P to move to.
func pooled(tb testing.TB, set *params.Params, table *kernels) *work {
	tb.Helper()

	w, _ := poolFor(set, table).Get().(*work)
	if w == nil {
		tb.Fatal("the run didn't give its work value back")
	}

	return w
}

// zeroData reports the first field of value that holds data that isn't zero, or "".
// It walks every field but the ones that a run reuses, so that a field added
// outside runState must be wiped too, or be listed among them.
func zeroData(tb testing.TB, value *work) string {
	tb.Helper()

	if slices.ContainsFunc(value.buf, func(b byte) bool { return b != 0 }) {
		return "buf"
	}

	first, leaves := "", 0

	walkData(tb, reflect.ValueOf(value).Elem(), "work", true, &leaves, func(name string, val reflect.Value) {
		if first == "" && !val.IsZero() {
			first = name
		}
	})

	return first
}

// TestRunsGetPoisonedWork checks that the hook of TestMain gets the work value
// of every Sign and Verify, so that the other tests do what they say.
//
//nolint:paralleltest // it counts the calls of a hook that every test shares
func TestRunsGetPoisonedWork(t *testing.T) {
	set, vec, hash := signedVector(t)
	sig := make([]byte, set.SigLength)

	before := faesttest.PoisonCalls()

	Sign(generic, set, sig, hash(), vec.SK, vec.PK, vec.Rho)

	if got := faesttest.PoisonCalls() - before; got != 1 {
		t.Errorf("Sign poisoned %d work values, want 1", got)
	}

	before = faesttest.PoisonCalls()

	if !Verify(generic, set, sig, hash(), vec.PK) {
		t.Fatal("the signature doesn't verify")
	}

	if got := faesttest.PoisonCalls() - before; got != 1 {
		t.Errorf("Verify poisoned %d work values, want 1", got)
	}
}

// TestSignWipesAndPools checks that Sign gives back a wiped work value that
// still has what the next run needs, and no tracer.
//
//nolint:paralleltest,varnamelen // it needs the collector off, one P and the pool to itself; test code uses short names
func TestSignWipesAndPools(t *testing.T) {
	if faesttest.Race {
		t.Skip("the race detector's pools drop values")
	}

	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))

	set, vec, hash := signedVector(t)
	sig := make([]byte, set.SigLength)

	sign(generic, set, sig, hash(), vec.SK, vec.PK, vec.Rho, func(string, []byte) {})

	w := pooled(t, set, generic.sign)

	if w.p != set || w.k != generic.sign || len(w.buf) == 0 || len(w.scratch) == 0 || w.stride == 0 || w.nb == 0 {
		t.Errorf("the pooled value lost what a run needs: p %v, k %v, %d bytes, stride %d, nb %d",
			w.p == set, w.k == generic.sign, len(w.buf), w.stride, w.nb)
	}

	if w.trace != nil {
		t.Error("the pooled value holds the tracer")
	}

	if field := zeroData(t, w); field != "" {
		t.Errorf("Sign left %s unwiped", field)
	}
}

// TestSignWipesOnPanic checks that a Sign that panics still wipes its work
// value and gives it back.
//
//nolint:paralleltest // it needs the collector off, one P and the pool to itself
func TestSignWipesOnPanic(t *testing.T) {
	if faesttest.Race {
		t.Skip("the race detector's pools drop values")
	}

	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))

	set, vec, hash := signedVector(t)
	sig := make([]byte, set.SigLength)

	// The panic comes after the first kernel has written to the work value.
	broken := *genericSign
	broken.absorb = func(int, [][25]uint64, []byte, int, int, []byte) { panic("test") }

	func() {
		defer func() {
			if recover() == nil {
				t.Error("Sign didn't panic")
			}
		}()

		tier := &Tier{Name: "broken", usable: nil, sign: &broken, verify: genericVerify}

		Sign(tier, set, sig, hash(), vec.SK, vec.PK, vec.Rho)
	}()

	w := pooled(t, set, &broken)

	if field := zeroData(t, w); field != "" {
		t.Errorf("a panicking Sign left %s unwiped", field)
	}
}

// TestVerifyDropsTheCallersValues checks that Verify gives its work value back
// without the tracer and without the slice of the signature, so that the pool
// doesn't keep what the caller passed in.
//
//nolint:paralleltest,varnamelen // it needs the collector off, one P and the pool to itself; test code uses short names
func TestVerifyDropsTheCallersValues(t *testing.T) {
	if faesttest.Race {
		t.Skip("the race detector's pools drop values")
	}

	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))

	set, vec, hash := signedVector(t)
	sig := make([]byte, set.SigLength)

	Sign(generic, set, sig, hash(), vec.SK, vec.PK, vec.Rho)

	// A signature that fails late, after the opening has been set.
	bad := bytes.Clone(sig)
	bad[len(bad)/2] ^= 1

	for _, tc := range []struct {
		name string
		sig  []byte
		want bool
	}{{"valid", sig, true}, {"invalid", bad, false}} {
		if got := verify(generic, set, tc.sig, hash(), vec.PK, func(string, []byte) {}); got != tc.want {
			t.Fatalf("%s: verify = %v, want %v", tc.name, got, tc.want)
		}

		w := pooled(t, set, generic.verify)

		if w.trace != nil || w.rv.opening != nil {
			t.Errorf("%s: the pooled value holds the tracer %v or the opening %v", tc.name, w.trace != nil, w.rv.opening != nil)
		}
	}
}

// drain empties the pool of the set and the table.
func drain(set *params.Params, table *kernels) {
	for {
		if poolFor(set, table).Get() == nil {
			return
		}
	}
}

// TestVerifyReturnsOnEveryPath checks that every path of Verify that has taken a
// work value gives it back, the paths that return false and a panic included, and
// that the paths that return before they take one don't touch the pool.
//
//nolint:paralleltest,varnamelen // it needs the collector off, one P and the pool to itself; test code uses short names
func TestVerifyReturnsOnEveryPath(t *testing.T) {
	if faesttest.Race {
		t.Skip("the race detector's pools drop values")
	}

	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))

	set, vec, hash := signedVector(t)
	sig := make([]byte, set.SigLength)

	Sign(generic, set, sig, hash(), vec.SK, vec.PK, vec.Rho)

	late := bytes.Clone(sig) // fails at the last comparison
	late[len(late)/2] ^= 1

	grind := bytes.Clone(sig) // fails the grinding test, before the work value
	grind[set.OffChall3+set.LambdaBytes-1] = 0xff

	for _, tc := range []struct {
		name  string
		sig   []byte
		want  bool
		taken bool
	}{{"valid", sig, true, true}, {"late failure", late, false, true}, {"early failure", grind, false, false}} {
		drain(set, generic.verify)

		if got := verify(generic, set, tc.sig, hash(), vec.PK, nil); got != tc.want {
			t.Fatalf("%s: verify = %v, want %v", tc.name, got, tc.want)
		}

		if got := poolFor(set, generic.verify).Get() != nil; got != tc.taken {
			t.Errorf("%s: the pool holds a work value = %v, want %v", tc.name, got, tc.taken)
		}
	}

	broken := *genericVerify
	broken.absorb = func(int, [][25]uint64, []byte, int, int, []byte) { panic("test") }

	func() {
		defer func() {
			if recover() == nil {
				t.Error("Verify didn't panic")
			}
		}()

		Verify(&Tier{Name: "broken", usable: nil, sign: genericSign, verify: &broken}, set, sig, hash(), vec.PK)
	}()

	if poolFor(set, &broken).Get() == nil {
		t.Error("a panicking Verify didn't give its work value back")
	}
}

// TestPoisonCoversWork checks the poisoner and wipe against a walk of their own
// over every field of the work value, so that a field added to it is overwritten
// by the poisoner and cleared by wipe, or the test fails.
func TestPoisonCoversWork(t *testing.T) {
	t.Parallel()

	work := newWork(params.FAEST128f, genericSign)

	faesttest.PoisonWorkWith(work, 0xff)
	checkPoisoned(t, work)

	set, table, stride, blocks, slab := work.p, work.k, work.stride, work.nb, work.buf
	work.wipe()

	if field := zeroData(t, work); field != "" {
		t.Errorf("wipe left %s", field)
	}

	if work.p != set || work.k != table || work.stride != stride || work.nb != blocks ||
		len(work.buf) != len(slab) || &work.buf[0] != &slab[0] {
		t.Error("wipe lost what the next run needs")
	}
}

// checkPoisoned checks that every data byte of the work value is 0xff, apart from
// the fields that a run reuses.
//
//nolint:varnamelen // test code uses short names and literals
func checkPoisoned(t *testing.T, w *work) {
	t.Helper()

	if slices.ContainsFunc(w.buf, func(b byte) bool { return b != 0xff }) {
		t.Error("the poisoner left a byte of the slab")
	}

	leaves := 0

	walkData(t, reflect.ValueOf(w).Elem(), "work", true, &leaves, func(name string, v reflect.Value) {
		if !isOnes(v) {
			t.Errorf("the poisoner left %s = %v", name, v)
		}
	})

	if leaves < 100 {
		t.Errorf("the walk found only %d scalar fields", leaves)
	}
}

// isOnes reports whether the integer v has every bit set. It fails the test for
// a kind that it doesn't know.
func isOnes(val reflect.Value) bool {
	switch val.Kind() { //nolint:exhaustive // another kind is a field that the test must learn
	case reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uint:
		return val.Uint() == ^uint64(0)>>(64-val.Type().Bits())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return val.Int() == -1
	default:
		panic("the test doesn't know the kind " + val.Kind().String())
	}
}

// walkData calls visit for each scalar of v, a struct, outside the fields that a
// run reuses. A slice, func or pointer is skipped: the poisoner leaves them to
// the checks of faesttest.
func walkData(tb testing.TB, val reflect.Value, name string, top bool, leaves *int, visit func(string, reflect.Value)) {
	tb.Helper()

	for idx := range val.NumField() {
		fieldName := val.Type().Field(idx).Name

		if top && slices.Contains([]string{"p", "k", "stride", "nb"}, fieldName) {
			continue
		}

		walkValue(tb, val.Field(idx), name+"."+fieldName, leaves, visit)
	}
}

func walkValue(tb testing.TB, val reflect.Value, name string, leaves *int, visit func(string, reflect.Value)) {
	tb.Helper()

	switch val.Kind() { //nolint:exhaustive // the rest are scalars or skipped
	case reflect.Struct:
		walkData(tb, val, name, false, leaves, visit)
	case reflect.Array:
		for i := range val.Len() {
			walkValue(tb, val.Index(i), name, leaves, visit)
		}
	case reflect.Slice, reflect.Func, reflect.Pointer:
		// the slab, its views, the tracer and the opening
	default:
		*leaves++

		visit(name, val)
	}
}

// TestPutDropsTheCallersValues checks that putPublic clears the two fields that
// hold what a caller passed in.
func TestPutDropsTheCallersValues(t *testing.T) {
	t.Parallel()

	work := newWork(params.FAEST128f, genericSign)
	work.trace = func(string, []byte) {}
	work.rv.opening = make([]byte, 1)

	work.putPublic()

	if work.trace != nil || work.rv.opening != nil {
		t.Error("putPublic left the caller's values in the work value")
	}
}

// TestPoolKeying checks that the pool of a set and a table gives back values of
// that set and that table only, and that a set outside params.All isn't pooled.
func TestPoolKeying(t *testing.T) {
	t.Parallel()

	tables := []*kernels{genericSign, genericVerify}

	seen := map[any]bool{}

	for _, set := range params.All {
		for _, table := range tables {
			pool := poolFor(set, table)
			if pool == nil || seen[pool] {
				t.Fatalf("%s: pool %v is missing or shared", set.KeygenName, pool)
			}

			seen[pool] = true

			if poolFor(set, table) != pool {
				t.Errorf("%s: the pool changes between calls", set.KeygenName)
			}
		}
	}

	other := *params.FAEST128f
	if poolFor(&other, genericSign) != nil {
		t.Error("a set outside params.All has a pool")
	}
}
