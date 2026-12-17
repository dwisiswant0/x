package faesttest

import (
	"encoding/binary"
	"flag"
	"fmt"
	"math/rand/v2"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"unsafe"
)

// ones is a byte with every bit set.
const ones = 0xff

// PoisonWork overwrites the data of a work value of internal/core, which a run
// has just taken from its pool, with a pattern that changes from call to call:
// zeros, ones, or random bytes. A run that reads what it hasn't written gets
// the pattern, so its result changes and a test fails.
//
// The value is reached by reflection, and it has to have the shape that
// newWork gives it:
//
//   - The slab, the []byte field buf, is overwritten whole. The other []byte
//     fields at the top level are views of the slab and must lie inside it.
//   - The fields p, k, stride and nb are what a run needs to reuse the value,
//     and are kept.
//   - Every other field that holds only numbers, bools, arrays and structs of
//     them is overwritten. It may sit inside a struct that has other fields.
//   - Every field that holds a pointer, such as a func or a slice, must be nil.
//     Such a field holds what the caller of the last run passed in, and a pool
//     must not keep it alive.
//
// PoisonWork panics for any other field, so a field added to the work value
// can't escape the walk without a decision. It doesn't allocate once it has
// seen the type, so it doesn't change the counts of the allocation tests.
func PoisonWork(work any) {
	call := poisonCalls.Add(1)

	switch call % 3 {
	case 0:
		poisonWith(work, pattern{kind: patternFill, value: 0, seed: 0})
	case 1:
		poisonWith(work, pattern{kind: patternFill, value: ones, seed: 0})
	default:
		poisonWith(work, pattern{kind: patternRandom, value: 0, seed: call})
	}
}

// PoisonWorkWith is PoisonWork with the one byte value in place of the pattern
// of the call.
func PoisonWorkWith(work any, value byte) {
	poisonWith(work, pattern{kind: patternFill, value: value, seed: 0})
}

// pattern is what poisonWith writes. It is a value, not a func, so that a call
// doesn't allocate a closure.
type pattern struct {
	kind  int
	value byte
	seed  uint64
}

const (
	patternFill = iota
	patternRandom
)

func (pat pattern) apply(dst []byte) {
	if pat.kind == patternRandom {
		random(dst, pat.seed)

		return
	}

	fill(dst, pat.value)
}

//nolint:gochecknoglobals // counts the calls of the test hook
var poisonCalls atomic.Uint64

// PoisonCalls returns how many work values PoisonWork has poisoned, so that a
// test can show that a run took one.
func PoisonCalls() uint64 {
	return poisonCalls.Load()
}

// poisonRand is the source of the random pattern. Each call seeds one, so that
// the pattern depends on the call and the generator needs no lock.
//
//nolint:gochecknoglobals // a pool of generators, so that a call doesn't allocate one
var poisonRand = sync.Pool{New: func() any { return new(rand.ChaCha8) }}

// fill sets every byte of dst to value, by doubling the part that is set.
func fill(dst []byte, value byte) {
	if len(dst) == 0 {
		return
	}

	dst[0] = value

	for done := 1; done < len(dst); done *= 2 {
		copy(dst[done:], dst[:done])
	}
}

func random(dst []byte, seed uint64) {
	gen, ok := poisonRand.Get().(*rand.ChaCha8)
	if !ok {
		panic("faesttest: poison pool")
	}

	var key [32]byte

	binary.LittleEndian.PutUint64(key[:], seed)
	gen.Seed(key)

	_, _ = gen.Read(dst)

	poisonRand.Put(gen)
}

// region is a part of a work value: where it starts and its size in bytes.
type region struct {
	off, size uintptr
}

// poisonPlan is what the walk found in the type of a work value.
type poisonPlan struct {
	slab    uintptr // the offset of the slab, the field buf
	hasSlab bool
	views   []uintptr // the offsets of the other byte slices
	data    []region  // the parts to overwrite
	nils    []uintptr // the offsets of the pointers that must be nil
}

//nolint:gochecknoglobals // a cache of one plan for each type
var poisonPlans sync.Map

// planOf returns the plan for the struct type typ.
func planOf(typ reflect.Type) *poisonPlan {
	if plan, ok := poisonPlans.Load(typ); ok {
		return plan.(*poisonPlan) //nolint:forcetypeassert // only this function stores into the map
	}

	plan := new(poisonPlan)
	plan.walk(typ, 0, true)

	if !plan.hasSlab {
		panic("faesttest: the work value has no slab")
	}

	actual, _ := poisonPlans.LoadOrStore(typ, plan)

	return actual.(*poisonPlan) //nolint:forcetypeassert // as above
}

// kept are the fields of the top level that a run reuses.
//
//nolint:gochecknoglobals // read-only
var kept = map[string]bool{"p": true, "k": true, "stride": true, "nb": true}

// walk classifies every field of the struct type typ, which starts at base.
// Only the top-level struct has the slab and the views.
func (plan *poisonPlan) walk(typ reflect.Type, base uintptr, top bool) {
	for field := range typ.Fields() {
		off := base + field.Offset
		isBytes := field.Type == reflect.TypeFor[[]byte]()

		switch {
		case top && kept[field.Name]:
			// Needed to reuse the value.
		case top && isBytes && field.Name == "buf":
			plan.slab, plan.hasSlab = off, true
		case top && isBytes:
			plan.views = append(plan.views, off)
		default:
			plan.classify(field, off)
		}
	}
}

// classify adds the field, at offset off, to the plan: data to overwrite, a
// struct to walk, or a pointer that must be nil.
func (plan *poisonPlan) classify(field reflect.StructField, off uintptr) {
	switch kind := field.Type.Kind(); {
	case isData(field.Type):
		plan.data = append(plan.data, region{off, field.Type.Size()})
	case kind == reflect.Struct:
		plan.walk(field.Type, off, false)
	case isPointerLike(kind):
		plan.nils = append(plan.nils, off)
	default:
		panic(fmt.Sprintf("faesttest: work field %s of type %s is not classified", field.Name, field.Type))
	}
}

// isData reports whether typ holds only numbers and bools, in arrays and
// structs.
func isData(typ reflect.Type) bool {
	switch typ.Kind() { //nolint:exhaustive // the rest are not data
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return true
	case reflect.Array:
		return isData(typ.Elem())
	case reflect.Struct:
		for field := range typ.Fields() {
			if !isData(field.Type) {
				return false
			}
		}

		return true
	default:
		return false
	}
}

// isPointerLike reports whether a value of the kind starts with a word that is
// nil when the value is empty.
func isPointerLike(kind reflect.Kind) bool {
	switch kind { //nolint:exhaustive // the rest are not pointers
	case reflect.Func, reflect.Pointer, reflect.Slice, reflect.Map, reflect.Chan, reflect.Interface:
		return true
	default:
		return false
	}
}

//nolint:gosec // the point of this package is to write into a value by its layout
func poisonWith(work any, pat pattern) {
	val := reflect.ValueOf(work)
	if val.Kind() != reflect.Pointer || val.Elem().Kind() != reflect.Struct {
		panic("faesttest: PoisonWork wants a pointer to a struct")
	}

	plan := planOf(val.Type().Elem())
	base := val.UnsafePointer()

	for _, off := range plan.nils {
		if *(*uintptr)(unsafe.Add(base, off)) != 0 {
			panic(fmt.Sprintf("faesttest: a pooled work value holds a pointer at offset %d", off))
		}
	}

	slab := *(*[]byte)(unsafe.Add(base, plan.slab))

	for _, off := range plan.views {
		view := *(*[]byte)(unsafe.Add(base, off))
		if len(view) > 0 && !within(view, slab) {
			panic(fmt.Sprintf("faesttest: the view at offset %d is not in the slab", off))
		}
	}

	pat.apply(slab)

	for _, r := range plan.data {
		pat.apply(unsafe.Slice((*byte)(unsafe.Add(base, r.off)), int(r.size)))
	}
}

// within reports whether the memory of the non-empty view lies in the slab.
//
//nolint:gosec // compares addresses
func within(view, slab []byte) bool {
	lo := uintptr(unsafe.Pointer(unsafe.SliceData(slab)))
	at := uintptr(unsafe.Pointer(unsafe.SliceData(view)))

	return at >= lo && at+uintptr(len(view)) <= lo+uintptr(len(slab))
}

// RunPoisoned runs the tests of m with PoisonWork installed through set, which
// is the SetWorkPoison of internal/core, unless the run includes benchmarks:
// the poison would make them measure the poison. A package calls it from its
// TestMain, which is the one place that can set the hook before any test runs,
// so that no test races with it. It returns the exit code of the run.
func RunPoisoned(m *testing.M, set func(func(work any))) int {
	flag.Parse()

	if bench := flag.Lookup("test.bench"); bench == nil || bench.Value.String() == "" {
		set(PoisonWork)
	}

	return m.Run()
}
