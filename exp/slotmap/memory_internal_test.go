package slotmap

import (
	"runtime"
	"runtime/metrics"
	"testing"
	"unsafe"
	"weak"
)

// These tests check the claims in the "Memory" section of the package doc.

func TestStalePointerKeepsRemovedValue(t *testing.T) {
	t.Parallel()

	var smap Map[*[1024]byte]

	value := new([1024]byte)
	ref := weak.Make(value)
	handle := smap.Insert(value)
	stale := smap.Get(handle)

	smap.Grow(1)

	if smap.Get(handle) == stale {
		t.Fatal("Grow didn't move the values, so the pointer isn't stale")
	}

	smap.Remove(handle)
	runtime.GC()

	if ref.Value() == nil {
		t.Fatal("the removed value was freed while a stale pointer held the old slice")
	}

	runtime.KeepAlive(stale)
	runtime.GC()

	if ref.Value() != nil {
		t.Fatal("the removed value is still reachable after the stale pointer was dropped")
	}

	runtime.KeepAlive(&smap)
}

func TestWriteThroughStalePointerIsLost(t *testing.T) {
	t.Parallel()

	var smap Map[int]

	handle := smap.Insert(1)
	stale := smap.Get(handle)

	for smap.Get(handle) == stale {
		smap.Insert(0)
	}

	*stale = 2

	wantValue(t, &smap, handle, 1)
}

//nolint:paralleltest // it reads the heap-wide scannable size, which parallel tests change
func TestScannableHeap(t *testing.T) {
	const (
		capacity = 1 << 20

		// slack absorbs the heap's own movement between the two readings,
		// a few KiB in practice, and is far below the 16 MiB at stake.
		slack = 1 << 20
	)

	t.Run("T without pointers", func(t *testing.T) {
		var smap Map[int]

		before := scannableHeap()

		smap.Grow(capacity)

		if after := scannableHeap(); after > before+slack {
			t.Fatalf("Grow(%d) raised the scannable heap from %d to %d bytes, want no change",
				capacity, before, after)
		}

		runtime.KeepAlive(&smap)
	})

	t.Run("T with pointers", func(t *testing.T) {
		var (
			smap   Map[*int]
			sample slot[*int]
		)

		smap.Insert(nil)

		before := scannableHeap()

		smap.Grow(capacity)

		// The collector scans the whole capacity, not just the one slot in use.
		want := uint64(capacity * unsafe.Sizeof(sample))
		if after := scannableHeap(); after < before+want-slack {
			t.Fatalf("Grow(%d) raised the scannable heap from %d to %d bytes, want at least %d more",
				capacity, before, after, want)
		}

		runtime.KeepAlive(&smap)
	})
}

//nolint:paralleltest // testing.AllocsPerRun panics while parallel tests run
func TestNoAllocationWithinCapacity(t *testing.T) {
	const runs = 100

	for _, test := range []struct {
		name string
		op   func(smap *Map[int], live Handle)
	}{
		{"Insert into room that Grow made", func(smap *Map[int], _ Handle) { smap.Insert(1) }},
		{"Get", func(smap *Map[int], live Handle) { _ = smap.Get(live) }},
		{"Len", func(smap *Map[int], _ Handle) { _ = smap.Len() }},
		{"Grow within capacity", func(smap *Map[int], _ Handle) { smap.Grow(1) }},
		{"Clear", func(smap *Map[int], _ Handle) { smap.Clear() }},
	} {
		t.Run(test.name, func(t *testing.T) {
			var smap Map[int]

			live := smap.Insert(0)
			smap.Grow(runs + 1) // AllocsPerRun calls op once more to warm up
			capacity := cap(smap.slots)

			if allocs := testing.AllocsPerRun(runs, func() { test.op(&smap, live) }); allocs != 0 {
				t.Fatalf("%s allocated %v times, want 0", test.name, allocs)
			}

			// AllocsPerRun rounds the average down, so a few reallocations in
			// 100 runs would still report 0.
			if cap(smap.slots) != capacity {
				t.Fatalf("%s grew the slice from capacity %d to %d", test.name, capacity, cap(smap.slots))
			}
		})
	}
}

// scannableHeap runs a collection and returns the heap bytes that the
// collector scans.
func scannableHeap() uint64 {
	runtime.GC()

	samples := []metrics.Sample{{Name: "/gc/scan/heap:bytes", Value: metrics.Value{}}}
	metrics.Read(samples)

	return samples[0].Value.Uint64()
}
