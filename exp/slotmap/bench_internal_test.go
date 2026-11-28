package slotmap

import (
	"math/rand/v2"
	"runtime"
	"runtime/metrics"
	"strconv"
	"sync"
	"testing"
)

// item is 64 bytes without pointers, so the GC never scans the slots of a
// Map[item].
type item struct {
	fields [8]uint64
}

// node is 64 bytes with a pointer, so the GC scans every slot of a Map[node].
// BenchmarkGetChain links nodes through next.
//
//nolint:unused // fields only pads node to 64 bytes
type node struct {
	next   *node
	fields [7]uint64
}

// handleNode is node with a Handle in place of the pointer, for chains of
// values in a Map.
type handleNode struct {
	next   Handle
	fields [7]uint64
}

// sink makes the values that impl=new allocates escape to the heap. Without
// it, the compiler keeps them on the stack, even in a b.Loop loop.
var sink *item //nolint:gochecknoglobals // see above

// BenchmarkChurn creates one value and frees it on each op, with no other
// values live.
func BenchmarkChurn(b *testing.B) {
	b.Run("impl=new", func(b *testing.B) {
		b.ReportAllocs()

		start := settleGC()

		for b.Loop() {
			sink = &item{fields: [8]uint64{1}}
		}

		reportGC(b, start)
	})

	b.Run("impl=pool", func(b *testing.B) {
		pool := sync.Pool{New: func() any { return new(item) }}

		b.ReportAllocs()

		start := settleGC()

		for b.Loop() {
			value, _ := pool.Get().(*item)
			*value = item{fields: [8]uint64{1}}
			pool.Put(value)
		}

		reportGC(b, start)
	})

	b.Run("impl=slotmap", func(b *testing.B) {
		var smap Map[item]

		b.ReportAllocs()

		start := settleGC()

		for b.Loop() {
			smap.Remove(smap.Insert(item{fields: [8]uint64{1}}))
		}

		reportGC(b, start)
	})
}

// BenchmarkReplace keeps size values live and, on each op, frees one of them
// at random and creates its replacement.
func BenchmarkReplace(b *testing.B) {
	for _, size := range []int{1 << 10, 1 << 20} {
		order := rand.New(rand.NewPCG(1, 2)).Perm(size) //nolint:gosec // a fixed seed keeps runs comparable
		suffix := "/n=" + strconv.Itoa(size)

		b.Run("impl=new"+suffix, func(b *testing.B) { benchReplaceNew(b, order) })
		b.Run("impl=pool"+suffix, func(b *testing.B) { benchReplacePool(b, order) })
		b.Run("impl=slotmap"+suffix, func(b *testing.B) { benchReplaceMap(b, order) })
	}
}

// The benchReplace functions visit the values in order, whose length must be
// a power of two.

func benchReplaceNew(b *testing.B, order []int) {
	b.Helper()

	live := make([]*item, len(order))
	for i := range live {
		live[i] = new(item)
	}

	b.ReportAllocs()

	start := settleGC()

	for i := 0; b.Loop(); i++ {
		live[order[i&(len(order)-1)]] = &item{fields: [8]uint64{1}}
	}

	reportGC(b, start)
}

func benchReplacePool(b *testing.B, order []int) {
	b.Helper()

	pool := sync.Pool{New: func() any { return new(item) }}

	live := make([]*item, len(order))
	for i := range live {
		live[i], _ = pool.Get().(*item)
	}

	b.ReportAllocs()

	start := settleGC()

	for i := 0; b.Loop(); i++ {
		victim := order[i&(len(order)-1)]
		pool.Put(live[victim])

		value, _ := pool.Get().(*item)
		*value = item{fields: [8]uint64{1}}
		live[victim] = value
	}

	reportGC(b, start)
}

func benchReplaceMap(b *testing.B, order []int) {
	b.Helper()

	var smap Map[item]

	live := make([]Handle, len(order))
	for i := range live {
		live[i] = smap.Insert(item{fields: [8]uint64{}})
	}

	b.ReportAllocs()

	start := settleGC()

	for i := 0; b.Loop(); i++ {
		victim := order[i&(len(order)-1)]
		smap.Remove(live[victim])
		live[victim] = smap.Insert(item{fields: [8]uint64{1}})
	}

	reportGC(b, start)
}

// BenchmarkGC times a full collection with 2^20 values live. It leaves out
// sync.Pool, which holds only values that aren't in use: the values a program
// gets from a pool cost the GC as much as those from new.
func BenchmarkGC(b *testing.B) {
	const size = 1 << 20

	b.Run("T=item/impl=new", func(b *testing.B) { benchGCNew[item](b, size) })
	b.Run("T=item/impl=slotmap", func(b *testing.B) { benchGCMap[item](b, size) })
	b.Run("T=node/impl=new", func(b *testing.B) { benchGCNew[node](b, size) })
	b.Run("T=node/impl=slotmap", func(b *testing.B) { benchGCMap[node](b, size) })
}

func benchGCNew[T any](b *testing.B, size int) {
	b.Helper()

	live := make([]*T, size)
	for i := range live {
		live[i] = new(T)
	}

	b.ReportAllocs()

	for b.Loop() {
		runtime.GC()
	}

	runtime.KeepAlive(live)
}

func benchGCMap[T any](b *testing.B, size int) {
	b.Helper()

	var (
		smap Map[T]
		zero T
	)

	// Growing once leaves no smaller slices behind for the timed loop's
	// first collection to free.
	smap.Grow(size)

	for range size {
		smap.Insert(zero)
	}

	b.ReportAllocs()

	for b.Loop() {
		runtime.GC()
	}

	runtime.KeepAlive(&smap)
}

// BenchmarkGet reads 2^20 live values in random order, through the pointers
// that new returned or through handles.
func BenchmarkGet(b *testing.B) {
	const size = 1 << 20

	order := rand.New(rand.NewPCG(1, 2)).Perm(size) //nolint:gosec // a fixed seed keeps runs comparable

	b.Run("impl=new", func(b *testing.B) {
		live := make([]*item, size)
		for i := range live {
			live[i] = new(item)
		}

		b.ReportAllocs()

		start := settleGC()

		var sum uint64
		for i := 0; b.Loop(); i++ {
			sum += live[order[i&(size-1)]].fields[0]
		}

		reportGC(b, start)
		runtime.KeepAlive(sum)
	})

	b.Run("impl=slotmap", func(b *testing.B) {
		var smap Map[item]

		live := make([]Handle, size)
		for i := range live {
			live[i] = smap.Insert(item{fields: [8]uint64{}})
		}

		b.ReportAllocs()

		start := settleGC()

		var sum uint64
		for i := 0; b.Loop(); i++ {
			sum += smap.Get(live[order[i&(size-1)]]).fields[0]
		}

		reportGC(b, start)
		runtime.KeepAlive(sum)
	})
}

// BenchmarkGetValue is BenchmarkGet reading all 64 bytes of each value
// instead of the first 8.
func BenchmarkGetValue(b *testing.B) {
	const size = 1 << 20

	order := rand.New(rand.NewPCG(1, 2)).Perm(size) //nolint:gosec // a fixed seed keeps runs comparable

	b.Run("impl=new", func(b *testing.B) {
		live := make([]*item, size)
		for i := range live {
			live[i] = new(item)
		}

		b.ReportAllocs()

		start := settleGC()

		var sum uint64
		for i := 0; b.Loop(); i++ {
			sum += sumFields(live[order[i&(size-1)]])
		}

		reportGC(b, start)
		runtime.KeepAlive(sum)
	})

	b.Run("impl=slotmap", func(b *testing.B) {
		var smap Map[item]

		live := make([]Handle, size)
		for i := range live {
			live[i] = smap.Insert(item{fields: [8]uint64{}})
		}

		b.ReportAllocs()

		start := settleGC()

		var sum uint64
		for i := 0; b.Loop(); i++ {
			sum += sumFields(smap.Get(live[order[i&(size-1)]]))
		}

		reportGC(b, start)
		runtime.KeepAlive(sum)
	})
}

// BenchmarkGetChain follows a chain through 2^20 live values in random order,
// so that each read needs the one before it, through the pointers that new
// returned or through handles.
func BenchmarkGetChain(b *testing.B) {
	const size = 1 << 20

	order := rand.New(rand.NewPCG(1, 2)).Perm(size) //nolint:gosec // a fixed seed keeps runs comparable

	b.Run("impl=new", func(b *testing.B) {
		live := make([]*node, size)
		for i := range live {
			live[i] = new(node)
		}

		for k, i := range order {
			live[i].next = live[order[(k+1)%size]]
		}

		b.ReportAllocs()

		start := settleGC()

		current := live[order[0]]
		for b.Loop() {
			current = current.next
		}

		reportGC(b, start)
		runtime.KeepAlive(current)
	})

	b.Run("impl=slotmap", func(b *testing.B) {
		var smap Map[handleNode]

		live := make([]Handle, size)
		for i := range live {
			live[i] = smap.Insert(handleNode{next: 0, fields: [7]uint64{}})
		}

		for k, i := range order {
			smap.Get(live[i]).next = live[order[(k+1)%size]]
		}

		b.ReportAllocs()

		start := settleGC()

		current := live[order[0]]
		for b.Loop() {
			current = smap.Get(current).next
		}

		reportGC(b, start)
		runtime.KeepAlive(current)
	})
}

// sumFields reads all of value.
func sumFields(value *item) uint64 {
	return value.fields[0] + value.fields[1] + value.fields[2] + value.fields[3] +
		value.fields[4] + value.fields[5] + value.fields[6] + value.fields[7]
}

// gcCPU returns the GC's CPU time so far, in seconds, not counting time it
// spent on CPUs that would otherwise be idle, as runtime/metrics suggests.
func gcCPU() float64 {
	samples := []metrics.Sample{
		{Name: "/cpu/classes/gc/total:cpu-seconds", Value: metrics.Value{}},
		{Name: "/cpu/classes/gc/mark/idle:cpu-seconds", Value: metrics.Value{}},
	}
	metrics.Read(samples)

	return samples[0].Value.Float64() - samples[1].Value.Float64()
}

// settleGC runs a collection, so that the setup's garbage isn't charged to
// the timed loop, and returns the GC's CPU time so far.
func settleGC() float64 {
	runtime.GC()

	return gcCPU()
}

// reportGC reports gc-ns/op, the GC's CPU time per op since start, not
// counting time it spent on CPUs that would otherwise be idle.
// runtime/metrics updates the GC's CPU time when a collection finishes, so a
// collection still running when the loop ends isn't counted.
func reportGC(b *testing.B, start float64) {
	b.Helper()

	b.ReportMetric((gcCPU()-start)*1e9/float64(b.N), "gc-ns/op")
}
