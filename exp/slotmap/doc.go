// Package slotmap provides a generational slot map, an index-based object pool.
//
// A [Map] stores values in one slice and refers to them by integer handles
// that detect use after removal. [Map.Insert] returns a [Handle], [Map.Get]
// resolves it to a pointer, and [Map.Remove] frees the value's slot for
// reuse. A handle to a removed value never resolves again, not even to a
// later value in the same slot:
//
//	var m slotmap.Map[string]
//	h := m.Insert("a")
//	m.Remove(h)
//	m.Get(h) // nil
//	m.Insert("b") // reuses the slot, under a new handle
//	m.Get(h) // still nil
//
// # Handles
//
// A Handle is a uint64 that holds a slot index in its low 32 bits and the
// slot's generation in its high 32 bits. The generation is odd while the slot
// holds a value and even while it's vacant, and it goes up by one on each
// Insert and Remove. Get matches a handle only if its generation equals the
// slot's.
//
// A slot can hold 2^31 values over its life. When its generation would wrap
// around, Remove retires the slot instead: the Map never reuses it, so no
// stale handle can match a later value. A retired slot keeps its memory until
// the Map is dropped.
//
// The zero Handle never refers to a value. Pass a handle only to the Map that
// returned it: a Handle doesn't record its Map, handles from different Maps
// can be equal, and given another Map's handle, Get and Remove can reach an
// unrelated value.
//
// # Memory
//
// A Map allocates only when it grows its slice of slots, and the iterator
// that All returns allocates only if it escapes to the heap. When T has no
// pointers, the slice has none either, so the garbage collector marks it as a
// single object and never scans its contents. Values that refer to each other
// by handle instead of pointer add no work for the collector. When T has
// pointers, the collector scans the slice up to its capacity, which includes
// vacant slots and the room that Grow makes. Remove and Clear zero a slot so
// that it doesn't keep anything alive.
//
// The slice counts toward the live heap like any other memory, so a large Map
// still affects how often the collector runs. See the [GC guide].
//
// The pointers that Get returns point into the slice, so they go stale when
// the slice grows. A stale pointer keeps the old slice alive, along with the
// values it held when the slice grew, even those removed since; see
// [Map.Get].
//
// # Compared with new and sync.Pool
//
// A value from new(T) keeps its address for its whole life, and the collector
// tracks it as a separate object. A [sync.Pool] reuses objects across
// goroutines, but it can drop any object at a collection, and Get returns
// whichever object it has. A Map holds each value until Remove, gives it an
// identity that stays valid until then, and isn't safe for concurrent use.
//
// The package's benchmarks gave these medians of 20 runs with 64-byte values,
// measured on 2026-11-29 with Go 1.27.4 on linux/amd64, using 4 vCPUs of an
// AMD EPYC 9455:
//
//	                                           new(T)      sync.Pool         Map
//	Operation                               time  GC CPU   time  GC CPU   time  GC CPU
//	Create and free a value (ns)            10.2     2.2    8.5       0    3.8       0
//	Replace a random value of 2^10 (ns)     10.8     2.4    9.0       0    5.2       0
//	Replace a random value of 2^20 (ns)     26.7     8.5   43.7       0   50.0       0
//	Read 8 bytes of a random value (ns)      8.0       0                  12.9       0
//	Read a whole random value (ns)          19.0       0                  25.3       0
//	Follow a random chain of values (ns)   117.8       0                 122.0       0
//	Collect 2^20 values (ms)                5.31                          0.11
//	Collect 2^20 values with pointers (ms)  6.52                          1.12
//
// The time column is the benchmark's time per operation. GC CPU is the CPU
// time that the collector spent per operation, not counting time on CPUs that
// would otherwise be idle. Part of it ran on other cores, and the part that
// ran on the benchmark's own goroutine is in the time column too. new(T)
// allocates 64 bytes for each value it creates. sync.Pool and Map allocate
// nothing and caused no collections.
//
// The read rows use 2^20 live values. Map is slower than new(T) when a loop
// replaces or reads values at random among 2^20 of them and does little else,
// even with GC CPU counted. To replace a value, Map and sync.Pool write into
// memory they reuse, which is likely out of cache, while new(T) writes memory
// it has just allocated. To read one, checking a handle takes more
// instructions than following a pointer, so the CPU overlaps fewer of the
// loop's cache misses. That cost matters less when the loop does more with
// each value: Map takes 1.6 times as long as new(T) to read 8 bytes of a
// value, 1.3 times as long to read all of it, and about as long to follow a
// chain, where each read depends on the one before it.
//
// The last two rows time a full collection with 2^20 values live, which
// new(T) allocated or a Map holds. In the last row, each value holds a
// pointer. Across four runs on separate machines of the same type, the
// medians for new(T) and sync.Pool, whose code didn't change, varied by up to
// 59% in time and 107% in GC CPU, but no run changed which implementation was
// faster.
//
// # Copying
//
// Don't copy a Map after its first use: the copy shares the original's slots,
// so a change to one can corrupt the other. The go vet command reports copies
// such as assignments and by-value parameters, though not every copy.
//
// [GC guide]: https://go.dev/doc/gc-guide
package slotmap
