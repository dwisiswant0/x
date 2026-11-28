package slotmap

import (
	"iter"
	"math"
	"slices"
)

// A Handle refers to a value in a [Map]. Its low 32 bits hold the index of
// the value's slot, and its high 32 bits hold the slot's generation when the
// value was inserted.
//
// A Handle doesn't record which Map returned it, and handles from different
// Maps can be equal. Given another Map's handle, [Map.Get] and [Map.Remove]
// can reach an unrelated value.
//
// The zero Handle never refers to a value, so it can stand for no value.
type Handle uint64

// indexBits is the width of a Handle's index. The generation takes the rest.
const indexBits = 32

// maxSlots is the most slots a Map can have. Index noSlot stays unused, so
// that a vacant slot can hold it.
const maxSlots = math.MaxUint32

// noSlot is the index field of a vacant slot at the end of the free list, and
// of a retired slot.
const noSlot = math.MaxUint32

func newHandle(index, gen uint32) Handle {
	return Handle(uint64(gen)<<indexBits | uint64(index))
}

// Index returns the index of the slot that h refers to.
func (h Handle) Index() uint32 {
	return uint32(h & math.MaxUint32)
}

// Generation returns the generation that h carries. It is odd for every
// Handle that [Map.Insert] returns.
func (h Handle) Generation() uint32 {
	return uint32(h >> indexBits)
}

// A Map stores values of type T in a single slice of slots and refers to them
// by [Handle]. Removing a value frees its slot for a later Insert, and a
// handle to the removed value never matches again.
//
// The zero Map is empty and ready to use. A Map isn't safe for concurrent
// use: Get, Len, and All can run at the same time as each other, but not at
// the same time as a call that changes the Map. Don't copy a Map after its
// first use. The copy shares the original's slots, so a change to one can
// corrupt the other: its handles can stop matching their values, and Insert
// can panic.
type Map[T any] struct {
	noCopy noCopy

	slots []slot[T]

	// free is the index plus one of the first vacant slot, or 0 if there is
	// none. noSlot + 1 wraps to 0, so a vacant slot's index field converts
	// to free by adding one, and back by subtracting one.
	free uint32

	count int
}

// A slot's index and gen fields make up the Handle of the value it holds, so
// lookup compares a handle with both at once. Keeping index first lets
// little-endian 64-bit platforms load both in one instruction.
type slot[T any] struct {
	// index is the slot's own index while it holds a value. While the slot
	// is vacant, index is the next vacant slot's index, or noSlot at the end
	// of the free list or once the slot is retired. Either way it differs
	// from the slot's own index, so no handle can match a vacant slot.
	index uint32

	// gen is odd while the slot holds a value and even while it's vacant.
	// Insert and Remove each add one, so every value the slot holds gets a
	// different odd generation. After 2^31 values, Remove wraps gen to 0 and
	// retires the slot: it stays vacant and off the free list, so no handle
	// can match it again.
	gen uint32

	value T
}

// Insert adds value to m and returns a handle to it. Insert reuses the most
// recently vacated slot if there is one, and appends a slot otherwise. An
// append can move m's values to new storage; see [Map.Get].
//
// Insert panics if m has no vacant slot and already has 2^32-1 slots,
// counting retired ones.
func (m *Map[T]) Insert(value T) Handle {
	if m.free == 0 {
		if uint64(len(m.slots)) == maxSlots {
			panic("slotmap: Map is full")
		}

		index := uint32(len(m.slots)) //nolint:gosec // len(m.slots) < maxSlots
		m.slots = append(m.slots, slot[T]{index: index, gen: 1, value: value})
		m.count++

		return newHandle(index, 1)
	}

	index := m.free - 1
	reused := &m.slots[index]
	m.free = reused.index + 1

	// Writing index and gen from one value lets the compiler merge them into
	// a single 8-byte store. A Get or Remove of the handle right after this
	// Insert loads both fields at once, and the CPU can serve that load from
	// one pending store but not from two separate 4-byte ones.
	handle := newHandle(index, reused.gen+1)
	reused.index, reused.gen = handle.Index(), handle.Generation()
	reused.value = value
	m.count++

	return handle
}

// Get returns a pointer to the value that h refers to, or nil if h doesn't
// refer to a value in m.
//
// The pointer stays valid until the value is removed or m moves its values
// to new storage, which only [Map.Insert] and [Map.Grow] do. After Remove, a
// later Insert can reuse the slot, and writes through the old pointer then
// change the new value. After a move, writes go to the old storage, which
// the pointer keeps alive, and are lost. To keep pointers valid across
// Inserts, call Grow before taking them.
func (m *Map[T]) Get(h Handle) *T {
	s := m.lookup(h)
	if s == nil {
		return nil
	}

	return &s.value
}

// Remove removes the value that h refers to, and reports whether there was
// one. Remove zeroes the value's slot, so m no longer keeps alive what the
// value pointed to.
func (m *Map[T]) Remove(h Handle) bool {
	s := m.lookup(h)
	if s != nil {
		m.vacate(h.Index(), s)
	}

	return s != nil
}

// Clear removes all values from m, as Remove does, and keeps m's storage.
func (m *Map[T]) Clear() {
	// Vacating from the end puts the lowest of these slots at the head of
	// the free list, so later Inserts refill them from the start.
	for i := len(m.slots) - 1; i >= 0; i-- {
		if s := &m.slots[i]; s.gen&1 != 0 {
			m.vacate(uint32(i), s) //nolint:gosec // i < len(m.slots) <= maxSlots
		}
	}
}

// Len returns the number of values in m.
func (m *Map[T]) Len() int {
	return m.count
}

// Grow makes room for n more values, so that the next n calls to
// [Map.Insert] don't move m's values to new storage. Grow itself can move
// them. If n is negative, Grow panics.
func (m *Map[T]) Grow(n int) {
	m.slots = slices.Grow(m.slots, n)
}

// All returns an iterator over the handles and values in m, in index order.
// The pointers it yields stay valid as long as those that [Map.Get] returns.
//
// The loop body can call any method of m. Values that it removes before the
// iterator reaches them aren't yielded, and values that it inserts may or
// may not be.
func (m *Map[T]) All() iter.Seq2[Handle, *T] {
	return func(yield func(Handle, *T) bool) {
		// Stop at the current length so that Inserts in the loop body can't
		// extend the loop, and index m.slots afresh each time because those
		// Inserts can move it.
		n := len(m.slots)
		for i := range n {
			s := &m.slots[i]
			if s.gen&1 != 0 && !yield(newHandle(uint32(i), s.gen), &s.value) {
				return
			}
		}
	}
}

// lookup returns the slot that handle refers to, or nil if handle is out of
// range or doesn't match the value in the slot.
func (m *Map[T]) lookup(handle Handle) *slot[T] {
	index := handle.Index()
	if uint(index) >= uint(len(m.slots)) {
		return nil
	}

	s := &m.slots[index]
	if newHandle(s.index, s.gen) != handle {
		return nil
	}

	return s
}

// vacate removes the value in vacated, the slot at index, and puts the slot
// on the free list unless its generations ran out.
func (m *Map[T]) vacate(index uint32, vacated *slot[T]) {
	var zero T

	vacated.value = zero
	vacated.gen++
	m.count--

	if vacated.gen == 0 {
		vacated.index = noSlot

		return
	}

	vacated.index = m.free - 1
	m.free = index + 1
}

// noCopy makes go vet's copylocks check report copies of a Map, as in package
// sync. Map must not embed it, or Map would gain its Lock and Unlock methods.
type noCopy struct{}

func (*noCopy) Lock()   {}
func (*noCopy) Unlock() {}
