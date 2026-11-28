package slotmap

import (
	"math"
	"testing"
)

// The operations that FuzzMap decodes from its input. The byte after
// opRemove or opGet picks a handle that Insert returned, the two after
// opForge give a handle's index and generation, the byte after opAge picks a
// slot, the byte after opGrow is Grow's argument, and the byte after
// opRemoveDuring picks which values to remove.
const (
	opInsert byte = iota
	opRemove
	opGet
	opForge
	opClear
	opAge
	opAll
	opGrow
	opRemoveDuring
	numOps
)

// FuzzMap runs a sequence of operations on a Map and on a model of it. It
// checks every lookup and removal against the model, Len after each
// operation, and the Map's whole contents on opAll and at the end. It also
// checks that no handle repeats.
func FuzzMap(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{opInsert, opInsert, opRemove, 1, opInsert, opGet, 0, opGet, 2, opAll})
	f.Add([]byte{opInsert, opRemove, 0, opAge, 0, opInsert, opRemove, 0, opInsert, opForge, 0, 0, opAll})
	f.Add([]byte{opInsert, opInsert, opClear, opInsert, opGet, 1, opForge, 1, 1, opForge, 0, 2, opAll})
	f.Add([]byte{opInsert, opInsert, opInsert, opGrow, 8, opRemoveDuring, 1, opInsert, opForge, 1, 255, opAll})

	f.Fuzz(func(t *testing.T, ops []byte) {
		state := fuzzState{
			smap:   Map[int]{noCopy: noCopy{}, slots: nil, free: 0, count: 0},
			live:   make(map[Handle]int),
			seen:   make(map[Handle]bool),
			issued: nil,
		}

		input := opReader(ops)
		for len(input) > 0 {
			state.apply(t, &input)

			if got, want := state.smap.Len(), len(state.live); got != want {
				t.Fatalf("Len() = %d, want %d", got, want)
			}

			state.checkSlots(t)
		}

		state.checkAll(t)
	})
}

// fuzzState holds the Map that FuzzMap tests and the model it checks the Map
// against.
type fuzzState struct {
	smap   Map[int]
	live   map[Handle]int  // the values in smap, by handle
	seen   map[Handle]bool // every handle that Insert returned
	issued []Handle        // the same handles, in order
}

func (s *fuzzState) apply(t *testing.T, input *opReader) {
	t.Helper()

	switch input.next() % numOps {
	case opInsert:
		s.insert(t)
	case opRemove:
		s.remove(t, s.pick(input.next()))
	case opGet:
		s.checkGet(t, s.pick(input.next()))
	case opForge:
		handle := newHandle(uint32(input.next()), forgedGen(input.next()))
		s.checkGet(t, handle)
		s.remove(t, handle)
	case opClear:
		s.smap.Clear()
		clear(s.live)
	case opAge:
		s.age(input.next())
	case opAll:
		s.checkAll(t)
	case opGrow:
		s.smap.Grow(int(input.next()))
	case opRemoveDuring:
		s.removeDuring(t, int(input.next()&1))
	}
}

// forgedGen spreads choice over the generations at both ends of the range,
// where new slots and aged ones are.
func forgedGen(choice byte) uint32 {
	const half = 128
	if choice < half {
		return uint32(choice)
	}

	return math.MaxUint32 - uint32(choice-half)
}

func (s *fuzzState) insert(t *testing.T) {
	t.Helper()

	value := len(s.issued)

	handle := s.smap.Insert(value)
	if handle == 0 || s.seen[handle] {
		t.Fatalf("Insert returned %#x, which isn't a new handle", uint64(handle))
	}

	s.seen[handle] = true
	s.live[handle] = value
	s.issued = append(s.issued, handle)
}

func (s *fuzzState) remove(t *testing.T, handle Handle) {
	t.Helper()

	_, want := s.live[handle]
	if got := s.smap.Remove(handle); got != want {
		t.Fatalf("Remove(%#x) = %t, want %t", uint64(handle), got, want)
	}

	delete(s.live, handle)
}

// removeDuring removes, inside a loop over All, the values whose parity is
// parity.
func (s *fuzzState) removeDuring(t *testing.T, parity int) {
	t.Helper()

	for handle, value := range s.smap.All() {
		if _, isLive := s.live[handle]; !isLive {
			t.Fatalf("All yielded %#x, which the Map doesn't hold", uint64(handle))
		}

		if *value&1 == parity {
			s.remove(t, handle)
		}
	}
}

// checkSlots checks the invariant that lookup relies on: a slot's index field
// holds the slot's own index exactly while the slot holds a value.
func (s *fuzzState) checkSlots(t *testing.T) {
	t.Helper()

	for i := range s.smap.slots {
		cell := &s.smap.slots[i]
		if holdsOwnIndex, occupied := uint(cell.index) == uint(i), cell.gen&1 != 0; holdsOwnIndex != occupied {
			t.Fatalf("slot %d has index %#x and generation %d", i, cell.index, cell.gen)
		}
	}
}

// age jumps a vacant slot to its last generation, because reaching it with
// Inserts and Removes would take 2^31 values.
func (s *fuzzState) age(b byte) {
	if len(s.smap.slots) == 0 {
		return
	}

	vacant := &s.smap.slots[int(b)%len(s.smap.slots)]
	if vacant.gen&1 == 0 && vacant.gen != 0 {
		vacant.gen = math.MaxUint32 - 1
	}
}

// pick returns one of the most recent handles that Insert returned, or the
// zero Handle if there are none.
func (s *fuzzState) pick(b byte) Handle {
	if len(s.issued) == 0 {
		return 0
	}

	return s.issued[len(s.issued)-1-int(b)%len(s.issued)]
}

func (s *fuzzState) checkGet(t *testing.T, handle Handle) {
	t.Helper()

	got := s.smap.Get(handle)
	want, isLive := s.live[handle]

	switch {
	case !isLive && got != nil:
		t.Fatalf("Get(%#x) = %d, want nil", uint64(handle), *got)
	case isLive && got == nil:
		t.Fatalf("Get(%#x) = nil, want %d", uint64(handle), want)
	case isLive && *got != want:
		t.Fatalf("Get(%#x) = %d, want %d", uint64(handle), *got, want)
	}
}

func (s *fuzzState) checkAll(t *testing.T) {
	t.Helper()

	yielded := 0
	last := -1

	for handle, got := range s.smap.All() {
		if want, isLive := s.live[handle]; !isLive || *got != want {
			t.Fatalf("All yielded %#x and %d, which the Map doesn't hold", uint64(handle), *got)
		}

		if int(handle.Index()) <= last {
			t.Fatalf("All yielded slot %d after slot %d", handle.Index(), last)
		}

		last = int(handle.Index())
		yielded++
	}

	if yielded != len(s.live) {
		t.Fatalf("All yielded %d values, want %d", yielded, len(s.live))
	}
}

// opReader yields FuzzMap's input one byte at a time, and zeros after its end.
type opReader []byte

func (r *opReader) next() byte {
	if len(*r) == 0 {
		return 0
	}

	b := (*r)[0]
	*r = (*r)[1:]

	return b
}
