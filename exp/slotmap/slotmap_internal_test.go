package slotmap

import (
	"math"
	"runtime"
	"slices"
	"testing"
	"weak"
)

func TestHandle(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		index, gen uint32
		want       uint64
	}{
		{0, 0, 0},
		{7, 3, 3<<32 | 7},
		{math.MaxUint32, 0, math.MaxUint32},
		{0, math.MaxUint32, math.MaxUint32 << 32},
		{math.MaxUint32, math.MaxUint32, math.MaxUint64},
	} {
		handle := newHandle(test.index, test.gen)
		if uint64(handle) != test.want {
			t.Errorf("newHandle(%d, %d) = %#x, want %#x", test.index, test.gen, uint64(handle), test.want)
		}

		if handle.Index() != test.index || handle.Generation() != test.gen {
			t.Errorf("Index, Generation of %#x = %d, %d, want %d, %d",
				uint64(handle), handle.Index(), handle.Generation(), test.index, test.gen)
		}
	}
}

func TestZeroMap(t *testing.T) {
	t.Parallel()

	var smap Map[int]

	if smap.Len() != 0 {
		t.Fatalf("Len() = %d, want 0", smap.Len())
	}

	if smap.Get(0) != nil || smap.Remove(0) {
		t.Fatal("the zero Handle matched a value in an empty Map")
	}

	for handle := range smap.All() {
		t.Fatalf("All yielded %#x from an empty Map", uint64(handle))
	}

	smap.Clear()
}

func TestInsertGetRemove(t *testing.T) {
	t.Parallel()

	var smap Map[string]

	alice, bob := smap.Insert("alice"), smap.Insert("bob")
	if alice == 0 || bob == 0 || alice == bob {
		t.Fatalf("Insert returned handles %#x and %#x", uint64(alice), uint64(bob))
	}

	wantValue(t, &smap, alice, "alice")
	wantValue(t, &smap, bob, "bob")

	// alice is in slot 0, the zero Handle's index.
	if smap.Get(0) != nil || smap.Remove(0) {
		t.Fatal("the zero Handle matched the value in slot 0")
	}

	*smap.Get(alice) = "alicia"
	wantValue(t, &smap, alice, "alicia")

	if !smap.Remove(alice) {
		t.Fatal("Remove(alice) = false, want true")
	}

	if smap.Get(alice) != nil {
		t.Fatal("Get(alice) after Remove(alice) isn't nil")
	}

	if smap.Remove(alice) {
		t.Fatal("second Remove(alice) = true, want false")
	}

	wantValue(t, &smap, bob, "bob")

	if smap.Len() != 1 {
		t.Fatalf("Len() = %d, want 1", smap.Len())
	}
}

func TestReuse(t *testing.T) {
	t.Parallel()

	var smap Map[int]

	old := smap.Insert(1)
	smap.Remove(old)

	handle := smap.Insert(2)
	if handle.Index() != old.Index() || handle.Generation() != old.Generation()+2 {
		t.Fatalf("Insert after Remove returned %#x, want slot %d at generation %d",
			uint64(handle), old.Index(), old.Generation()+2)
	}

	if smap.Get(old) != nil || smap.Remove(old) {
		t.Fatal("a stale handle matched the slot's new value")
	}

	wantValue(t, &smap, handle, 2)

	// The most recently vacated slot is reused first.
	first, second := smap.Insert(3), smap.Insert(4)
	smap.Remove(first)
	smap.Remove(second)

	if got := smap.Insert(5); got.Index() != second.Index() {
		t.Fatalf("Insert reused slot %d, want %d", got.Index(), second.Index())
	}
}

//nolint:paralleltest // testing.AllocsPerRun panics while parallel tests run
func TestReuseDoesNotAllocate(t *testing.T) {
	var smap Map[int]

	smap.Remove(smap.Insert(1))

	if allocs := testing.AllocsPerRun(100, func() { smap.Remove(smap.Insert(2)) }); allocs != 0 {
		t.Fatalf("Insert into a vacant slot and Remove allocated %v times, want 0", allocs)
	}
}

func TestInvalidHandles(t *testing.T) {
	t.Parallel()

	var smap Map[int]

	removed := smap.Insert(1)
	live := smap.Insert(2)
	linked := smap.Insert(3)
	smap.Remove(removed)
	smap.Remove(linked) // the free list is now slot 2, then slot 0

	vacant := smap.slots[linked.Index()]

	for _, test := range []struct {
		name   string
		handle Handle
	}{
		{"zero", 0},
		{"removed", removed},
		// A vacant slot's index field isn't its own index, so no handle
		// matches it, even with the slot's generation.
		{"vacant slot's generation", newHandle(removed.Index(), removed.Generation()+1)},
		{"linked vacant slot's generation", newHandle(linked.Index(), linked.Generation()+1)},
		{"vacant slot's fields", newHandle(vacant.index, vacant.gen)},
		{"later generation", newHandle(live.Index(), live.Generation()+2)},
		{"index out of range", newHandle(3, 1)},
		{"largest index", newHandle(math.MaxUint32, 1)},
		{"largest generation", newHandle(live.Index(), math.MaxUint32)},
	} {
		if smap.Get(test.handle) != nil {
			t.Errorf("Get(%s handle) isn't nil", test.name)
		}

		if smap.Remove(test.handle) {
			t.Errorf("Remove(%s handle) = true", test.name)
		}
	}

	// Rejected Removes must leave the count and the free list alone.
	if smap.Len() != 1 {
		t.Fatalf("Len() = %d, want 1", smap.Len())
	}

	for _, want := range []uint32{linked.Index(), removed.Index(), 3} {
		if handle := smap.Insert(4); handle.Index() != want {
			t.Fatalf("Insert used slot %d, want slot %d", handle.Index(), want)
		}
	}
}

func TestRemoveRetiresSlot(t *testing.T) {
	t.Parallel()

	var smap Map[int]

	last := insertLast(&smap, 1)
	wantValue(t, &smap, last, 1)

	if !smap.Remove(last) {
		t.Fatal("Remove(last) = false, want true")
	}

	wantRetired(t, &smap, last.Index())

	// The zero Handle has the retired slot's position (0) and generation (0),
	// but must not match it.
	if smap.Get(0) != nil || smap.Remove(0) {
		t.Fatal("the zero Handle matched the retired slot")
	}

	handle := smap.Insert(2)
	if handle.Index() != 1 {
		t.Fatalf("Insert used slot %d, want new slot 1", handle.Index())
	}

	smap.Remove(handle)
	smap.Clear()

	if handle := smap.Insert(3); handle.Index() != 1 {
		t.Fatalf("Insert after Clear used slot %d, want slot 1", handle.Index())
	}
}

func TestClearRetiresSlot(t *testing.T) {
	t.Parallel()

	var smap Map[int]

	smap.Insert(1)
	last := insertLast(&smap, 2)
	smap.Clear()

	wantRetired(t, &smap, last.Index())

	if smap.Len() != 0 {
		t.Fatalf("Len() = %d, want 0", smap.Len())
	}

	if handle := smap.Insert(3); handle.Index() != 0 {
		t.Fatalf("Insert after Clear used slot %d, want slot 0", handle.Index())
	}
}

func TestClear(t *testing.T) {
	t.Parallel()

	var smap Map[int]

	handles := make([]Handle, 5)
	for i := range handles {
		handles[i] = smap.Insert(i)
	}

	smap.Remove(handles[2])
	smap.Clear()

	if smap.Len() != 0 {
		t.Fatalf("Len() = %d, want 0", smap.Len())
	}

	if handle := smap.Insert(10); handle.Index() != 0 {
		t.Fatalf("first Insert after Clear used slot %d, want 0", handle.Index())
	}

	for i := range 4 {
		smap.Insert(11 + i)
	}

	if len(smap.slots) != 5 {
		t.Fatalf("Map has %d slots, want 5: Clear didn't keep them for reuse", len(smap.slots))
	}

	for i, handle := range handles {
		if smap.Get(handle) != nil {
			t.Errorf("handle %d from before Clear matched a value", i)
		}
	}
}

func TestRemoveReleasesValue(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name   string
		remove func(*Map[*[1024]byte], Handle)
	}{
		{"Remove", func(smap *Map[*[1024]byte], handle Handle) { smap.Remove(handle) }},
		{"Clear", func(smap *Map[*[1024]byte], _ Handle) { smap.Clear() }},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			var smap Map[*[1024]byte]

			value := new([1024]byte)
			ref := weak.Make(value)
			test.remove(&smap, smap.Insert(value))
			runtime.GC()

			if ref.Value() != nil {
				t.Fatal("the value is still reachable after it was removed")
			}

			runtime.KeepAlive(&smap)
		})
	}
}

func TestAll(t *testing.T) {
	t.Parallel()

	var smap Map[int]

	handles := make([]Handle, 6)
	for i := range handles {
		handles[i] = smap.Insert(i)
	}

	smap.Remove(handles[1])
	smap.Remove(handles[4])

	var got []Handle

	for handle, value := range smap.All() {
		if *value != int(handle.Index()) {
			t.Fatalf("All yielded %d for slot %d", *value, handle.Index())
		}

		got = append(got, handle)
	}

	want := []Handle{handles[0], handles[2], handles[3], handles[5]}
	if !slices.Equal(got, want) {
		t.Fatalf("All yielded %#x, want %#x", got, want)
	}

	visited := 0
	for range smap.All() {
		visited++
		if visited == 2 {
			break
		}
	}

	if visited != 2 {
		t.Fatalf("loop over All ran %d times, want 2", visited)
	}
}

//nolint:paralleltest // testing.AllocsPerRun panics while parallel tests run
func TestAllDoesNotAllocate(t *testing.T) {
	var smap Map[int]

	smap.Insert(1)

	allocs := testing.AllocsPerRun(100, func() {
		for _, value := range smap.All() {
			*value++
		}
	})
	if allocs != 0 {
		t.Fatalf("a range loop over All allocated %v times, want 0", allocs)
	}
}

func TestAllWhileReplacing(t *testing.T) {
	t.Parallel()

	var smap Map[int]

	for i := range 4 {
		smap.Insert(i)
	}

	// Each Insert in the loop either reuses the slot just vacated or appends
	// one, so the loop must still visit each original value exactly once.
	var visited []int

	for handle, value := range smap.All() {
		old := *value
		visited = append(visited, old)

		smap.Remove(handle)
		smap.Insert(old + 10)
		smap.Insert(old + 20)
	}

	if want := []int{0, 1, 2, 3}; !slices.Equal(visited, want) {
		t.Fatalf("loop over All visited %v, want %v", visited, want)
	}

	if smap.Len() != 8 {
		t.Fatalf("Len() = %d, want 8", smap.Len())
	}
}

func TestAllWhileRemovingAhead(t *testing.T) {
	t.Parallel()

	var smap Map[int]

	handles := make([]Handle, 4)
	for i := range handles {
		handles[i] = smap.Insert(i)
	}

	// The loop body removes the last value before the iterator reaches it.
	var visited []int

	for _, value := range smap.All() {
		visited = append(visited, *value)

		if len(visited) == 1 {
			smap.Remove(handles[len(handles)-1])
		}
	}

	if want := []int{0, 1, 2}; !slices.Equal(visited, want) {
		t.Fatalf("loop over All visited %v, want %v", visited, want)
	}
}

func TestAllWhileClearing(t *testing.T) {
	t.Parallel()

	var smap Map[int]

	for i := range 4 {
		smap.Insert(i)
	}

	// After a Clear in the loop body, there is nothing left to visit.
	var visited []int

	for _, value := range smap.All() {
		visited = append(visited, *value)

		smap.Clear()
	}

	if want := []int{0}; !slices.Equal(visited, want) {
		t.Fatalf("loop over All visited %v, want %v", visited, want)
	}
}

func TestGrow(t *testing.T) {
	t.Parallel()

	var smap Map[int]

	first := smap.Insert(0)
	smap.Grow(100)
	value := smap.Get(first)

	for i := range 100 {
		smap.Insert(i)
	}

	if smap.Get(first) != value {
		t.Fatal("Insert moved the values after Grow made room")
	}

	defer func() {
		if recover() == nil {
			t.Fatal("Grow(-1) didn't panic")
		}
	}()

	smap.Grow(-1)
}

func TestZeroSizeValues(t *testing.T) {
	t.Parallel()

	var smap Map[struct{}]

	first, second := smap.Insert(struct{}{}), smap.Insert(struct{}{})
	if first == second || smap.Get(first) == nil || smap.Get(second) == nil {
		t.Fatalf("Insert returned handles %#x and %#x", uint64(first), uint64(second))
	}

	smap.Remove(first)

	if smap.Get(first) != nil || smap.Remove(first) {
		t.Fatal("a removed handle still matched")
	}

	if reused := smap.Insert(struct{}{}); reused.Index() != first.Index() || reused == first {
		t.Fatalf("Insert returned %#x, want slot %d under a new handle", uint64(reused), first.Index())
	}

	if smap.Len() != 2 {
		t.Fatalf("Len() = %d, want 2", smap.Len())
	}
}

func TestHandleFromAnotherMap(t *testing.T) {
	t.Parallel()

	var users, orders Map[string]

	user := users.Insert("alice")
	order := orders.Insert("order 1")

	// Every Map's first Insert returns the same handle, so a handle can't
	// tell which Map it came from.
	if user != order {
		t.Fatalf("first handles %#x and %#x differ", uint64(user), uint64(order))
	}

	wantValue(t, &orders, user, "order 1")

	if !orders.Remove(user) || orders.Len() != 0 {
		t.Fatal("Remove with another Map's handle didn't remove the matching value")
	}

	wantValue(t, &users, user, "alice")
}

// insertLast inserts value into a new slot of smap at the slot's last
// generation, as if the slot had already held 2^31-1 values.
func insertLast(smap *Map[int], value int) Handle {
	index := smap.Insert(value).Index()
	smap.slots[index].gen = math.MaxUint32

	return newHandle(index, math.MaxUint32)
}

func wantRetired(t *testing.T, smap *Map[int], index uint32) {
	t.Helper()

	if retired := smap.slots[index]; retired.gen != 0 || retired.index != noSlot {
		t.Fatalf("slot %d has generation %d and index %#x, want 0 and noSlot",
			index, retired.gen, retired.index)
	}

	steps := 0

	for next := smap.free; next != 0; next = smap.slots[next-1].index + 1 {
		if next-1 == index {
			t.Fatalf("retired slot %d is on the free list", index)
		}

		steps++
		if steps > len(smap.slots) {
			t.Fatal("the free list has a cycle")
		}
	}
}

func wantValue[T comparable](t *testing.T, smap *Map[T], handle Handle, want T) {
	t.Helper()

	got := smap.Get(handle)
	if got == nil {
		t.Fatalf("Get(%#x) = nil, want %v", uint64(handle), want)
	}

	if *got != want {
		t.Fatalf("Get(%#x) = %v, want %v", uint64(handle), *got, want)
	}
}
