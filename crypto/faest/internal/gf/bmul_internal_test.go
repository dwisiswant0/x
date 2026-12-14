package gf

import (
	"strconv"
	"testing"
)

// bmul32Variants lists both ports of gf_bmul32. Both are built on every
// target, so the one that only ARMv5 and ARMv6 select is tested everywhere.
//
//nolint:gochecknoglobals // A fixed table shared by the tests.
var bmul32Variants = []struct {
	name string
	fn   func(x, y uint32) uint64
}{
	{"mul", bmul32Mul},
	{"shift", bmul32Shift},
	{"selected", bmul32},
}

func TestBmul32Known(t *testing.T) {
	t.Parallel()

	tests := []struct {
		x, y uint32
		want uint64
	}{
		{0, 0xffffffff, 0},
		{1, 0xdeadbeef, 0xdeadbeef},
		{0xdeadbeef, 1, 0xdeadbeef},
		{3, 3, 5},
		{0x80000000, 0x80000000, 1 << 62},
		// (x^32-1)^2 over GF(2) is the sum of x^(2i): every even bit.
		{0xffffffff, 0xffffffff, 0x5555555555555555},
	}

	for _, variant := range bmul32Variants {
		t.Run(variant.name, func(t *testing.T) {
			t.Parallel()

			for _, test := range tests {
				if got := variant.fn(test.x, test.y); got != test.want {
					t.Errorf("bmul32(%#x, %#x) = %#x, want %#x", test.x, test.y, got, test.want)
				}
			}
		})
	}
}

func TestBmul32VariantsAgree(t *testing.T) {
	t.Parallel()

	rng := newRNG(t)
	edges := []uint32{0, 1, 2, 0x80000000, 0x7fffffff, 0xffffffff, 0x11111111, 0x88888888, 0xaaaaaaaa}

	inputs := make([][2]uint32, 0, len(edges)*len(edges)+5000)

	for _, x := range edges {
		for _, y := range edges {
			inputs = append(inputs, [2]uint32{x, y})
		}
	}

	for range 5000 {
		var pair [2]uint32

		for i := range pair {
			pair[i] = uint32(rng.Uint64()) //nolint:gosec // Truncating random bits.
		}

		inputs = append(inputs, pair)
	}

	for _, in := range inputs {
		want := bmul32Shift(in[0], in[1])

		for _, variant := range bmul32Variants {
			if got := variant.fn(in[0], in[1]); got != want {
				t.Fatalf("%s(%#x, %#x) = %#x, shift variant gives %#x", variant.name, in[0], in[1], got, want)
			}
		}
	}
}

func TestClmul64Known(t *testing.T) {
	t.Parallel()

	tests := []struct {
		x, y, lo, hi uint64
	}{
		{0, ^uint64(0), 0, 0},
		{1, 0x0123456789abcdef, 0x0123456789abcdef, 0},
		{1 << 63, 1 << 63, 0, 1 << 62},
		{^uint64(0), ^uint64(0), 0x5555555555555555, 0x5555555555555555},
	}

	for i, test := range tests {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			t.Parallel()

			if lo, hi := clmul64(test.x, test.y); lo != test.lo || hi != test.hi {
				t.Errorf("clmul64(%#x, %#x) = (%#x, %#x), want (%#x, %#x)", test.x, test.y, lo, hi, test.lo, test.hi)
			}
		})
	}
}
