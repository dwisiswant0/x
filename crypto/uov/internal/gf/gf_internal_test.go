package gf

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"testing"
)

// refMul multiplies two elements of the field of the given size bit by bit,
// reducing by x^4 + x + 1 or x^8 + x^4 + x^3 + x + 1.
//
//nolint:varnamelen // test code uses short names and literals
func refMul(a, b byte, bits uint) byte {
	top := byte(1) << (bits - 1)
	elemMask := top<<1 - 1

	low := byte(0x1b) // the modulus without x^8
	if bits == bits16 {
		low = 0x03 // the modulus without x^4
	}

	var product byte

	for range bits {
		if b&1 == 1 {
			product ^= a
		}

		b >>= 1
		carry := a & top
		a = a << 1 & elemMask

		if carry != 0 {
			a ^= low
		}
	}

	return product
}

// refMulAdd computes C += A·B element by element, with A[r][k] the element
// first + r*stride + k of elems.
//
//nolint:varnamelen // test code uses short names and literals
func refMulAdd(bits int, elems []byte, first, stride int, b, c []byte, rowLen int) {
	n := rowLen * byteBits / bits
	bRow, cRow := make([]byte, n), make([]byte, n)

	for r := range len(c) / rowLen {
		Unpack(bits, cRow, c[r*rowLen:(r+1)*rowLen])

		for k := range len(b) / rowLen {
			Unpack(bits, bRow, b[k*rowLen:(k+1)*rowLen])

			for i := range n {
				cRow[i] ^= refMul(elems[first+r*stride+k], bRow[i], uint(bits))
			}
		}

		Pack(bits, c[r*rowLen:(r+1)*rowLen], cRow)
	}
}

// newRand returns a generator of repeatable test inputs.
func newRand(seed byte) *rand.ChaCha8 {
	return rand.NewChaCha8([32]byte{seed})
}

// randomBytes returns n random bytes.
func randomBytes(rng *rand.ChaCha8, n int) []byte {
	b := make([]byte, n)
	_, _ = rng.Read(b)

	return b
}

// randomElems returns n random elements of the field of the given size.
func randomElems(rng *rand.ChaCha8, n int, bits uint) []byte {
	e := randomBytes(rng, n)
	for i := range e {
		e[i] &= byte(1)<<bits - 1
	}

	return e
}

// lanesOf returns a word with e in every element of the given size.
func lanesOf(e byte, bits uint) uint64 {
	var w uint64
	for lane := uint(0); lane < wordBits; lane += bits {
		w |= uint64(e) << lane
	}

	return w
}

func TestMultiply(t *testing.T) {
	t.Parallel()

	for _, bits := range []uint{bits16, bits256} {
		for a := range 1 << bits {
			for b := range 1 << bits {
				ea, eb := byte(a), byte(b)
				x, y := lanesOf(ea, bits), lanesOf(eb, bits)
				want := lanesOf(refMul(ea, eb, bits), bits)

				if got := multiply(x, y, bits); got != want {
					t.Fatalf("GF(2^%d): multiply(%#x, %#x) = %#x, want %#x", bits, x, y, got, want)
				}
			}
		}
	}
}

func TestInverseTables(t *testing.T) {
	t.Parallel()

	for bits, table := range map[uint][]uint64{bits16: inverses16, bits256: inverses256} {
		if len(table) != 1<<bits/wordLen {
			t.Errorf("GF(2^%d): %d words, want %d", bits, len(table), 1<<bits/wordLen)

			continue
		}

		inverses := make([]byte, len(table)*wordLen)
		for i, w := range table {
			binary.LittleEndian.PutUint64(inverses[i*wordLen:], w)
		}

		if inverses[0] != 0 {
			t.Errorf("GF(2^%d): the inverse of 0 is %#x, want 0", bits, inverses[0])
		}

		for a := 1; a < 1<<bits; a++ {
			e := byte(a)
			if p := refMul(e, inverses[a], bits); p != 1 {
				t.Errorf("GF(2^%d): %#x·%#x = %#x, want 1", bits, e, inverses[a], p)
			}
		}
	}
}

// TestInverse checks the Inverse of every field of every tier for every
// element, against the inverse that refMul finds by search: the element in
// every byte has to give its inverse in every element of the word.
func TestInverse(t *testing.T) {
	t.Parallel()

	for _, bits := range []int{bits16, bits256} {
		for name, field := range testFields(bits) {
			for elem := range 1 << bits {
				var inverse byte

				for x := 1; x < 1<<bits; x++ {
					if refMul(byte(elem), byte(x), uint(bits)) == 1 {
						inverse = byte(x)
					}
				}

				want := uint64(ones) * uint64(inverse)
				if bits == bits16 {
					want *= 0x11 // both nibbles of every byte
				}

				if got := field.Inverse(ones * uint64(elem)); got != want {
					t.Errorf("%s GF(2^%d): Inverse of %#x = %#016x, want %#016x", name, bits, elem, got, want)
				}
			}
		}
	}
}

func TestPackUnpack(t *testing.T) {
	t.Parallel()

	packed := []byte{0x21, 0x43}
	elems := make([]byte, 4)
	Unpack(bits16, elems, packed)

	if want := []byte{1, 2, 3, 4}; !bytes.Equal(elems, want) {
		t.Errorf("Unpack(4, %x) = %x, want %x", packed, elems, want)
	}

	back := make([]byte, 2)
	Pack(bits16, back, elems)

	if !bytes.Equal(back, packed) {
		t.Errorf("Pack(4, %x) = %x, want %x", elems, back, packed)
	}
}

// testFields returns the fields of every tier of this build that this CPU
// runs, with the tier's name.
func testFields(bits int) map[string]*Field {
	fields := map[string]*Field{}

	for _, tier := range Tiers() {
		if tier.Usable() {
			fields[tier.Name] = tier.Field(bits)
		}
	}

	return fields
}

// TestMulAdd checks every kernel against refMulAdd, with rust-uov's
// all_backends_agree shapes: 11 rows of C, a stride of 9 and a first element
// of 2, 0, 1, 6 or 7 rows of B, and every row length from 32 to 299 bytes.
//
//nolint:varnamelen // test code uses short names and literals
func TestMulAdd(t *testing.T) {
	t.Parallel()

	const rows, stride, first = 11, 9, 2

	rng := newRand(1)

	for _, bits := range []int{bits16, bits256} {
		for name, f := range testFields(bits) {
			for rowLen := 32; rowLen < 300; rowLen++ {
				for _, inner := range []int{0, 1, 6, 7} {
					elems := randomElems(rng, first+rows*stride, uint(bits))
					b := randomBytes(rng, inner*rowLen)
					c := randomBytes(rng, rows*rowLen)

					want := bytes.Clone(c)
					refMulAdd(bits, elems, first, stride, b, want, rowLen)

					n := roundUp(len(elems), f.Batch)
					padded := append(bytes.Clone(elems), make([]byte, n-len(elems))...)
					prepared := make([]byte, n*f.MultiplierLen)
					f.Prepare(padded, prepared)

					Multipliers{f: f, bytes: prepared}.MulAdd(first, stride, b, c, rowLen)

					if !bytes.Equal(c, want) {
						t.Fatalf("%s GF(2^%d): %d×%d rows of %d bytes: wrong product", name, bits, rows, inner, rowLen)
					}
				}
			}
		}
	}
}

// solvesTo reports whether the columns of system, which holds unknowns
// columns and then the right-hand side, times the packed x add up to the
// right-hand side.
func solvesTo(bits, unknowns, rowLen int, system, x []byte) bool {
	elems := make([]byte, unknowns)
	Unpack(bits, elems, x)

	rhs := bytes.Clone(system[unknowns*rowLen:])
	refMulAdd(bits, elems, 0, 0, system[:unknowns*rowLen], rhs, rowLen)

	return bytes.Equal(rhs, make([]byte, rowLen))
}

// testSystem returns the random system of round, of unknowns columns and the
// right-hand side, and whether it is singular. Every eighth system repeats a
// column, and every other one has three zeros at the start of its first row.
func testSystem(rng *rand.ChaCha8, round, unknowns, rowLen int) ([]byte, bool) {
	system := randomBytes(rng, (unknowns+1)*rowLen)

	singular := round%8 == 7
	if singular {
		copy(system[5*rowLen:], system[:rowLen])
	}

	if round%2 == 0 {
		for i := range 3 {
			system[i*rowLen] = 0 // the pivot of the first row is in the fourth column
		}
	}

	return system, singular
}

// TestSolve ports rust-uov's solves_systems: random systems, some made
// singular by repeating a column and some whose first row starts with three
// zeros, must solve exactly when they're not singular, and the solutions must
// satisfy them.
//
//nolint:varnamelen // test code uses short names and literals
func TestSolve(t *testing.T) {
	t.Parallel()

	rng := newRand(2)

	for _, c := range []struct{ bits, rowLen int }{{4, 32}, {4, 33}, {8, 32}, {8, 45}, {8, 72}, {8, 96}} {
		for name, f := range testFields(c.bits) {
			unknowns := c.rowLen * byteBits / c.bits
			s := NewSolver(f, unknowns, c.rowLen)
			solved := 0

			for round := range 64 {
				system, singular := testSystem(rng, round, unknowns, c.rowLen)

				l, x := bytes.Clone(system), make([]byte, c.rowLen)
				if !s.Solve(l, x) {
					continue
				}

				if singular || !solvesTo(c.bits, unknowns, c.rowLen, system, x) {
					t.Fatalf("%s GF(2^%d), rows of %d: wrong solution (singular: %v)", name, c.bits, c.rowLen, singular)
				}

				solved++
			}

			if solved <= 20 {
				t.Errorf("%s GF(2^%d), rows of %d: solved %d of 64 systems, want more than 20", name, c.bits, c.rowLen, solved)
			}
		}
	}
}
