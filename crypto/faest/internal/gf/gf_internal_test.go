package gf

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math/big"
	"math/rand/v2"
	"strconv"
	"testing"

	"go.dw1.io/x/crypto/faest/internal/faesttest" //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/params"    //nolint:depguard // depguard has no allowlist without a config
)

// fields lists the fields under test with the low terms of their polynomial,
// from src/faest/gf.h:58-74. They are written as exponents here, not as the
// masks gf_modulus returns, so the table is a second statement of the
// polynomials rather than a copy of modulus.
//
//nolint:gochecknoglobals // A fixed table shared by the tests.
var fields = []struct {
	bits int
	taps []uint
}{
	{128, []uint{7, 2, 1, 0}},
	{192, []uint{7, 2, 1, 0}},
	{256, []uint{10, 5, 2, 0}},
	{384, []uint{12, 3, 2, 0}},
	{576, []uint{13, 4, 3, 0}},
	{768, []uint{19, 17, 4, 0}},
}

// tapsOf returns the polynomial taps of GF(2^bits).
func tapsOf(tb testing.TB, bits int) []uint {
	tb.Helper()

	for _, f := range fields {
		if f.bits == bits {
			return f.taps
		}
	}

	tb.Fatalf("no field of %d bits", bits)

	return nil
}

// refInt decodes a little-endian byte string.
func refInt(data []byte) *big.Int {
	bigEndian := make([]byte, len(data))
	for i, v := range data {
		bigEndian[len(data)-1-i] = v
	}

	return new(big.Int).SetBytes(bigEndian)
}

// refBytes encodes val as size little-endian bytes.
func refBytes(val *big.Int, size int) []byte {
	out := make([]byte, size)
	bigEndian := val.Bytes()

	for i, v := range bigEndian {
		out[len(bigEndian)-1-i] = v
	}

	return out
}

// refMul is bit-serial shift-and-add multiplication in GF(2^bits), written
// without limbs, carry-less multiplies or tables. It is variable time.
func refMul(bits int, taps []uint, lhs, rhs *big.Int) *big.Int {
	res := new(big.Int)

	for bit := bits - 1; bit >= 0; bit-- {
		res.Lsh(res, 1)

		if res.Bit(bits) == 1 {
			res.SetBit(res, bits, 0)

			for _, tap := range taps {
				res.SetBit(res, int(tap), res.Bit(int(tap))^1)
			}
		}

		if rhs.Bit(bit) == 1 {
			res.Xor(res, lhs)
		}
	}

	return res
}

// newRNG returns a generator whose stream depends only on the test's name.
func newRNG(tb testing.TB) *rand.ChaCha8 {
	tb.Helper()

	return rand.NewChaCha8(sha256.Sum256([]byte(tb.Name())))
}

func randBytes(rng *rand.ChaCha8, size int) []byte {
	out := make([]byte, size)
	_, _ = rng.Read(out) // ChaCha8.Read never fails.

	return out
}

func randElem(rng *rand.ChaCha8, lambda int) Elem {
	return Load(lambda, randBytes(rng, lambda/8))
}

var lambdas = [...]int{128, 192, 256} //nolint:gochecknoglobals // Fixed list shared by the tests.

func TestMulGolden(t *testing.T) {
	t.Parallel()

	vectors := faesttest.Load(t, "../..").FieldMul
	if len(vectors) != 12 {
		t.Fatalf("got %d field_mul vectors, want 12", len(vectors))
	}

	for i, vec := range vectors {
		t.Run(fmt.Sprintf("%d/lambda%d", i, vec.Lambda), func(t *testing.T) {
			t.Parallel()

			got := make([]byte, vec.Lambda/8)
			Mul(vec.Lambda, Load(vec.Lambda, vec.A), Load(vec.Lambda, vec.B)).Put(vec.Lambda, got)

			if !bytes.Equal(got, vec.Out) {
				t.Errorf("Mul = %x, want %x", got, []byte(vec.Out))
			}
		})
	}
}

func TestMulReference(t *testing.T) {
	t.Parallel()

	for _, lambda := range lambdas {
		t.Run(fmt.Sprintf("lambda%d", lambda), func(t *testing.T) {
			t.Parallel()

			rng := newRNG(t)
			taps := tapsOf(t, lambda)
			lambdaBytes := lambda / 8

			ones := bytes.Repeat([]byte{0xff}, lambdaBytes)
			top := make([]byte, lambdaBytes)
			top[lambdaBytes-1] = 0x80
			low := make([]byte, lambdaBytes)
			low[0] = 1

			edges := [][]byte{make([]byte, lambdaBytes), low, top, ones}
			for _, a := range edges {
				for _, b := range edges {
					checkMul(t, lambda, taps, a, b)
				}
			}

			for range 200 {
				checkMul(t, lambda, taps, randBytes(rng, lambdaBytes), randBytes(rng, lambdaBytes))
			}
		})
	}
}

func checkMul(tb testing.TB, lambda int, taps []uint, lhs, rhs []byte) {
	tb.Helper()

	got := make([]byte, lambda/8)
	Mul(lambda, Load(lambda, lhs), Load(lambda, rhs)).Put(lambda, got)

	want := refBytes(refMul(lambda, taps, refInt(lhs), refInt(rhs)), lambda/8)
	if !bytes.Equal(got, want) {
		tb.Fatalf("Mul(%x, %x) = %x, want %x", lhs, rhs, got, want)
	}
}

func FuzzMul(f *testing.F) {
	f.Add(uint8(0), bytes.Repeat([]byte{0xff}, 32), bytes.Repeat([]byte{0xa5}, 32))
	f.Add(uint8(1), []byte{1}, []byte{1})
	f.Add(uint8(2), make([]byte, 32), bytes.Repeat([]byte{1}, 32))

	f.Fuzz(func(t *testing.T, sel uint8, lhs, rhs []byte) {
		lambda := lambdas[int(sel)%len(lambdas)]
		lambdaBytes := lambda / 8

		// The inputs are padded or cut to one element each.
		lhs = append(lhs, make([]byte, lambdaBytes)...)[:lambdaBytes]
		rhs = append(rhs, make([]byte, lambdaBytes)...)[:lambdaBytes]

		checkMul(t, lambda, tapsOf(t, lambda), lhs, rhs)
	})
}

// add is addition in GF(2^n), which is a limb-wise XOR.
func add(lhs, rhs Elem) Elem {
	return Elem{lhs[0] ^ rhs[0], lhs[1] ^ rhs[1], lhs[2] ^ rhs[2], lhs[3] ^ rhs[3]}
}

func TestMulProperties(t *testing.T) {
	t.Parallel()

	for _, lambda := range lambdas {
		t.Run(fmt.Sprintf("lambda%d", lambda), func(t *testing.T) {
			t.Parallel()

			rng := newRNG(t)
			one := Elem{1}

			for range 100 {
				first, second, third := randElem(rng, lambda), randElem(rng, lambda), randElem(rng, lambda)

				if got, want := Mul(lambda, first, second), Mul(lambda, second, first); got != want {
					t.Fatalf("not commutative: x*y = %x, y*x = %x", got, want)
				}

				left := Mul(lambda, Mul(lambda, first, second), third)
				if right := Mul(lambda, first, Mul(lambda, second, third)); left != right {
					t.Fatalf("not associative: (x*y)*z = %x, x*(y*z) = %x", left, right)
				}

				got := Mul(lambda, first, add(second, third))
				if want := add(Mul(lambda, first, second), Mul(lambda, first, third)); got != want {
					t.Fatalf("not distributive: x*(y+z) = %x, x*y+x*z = %x", got, want)
				}

				if got := Mul(lambda, first, one); got != first {
					t.Fatalf("x*1 = %x, want %x", got, first)
				}

				if got := Mul(lambda, first, Elem{}); got != (Elem{}) {
					t.Fatalf("x*0 = %x, want 0", got)
				}
			}
		})
	}
}

func TestMulIgnoresUnusedLimbs(t *testing.T) {
	t.Parallel()

	rng := newRNG(t)

	for _, lambda := range lambdas {
		lhs, rhs := randElem(rng, lambda), randElem(rng, lambda)
		want := Mul(lambda, lhs, rhs)

		for i := lambda / 64; i < len(lhs); i++ {
			lhs[i], rhs[i] = rng.Uint64(), rng.Uint64()
		}

		if got := Mul(lambda, lhs, rhs); got != want {
			t.Errorf("lambda %d: Mul with dirty unused limbs = %x, want %x", lambda, got, want)
		}

		for i := lambda / 64; i < len(want); i++ {
			if want[i] != 0 {
				t.Errorf("lambda %d: result limb %d = %#x, want 0", lambda, i, want[i])
			}
		}
	}
}

func TestSqrt(t *testing.T) {
	t.Parallel()

	for _, lambda := range lambdas {
		t.Run(fmt.Sprintf("lambda%d", lambda), func(t *testing.T) {
			t.Parallel()

			rng := newRNG(t)

			for _, elem := range []Elem{{}, {1}} {
				if got := Sqrt(lambda, elem); got != elem {
					t.Errorf("Sqrt(%x) = %x, want itself", elem, got)
				}
			}

			for range 10 {
				elem := randElem(rng, lambda)

				root := Sqrt(lambda, elem)
				if got := Mul(lambda, root, root); got != elem {
					t.Fatalf("Sqrt(%x)^2 = %x", elem, got)
				}

				if got := Sqrt(lambda, Mul(lambda, elem, elem)); got != elem {
					t.Fatalf("Sqrt(%x^2) = %x", elem, got)
				}
			}
		})
	}
}

// sqrtBySquaring is the definition of Sqrt that the packed form replaced:
// elem^(2^(lambda-1)), by lambda-1 squarings.
func sqrtBySquaring(lambda int, elem Elem) Elem {
	for range lambda - 1 {
		elem = Mul(lambda, elem, elem)
	}

	return elem
}

func TestSqrtMatchesSquarings(t *testing.T) {
	t.Parallel()

	for _, lambda := range lambdas {
		t.Run(fmt.Sprintf("lambda%d", lambda), func(t *testing.T) {
			t.Parallel()

			rng := newRNG(t)

			var ones Elem

			for i := range lambda {
				ones[i/64] |= 1 << (i % 64)
			}

			inputs := []Elem{
				{}, {1}, {2}, {3}, ones, {1 << 63}, {0, 1}, {0, 1 << 63},
				{0x5555555555555555, 0x5555555555555555, 0x5555555555555555, 0x5555555555555555},
				{0xaaaaaaaaaaaaaaaa, 0xaaaaaaaaaaaaaaaa, 0xaaaaaaaaaaaaaaaa, 0xaaaaaaaaaaaaaaaa},
				sqrtX(lambda),
			}

			// Every single coefficient, so each of the pack's bit moves is hit.
			for i := range lambda {
				var elem Elem

				elem[i/64] = 1 << (i % 64)
				inputs = append(inputs, elem)
			}

			for range 200 {
				inputs = append(inputs, randElem(rng, lambda))
			}

			for _, elem := range inputs {
				want := sqrtBySquaring(lambda, elem)
				if got := Sqrt(lambda, elem); got != want {
					t.Fatalf("Sqrt(%x) = %x, want %x", elem, got, want)
				}
			}

			// Limbs above lambda/64 are ignored, as in Mul.
			for range 20 {
				elem := randElem(rng, lambda)
				dirty := elem

				for i := lambda / 64; i < len(dirty); i++ {
					dirty[i] = rng.Uint64()
				}

				if got, want := Sqrt(lambda, dirty), Sqrt(lambda, elem); got != want {
					t.Fatalf("Sqrt with dirty unused limbs = %x, want %x", got, want)
				}
			}
		})
	}
}

// TestSqrtX pins the literals of sqrtX to the QS_SQRTZ row of libfaest's
// qs_constants.h, as decoded by package params, and to their meaning.
func TestSqrtX(t *testing.T) {
	t.Parallel()

	const sqrtzRow = 16 // QS_SQRTZ

	qsc := params.QSConstants()

	for _, lambda := range lambdas {
		t.Run(fmt.Sprintf("lambda%d", lambda), func(t *testing.T) {
			t.Parallel()

			if got, want := sqrtX(lambda), Elem(qsc.Const[lambda/64-2][sqrtzRow]); got != want {
				t.Errorf("sqrtX = %#x, want QS_SQRTZ %#x", got, want)
			}

			// The square of sqrt(x) is x, which is the element Elem{2}.
			if got := Mul(lambda, sqrtX(lambda), sqrtX(lambda)); got != (Elem{2}) {
				t.Errorf("sqrtX^2 = %#x, want x", got)
			}
		})
	}
}

func TestLoadPut(t *testing.T) {
	t.Parallel()

	for _, lambda := range lambdas {
		t.Run(fmt.Sprintf("lambda%d", lambda), func(t *testing.T) {
			t.Parallel()

			rng := newRNG(t)
			lambdaBytes := lambda / 8

			// Bytes past lambdaBytes must not reach the element.
			input := bytes.Repeat([]byte{0xff}, 40)
			copy(input, randBytes(rng, lambdaBytes))

			elem := Load(lambda, input)
			for i := lambda / 64; i < len(elem); i++ {
				if elem[i] != 0 {
					t.Errorf("limb %d = %#x, want 0", i, elem[i])
				}
			}

			// Put writes lambdaBytes bytes and leaves the rest of the buffer alone.
			out := bytes.Repeat([]byte{0xaa}, 40)
			elem.Put(lambda, out)

			if !bytes.Equal(out[:lambdaBytes], input[:lambdaBytes]) {
				t.Errorf("round trip = %x, want %x", out[:lambdaBytes], input[:lambdaBytes])
			}

			if !bytes.Equal(out[lambdaBytes:], bytes.Repeat([]byte{0xaa}, 40-lambdaBytes)) {
				t.Errorf("Put wrote past %d bytes: %x", lambdaBytes, out[lambdaBytes:])
			}
		})
	}
}

func TestLoadByteOrder(t *testing.T) {
	t.Parallel()

	b := make([]byte, 16)
	b[0], b[8] = 1, 2

	if got, want := Load(128, b), (Elem{1, 2}); got != want {
		t.Errorf("Load = %x, want %x", got, want)
	}
}

func TestUnsupportedLambda(t *testing.T) {
	t.Parallel()

	for _, lambda := range []int{0, 64, 127, 384} {
		t.Run(strconv.Itoa(lambda), func(t *testing.T) {
			t.Parallel()

			defer func() {
				if recover() == nil {
					t.Error("Mul did not panic")
				}
			}()

			Mul(lambda, Elem{}, Elem{})
		})
	}
}

func BenchmarkMul(b *testing.B) {
	for _, lambda := range lambdas {
		b.Run(fmt.Sprintf("lambda%d", lambda), func(b *testing.B) {
			x := Elem{1, 2, 3, 4}
			y := Elem{5, 6, 7, 8}

			for b.Loop() {
				x = Mul(lambda, x, y)
			}
		})
	}
}
