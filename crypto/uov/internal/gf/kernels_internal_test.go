package gf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"testing"
	"unsafe"

	"go.dw1.io/x/crypto/uov/internal/uovtest" //nolint:depguard // depguard has no allowlist without a config
)

// shape is one call of MulAdd: C, of rows rows, += A·B, where B has inner rows
// and A[r][k] is element first + r*stride + k. Every row of B and C holds
// rowLen bytes.
type shape struct {
	rows, inner, stride, first, rowLen int
}

func (s shape) String() string {
	return fmt.Sprintf("%d×%d rows of %d bytes, stride %d from %d", s.rows, s.inner, s.rowLen, s.stride, s.first)
}

// elems returns the number of elements of A that the shape reads.
func (s shape) elems() int {
	if s.rows == 0 {
		return s.first
	}

	return s.first + (s.rows-1)*s.stride + s.inner
}

// diffMulAdd runs the shape on f and on the generic kernels of the same field,
// from the same random inputs, and reports a difference. The inputs of f come
// from uovtest.Guarded, so that a kernel that reads past one faults, and its
// output sits between canaries, so that one that writes past it fails.
//
//nolint:varnamelen // test code uses short names and literals
func diffMulAdd(tb testing.TB, f *Field, s shape, rng *rand.ChaCha8) {
	tb.Helper()

	ref := Generic256
	if f.Bits == bits16 {
		ref = Generic16
	}

	elems := randomElems(rng, roundUp(max(s.elems(), 1), f.Batch), uint(f.Bits))
	b := randomBytes(rng, s.inner*s.rowLen)
	c := randomBytes(rng, s.rows*s.rowLen)

	want := bytes.Clone(c)
	refMults := make([]byte, len(elems)*ref.MultiplierLen)
	ref.Prepare(elems, refMults)
	ref.MulAdd(refMults[s.first*ref.MultiplierLen:], s.stride*ref.MultiplierLen, b, want, s.rowLen)

	mults := uovtest.Guarded(tb, len(elems)*f.MultiplierLen)
	f.Prepare(elems, mults)

	guardedB := uovtest.Guarded(tb, len(b))
	copy(guardedB, b)

	got, check := uovtest.Canaried(len(c))
	copy(got, c)

	f.MulAdd(mults[s.first*f.MultiplierLen:], s.stride*f.MultiplierLen, guardedB, got, s.rowLen)

	err := check()
	if err != nil {
		tb.Fatalf("GF(2^%d), %v: %v", f.Bits, s, err)
	}

	if !bytes.Equal(got, want) {
		tb.Fatalf("GF(2^%d), %v: the product differs from the generic kernel's", f.Bits, s)
	}
}

// rowLens are the row lengths that the protocol uses, for the four sets, and
// others around the widths of the vectors that the kernels work on.
//
//nolint:gochecknoglobals // read-only test data
var rowLens = []int{
	32, 45, 72, 96, // mb, the m-vectors
	48, 74, 121, 163, // vb, the vinegar vectors
	2048, 2025, 5184, 9216, // o*mb, the rows of S
	33, 47, 63, 64, 65, 95, 97, 127, 128, 129, 193, 259, // around 16 and 32
	112, 192, 224, // 7 neon vectors, 6 and 7 avx2 vectors: the edge of a call of one chunk, and the split into 4 and 3
	384, 385, 448, 449, // 6, 7 and 8 zmm vectors: the same edge and split
}

// kernelShapes returns the shapes that TestKernelShapes runs at one row
// length: every number of rows and of products up to 9, with a stride of 0, of
// the number of products, and of 3 more. Long rows only get the shapes of a
// few products.
func kernelShapes(rowLen int) []shape {
	var shapes []shape

	for rows := range 10 {
		for inner := range 10 {
			if rows*inner*rowLen > 1<<16 {
				continue
			}

			for _, stride := range []int{0, inner, inner + 3} {
				shapes = append(shapes, shape{rows, inner, stride, rows % 3, rowLen})
			}
		}
	}

	return shapes
}

// acceleratedTiers returns the tiers other than generic that this CPU runs.
func acceleratedTiers() []*Tier {
	var tiers []*Tier

	for _, tier := range Tiers() {
		if tier != generic && tier.Usable() {
			tiers = append(tiers, tier)
		}
	}

	return tiers
}

// TestKernelShapes compares every accelerated kernel with the generic one, for
// the shapes of kernelShapes at each row length of rowLens. Each row length is
// a subtest, so that its guard pages go before the next one's: all of them at
// once would come near Linux's default limit of 65530 memory map areas.
func TestKernelShapes(t *testing.T) {
	t.Parallel()

	for _, tier := range acceleratedTiers() {
		t.Run(tier.Name, func(t *testing.T) {
			t.Parallel()

			rng := newRand(3)

			for _, field := range []*Field{tier.GF16, tier.GF256} {
				for _, rowLen := range rowLens {
					t.Run(fmt.Sprintf("GF%d/%d", 1<<field.Bits, rowLen), func(t *testing.T) {
						for _, s := range kernelShapes(rowLen) {
							diffMulAdd(t, field, s, rng)
						}
					})
				}
			}
		})
	}
}

// FuzzKernels compares every accelerated kernel with the generic one, for
// shapes and inputs that the fuzzer picks.
func FuzzKernels(f *testing.F) {
	f.Add(uint8(0), uint8(3), uint8(5), uint8(9), uint8(2), uint16(45), uint64(1))
	f.Add(uint8(1), uint8(11), uint8(7), uint8(0), uint8(0), uint16(96), uint64(2))

	f.Fuzz(func(t *testing.T, gf16, rows, inner, stride, first uint8, rowLen uint16, seed uint64) {
		call := shape{int(rows % 16), int(inner % 24), int(stride % 32), int(first % 8), 32 + int(rowLen%512)}

		var key [32]byte

		binary.LittleEndian.PutUint64(key[:], seed)

		for _, tier := range acceleratedTiers() {
			field := tier.GF256
			if gf16%2 == 0 {
				field = tier.GF16
			}

			diffMulAdd(t, field, call, rand.NewChaCha8(key))
		}
	})
}

// recorder is a testing.TB that records Fatalf instead of stopping the test.
type recorder struct {
	testing.TB

	failed bool
}

func (r *recorder) Fatalf(string, ...any) { r.failed = true }

// bytePast returns the address of the byte after x.
func bytePast(x []byte) *byte {
	return (*byte)(unsafe.Add(unsafe.Pointer(unsafe.SliceData(x)), len(x))) //nolint:gosec // the point of the tests
}

// TestDiffMulAdd checks that diffMulAdd passes the generic kernels and fails
// kernels that compute a wrong product, write past their output, or read past
// an input.
func TestDiffMulAdd(t *testing.T) {
	t.Parallel()

	call := shape{rows: 3, inner: 5, stride: 7, first: 2, rowLen: 45}

	wrong := *Generic256
	wrong.MulAdd = func(a []byte, stride int, b, c []byte, rowLen int) {
		Generic256.MulAdd(a, stride, b, c, rowLen)
		c[len(c)-1] ^= 1
	}

	past := *Generic256
	past.MulAdd = func(a []byte, stride int, b, c []byte, rowLen int) {
		Generic256.MulAdd(a, stride, b, c, rowLen)

		*bytePast(c) ^= 1
	}

	for _, kernel := range []struct {
		name  string
		field *Field
		fail  bool
	}{
		{"generic GF(16)", Generic16, false},
		{"generic GF(256)", Generic256, false},
		{"a wrong product", &wrong, true},
		{"a write past the output", &past, true},
	} {
		rec := &recorder{TB: t, failed: false}
		diffMulAdd(rec, kernel.field, call, newRand(4))

		if rec.failed != kernel.fail {
			t.Errorf("diffMulAdd of %s failed: %v, want %v", kernel.name, rec.failed, kernel.fail)
		}
	}

	for _, input := range []struct {
		name string
		pick func(a, b []byte) []byte
	}{
		{"the multipliers", func(a, _ []byte) []byte { return a }},
		{"B", func(_, b []byte) []byte { return b }},
	} {
		t.Run("a read past "+input.name, func(t *testing.T) {
			t.Parallel()
			checkReadPast(t, call, input.pick)
		})
	}
}

// checkReadPast checks that diffMulAdd faults on a kernel that reads the byte
// after the input that pick returns.
func checkReadPast(t *testing.T, call shape, pick func(a, b []byte) []byte) {
	t.Helper()

	if !uovtest.HasGuardPage {
		t.Skip("this system has no guard page")
	}

	var end uintptr

	bad := *Generic256
	bad.MulAdd = func(a []byte, stride int, b, c []byte, rowLen int) {
		past := bytePast(pick(a, b))
		end = uintptr(unsafe.Pointer(past)) //nolint:gosec // the point of the test
		c[0] ^= *past

		Generic256.MulAdd(a, stride, b, c, rowLen)
	}

	addr, faulted := uovtest.Faulted(func() { diffMulAdd(&recorder{TB: t, failed: false}, &bad, call, newRand(4)) })
	if !faulted || addr != end {
		t.Errorf("faulted = %v at %#x, want a fault at %#x, the byte after the input", faulted, addr, end)
	}
}
