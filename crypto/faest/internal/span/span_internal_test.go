package span

import (
	"math"
	"math/big"
	"testing"
)

// strided is Strided in arbitrary precision, from the definition.
func strided(length, count, stride, size int) bool {
	if count < 0 || size < 0 {
		return false
	}

	if count == 0 {
		return true
	}

	if count > 1 && stride < 0 {
		return false
	}

	end := big.NewInt(int64(count - 1))
	end.Mul(end, big.NewInt(int64(max(stride, 0))))
	end.Add(end, big.NewInt(int64(size)))

	return end.Cmp(big.NewInt(int64(length))) <= 0
}

// edgeValues returns sizes around the limits of an int: the small ones, the
// powers of two that a product of two sizes reaches, and the limits themselves.
// A value that doesn't fit in an int, as on a 32-bit target, is left out.
func edgeValues() []int {
	values := make([]int64, 0, 64)
	values = append(values,
		math.MinInt, math.MinInt+1, -16, -1, 0, 1, 2, 3, 15, 16, 17, 255, 4096,
		math.MaxInt/3+1, math.MaxInt/2+1, math.MaxInt-1, math.MaxInt,
	)

	for _, shift := range []int{20, 31, 32, 59, 60, 61, 62} {
		values = append(values, 1<<shift-1, 1<<shift, 1<<shift+1, -1<<shift)
	}

	var fit []int

	for _, v := range values {
		if int64(int(v)) == v {
			fit = append(fit, int(v))
		}
	}

	return fit
}

func TestStridedAgainstBigInt(t *testing.T) {
	t.Parallel()

	values := edgeValues()

	for _, length := range values {
		if length < 0 {
			continue // a length is never negative
		}

		for _, count := range values {
			for _, stride := range values {
				for _, size := range values {
					if got, want := Strided(length, count, stride, size), strided(length, count, stride, size); got != want {
						t.Fatalf("Strided(%d, %d, %d, %d) = %v, want %v", length, count, stride, size, got, want)
					}
				}
			}
		}
	}
}

func TestPackedAgainstBigInt(t *testing.T) {
	t.Parallel()

	values := edgeValues()

	for _, length := range values {
		if length < 0 {
			continue // a length is never negative
		}

		for _, count := range values {
			for _, size := range values {
				want := count >= 0 && size >= 0 &&
					new(big.Int).Mul(big.NewInt(int64(count)), big.NewInt(int64(size))).Cmp(big.NewInt(int64(length))) <= 0

				if got := Packed(length, count, size); got != want {
					t.Fatalf("Packed(%d, %d, %d) = %v, want %v", length, count, size, got, want)
				}
			}
		}
	}
}

// TestWrappedProducts checks the products that a multiplication would let
// through: each wraps to a negative int, whatever the width of int.
func TestWrappedProducts(t *testing.T) {
	t.Parallel()

	// wraps returns the smallest size for which k*size overflows to a negative int.
	wraps := func(k int) int { return math.MaxInt/k + 1 }

	if Packed(0, wraps(16), 16) {
		t.Error("Packed(0, wraps(16), 16): more than MaxInt items of 16 bytes fit in 0 bytes")
	}

	if Packed(8, wraps(8), 8) {
		t.Error("Packed(8, wraps(8), 8): more than MaxInt items of 8 bytes fit in 8 bytes")
	}

	if Strided(4096, 3, math.MaxInt, 16) {
		t.Error("Strided(4096, 3, MaxInt, 16): the third item starts at 2*MaxInt")
	}

	if Strided(4096, 2, math.MaxInt, 16) {
		t.Error("Strided(4096, 2, MaxInt, 16): the second item ends at MaxInt+16")
	}
}
