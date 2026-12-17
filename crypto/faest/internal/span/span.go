// Package span answers whether a buffer is long enough for items laid out by
// a count, a stride and a size, without the overflow of multiplying them.
//
// The check helpers of the assembly kernels compare buffer lengths with sizes
// that their callers pass. A product of two such sizes can wrap to a small or
// negative int and pass the comparison, and an assembly kernel has no slice
// bound to stop it. Each function here divides instead, so no intermediate
// value exceeds the length it is compared with.
package span

// Packed reports whether a buffer of length bytes holds count items of size
// bytes each, one after the other: whether count*size <= length. It reports
// false for a negative count or size.
func Packed(length, count, size int) bool {
	return Strided(length, count, size, size)
}

// Strided reports whether a buffer of length bytes holds count items of size
// bytes whose starts are stride bytes apart: whether the end of the last,
// (count-1)*stride+size, is at most length. It reports false for a negative
// count or size, and for a negative stride when there is more than one item.
// The stride is not used for one item or none, and none needs no bytes.
func Strided(length, count, stride, size int) bool {
	switch {
	case count < 0 || size < 0:
		return false
	case count == 0:
		return true
	case size > length:
		return false
	case count == 1 || stride == 0:
		return true
	case stride < 0:
		return false
	}

	// (count-1)*stride <= length-size, with the factors swapped for a quotient.
	return count-1 <= (length-size)/stride
}
