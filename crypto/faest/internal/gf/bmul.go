package gf

// bmul32 returns the carry-less product of x and y. It is the dispatcher
// between the two ports of gf_bmul32 (src/faest/gf.h:13-41). The build tags in
// bmul_mul.go and bmul_shift.go set shiftMultiply, a constant, so the compiler
// keeps one call and drops the other.
//
//faest:ct
func bmul32(x, y uint32) uint64 {
	if shiftMultiply {
		return bmul32Shift(x, y)
	}

	return bmul32Mul(x, y)
}

// bmul32Mul ports the integer-multiply variant of gf_bmul32
// (src/faest/gf.h:29-41).
//
// It splits each operand into four lanes of one bit in four. A product of two
// lane operands has at most eight terms in any column, so its sums cannot
// carry into the next lane, and masking each sum back to its lane keeps the
// parity, which is the carry-less sum. The only operations are AND, XOR and
// integer multiply, so its timing is independent of x and y when the multiply
// takes constant time. Cores where it may not are the reason for bmul32Shift.
//
//nolint:mnd // The lane masks and the lane pairing are the algorithm.
//faest:ct
func bmul32Mul(x, y uint32) uint64 {
	x0, x1, x2, x3 := uint64(x&0x11111111), uint64(x&0x22222222), uint64(x&0x44444444), uint64(x&0x88888888)
	y0, y1, y2, y3 := uint64(y&0x11111111), uint64(y&0x22222222), uint64(y&0x44444444), uint64(y&0x88888888)
	z0 := (x0 * y0) ^ (x1 * y3) ^ (x2 * y2) ^ (x3 * y1)
	z1 := (x0 * y1) ^ (x1 * y0) ^ (x2 * y3) ^ (x3 * y2)
	z2 := (x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ (x3 * y3)
	z3 := (x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0)

	return (z0 & 0x1111111111111111) | (z1 & 0x2222222222222222) |
		(z2 & 0x4444444444444444) | (z3 & 0x8888888888888888)
}

// bmul32Shift ports the shift-and-mask variant of gf_bmul32
// (src/faest/gf.h:17-27), which uses no multiply. Each of the 32 steps adds x
// shifted by i, ANDed with an all-ones or all-zero mask taken from bit i of y.
// The C code wraps the mask in VALUE_BARRIER_U64 so the compiler cannot turn
// it into a branch. Go has no such barrier; the mask is a negated single bit,
// which the compiler lowers to arithmetic. The loop runs a constant 32 times.
//
//faest:ct
func bmul32Shift(x, y uint32) uint64 {
	var res uint64

	for i := range uint(halfBits) {
		res ^= (uint64(x) << i) & -uint64((y>>i)&1)
	}

	return res
}
