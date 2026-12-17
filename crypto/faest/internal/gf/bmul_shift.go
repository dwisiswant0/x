//go:build arm && !arm.7

package gf

// shiftMultiply selects bmul32Shift. On ARMv5 and ARMv6 (GOARM=5 or 6) the
// multiply instructions may finish early on small operands, which would leak
// the secret operand; upstream switches to shift-and-mask for the same cores
// (src/faest/gf.h:13-27).
const shiftMultiply = true
