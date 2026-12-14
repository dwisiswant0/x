//go:build !arm || arm.7

package gf

// shiftMultiply selects bmul32Mul. Like upstream (src/faest/gf.h:12-16), this
// port assumes that integer multiply takes constant time wherever it doesn't
// switch to shifts. Upstream switches on ARM before v7, ARM M-profile, RISC-V
// without multiply and 32-bit PowerPC. Go targets only the first of these, so
// this port switches only on ARM before v7 (bmul_shift.go). Go doesn't promise
// a constant-time multiply on any target.
const shiftMultiply = false
