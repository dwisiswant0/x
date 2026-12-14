#include "textflag.h"
#include "macros_amd64.h"

// func Unmarked(x uint64) uint64
TEXT ·Unmarked(SB), NOSPLIT, $0-16
	MOVQ x+0(FP), AX
	TESTQ AX, AX
	JEQ  zero
	ADDQ $1, AX
zero:
	MOVQ AX, ret+8(FP)
	RET

// func Marked(x uint64) uint64
TEXT ·Marked(SB), NOSPLIT, $0-16
	MOVQ x+0(FP), AX
	TESTQ AX, AX
	JEQ  done // public: x is a length
	ADDQ $1, AX
done:
	MOVQ AX, ret+8(FP)
	RET

// func Macros(x uint64) uint64
TEXT ·Macros(SB), NOSPLIT, $0-16
	MOVQ x+0(FP), AX
	TESTQ AX, AX
	SKIP_UNMARKED(first)
	ADDQ $1, AX
first:
	TESTQ AX, AX
	SKIP_MARKED(second)
	ADDQ $1, AX
second:
	SKIP_BLOCK(third)
	ADDQ $1, AX
third:
	SKIP_SWALLOWED(fourth)
	ADDQ $1, AX
fourth:
	MOVQ AX, ret+8(FP)
	RET
