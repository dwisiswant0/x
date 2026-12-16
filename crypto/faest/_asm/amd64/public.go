package main

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// The post-pass of the generator. avo prints a comment only on a line of its
// own, but the ctcheck scanner wants "// public: <reason>" on the branch line,
// so the generator emits the reason as a comment before the jump and
// postProcess moves it there. Everything the post-pass finds wrong fails
// generation, so a kernel never reaches a .s file with a branch or an opmask
// that nobody justified, an instruction that the CPU predicate of the
// narrowest tier that uses the file doesn't cover, or a register that only
// EVEX can name in a unit that has no AVX-512.

const (
	publicPrefix   = "// public:"
	requiresPrefix = "// Requires:"

	// avx512F is the instruction set whose absence from an allowlist makes the
	// unit VEX-only: see [checkEVEX].
	avx512F = "AVX512F"
)

var (
	// condJumpRE matches the conditional jumps and loops of amd64: every J
	// mnemonic but JMP.
	condJumpRE = regexp.MustCompile(`^(J[A-Z]+|LOOP[A-Z]*)$`)

	// divRE matches the division instructions, whose timing depends on the
	// operands.
	divRE = regexp.MustCompile(`^I?DIV[BWLQ]?$`)

	// maskMoveRE matches KMOV, which moves a value between an opmask and a
	// general register, memory or another opmask.
	maskMoveRE = regexp.MustCompile(`^KMOV[BWDQ]$`)

	// maskRegRE matches an opmask register operand.
	maskRegRE = regexp.MustCompile(`^K[0-7]$`)

	// wideRegRE matches a ymm or zmm register anywhere in the operands. Code
	// that uses one has to clear the upper halves with VZEROUPPER before it
	// returns: until then, the SSE code that the caller runs pays a transition
	// penalty or a false dependency on them.
	wideRegRE = regexp.MustCompile(`\b[YZ](?:[12]?[0-9]|3[01])\b`)

	// evexRegRE matches an operand that only an EVEX encoding can name: X16 to
	// X31, Y16 to Y31, any zmm register and any opmask register.
	evexRegRE = regexp.MustCompile(`\b(?:[XY](?:1[6-9]|2[0-9]|3[01])|Z(?:[12]?[0-9]|3[01])|K[0-7])\b`)

	errISA        = errors.New("instruction set is not in the allowlist")
	errEVEX       = errors.New("register needs an EVEX encoding, but the allowlist has no AVX512F")
	errBareJump   = errors.New("conditional jump has no // public: reason")
	errBareMask   = errors.New("KMOV into an opmask from a register or memory has no // public: reason")
	errVectorMask = errors.New("only a K instruction may write an opmask, so a mask can't come from vector data")
	errDirtyUpper = errors.New("RET after ymm or zmm code has no VZEROUPPER just before it")
	errStrayWhy   = errors.New("a // public: reason is not followed by a conditional jump or a KMOV into an opmask")
	errEmptyWhy   = errors.New("a // public: reason needs text")
	errDivision   = errors.New("division is not constant-time")
	errTwoReason  = errors.New("two // public: reasons in a row")
)

// postProcess rewrites the assembly that avo printed:
//
//   - a "// public: <reason>" line moves onto the conditional jump or the
//     KMOV that follows it;
//   - a conditional jump without one is an error, and so is a reason that
//     isn't followed by a conditional jump or a KMOV;
//   - a KMOV that writes an opmask from a general register or from memory
//     needs a reason too, which says that the mask comes from a public count.
//     No other instruction may write an opmask, which would come from vector
//     data: see [writesVectorMask];
//   - a "// Requires:" line that names an instruction set outside allowed is
//     an error;
//   - a division is an error;
//   - in a unit whose allowlist lacks AVX512F, an operand that only EVEX can
//     name is an error: see [checkEVEX];
//   - a RET after code that uses a ymm or zmm register needs a VZEROUPPER just
//     before it: see [upper].
func postProcess(src string, allowed []string) (string, error) {
	lines := strings.Split(src, "\n")
	out := make([]string, 0, len(lines))
	pending := reason{text: "", line: 0}
	state := upper{wide: false, last: ""}
	vex := !slices.Contains(allowed, avx512F)

	for idx, line := range lines {
		lineNo := idx + 1
		text := strings.TrimSpace(line)

		switch {
		case strings.HasPrefix(text, requiresPrefix):
			err := checkRequires(text, allowed)
			if err != nil {
				return "", fmt.Errorf("line %d: %w", lineNo, err)
			}
		case strings.HasPrefix(text, publicPrefix):
			err := pending.set(text, lineNo)
			if err != nil {
				return "", fmt.Errorf("line %d: %w", lineNo, err)
			}

			continue
		}

		if vex {
			err := checkEVEX(text)
			if err != nil {
				return "", fmt.Errorf("line %d: %w", lineNo, err)
			}
		}

		err := state.next(text)
		if err != nil {
			return "", fmt.Errorf("line %d: %w", lineNo, err)
		}

		line, err := pending.apply(line, text)
		if err != nil {
			return "", fmt.Errorf("line %d: %w", lineNo, err)
		}

		out = append(out, line)
	}

	if pending.text != "" {
		return "", fmt.Errorf("line %d: %w", pending.line, errStrayWhy)
	}

	return strings.Join(out, "\n"), nil
}

// upper follows one function, from its TEXT line, to check that every RET
// after code that uses a ymm or zmm register comes just after a VZEROUPPER.
// A label clears the last instruction, because a jump to the label may skip
// the VZEROUPPER above it.
type upper struct {
	wide bool   // the function has used a ymm or zmm register
	last string // the mnemonic of the instruction before this line
}

// next checks the line, whose text is trimmed, and records its instruction.
func (u *upper) next(text string) error {
	if strings.HasPrefix(text, "TEXT ") {
		*u = upper{wide: false, last: ""}

		return nil
	}

	if fields := strings.Fields(text); len(fields) > 0 && strings.HasSuffix(fields[0], ":") {
		u.last = ""
	}

	inst := mnemonic(text)
	if inst == "" {
		return nil
	}

	if inst == "RET" && u.wide && u.last != "VZEROUPPER" {
		return errDirtyUpper
	}

	u.wide = u.wide || wideRegRE.MatchString(strings.Join(code(text)[1:], " "))
	u.last = inst

	return nil
}

// reason is the // public: comment that waits for its jump.
type reason struct {
	text string
	line int
}

// set records the reason on line lineNo.
func (r *reason) set(text string, lineNo int) error {
	switch {
	case r.text != "":
		return fmt.Errorf("%w (see line %d)", errTwoReason, r.line)
	case strings.TrimSpace(strings.TrimPrefix(text, publicPrefix)) == "":
		return errEmptyWhy
	}

	r.text, r.line = text, lineNo

	return nil
}

// apply returns the line with the waiting reason if it is a conditional jump
// or a KMOV into an opmask from outside the opmasks, and fails for either
// without a reason, a reason before another instruction, an instruction that
// writes an opmask from vector data, and a division.
func (r *reason) apply(line, text string) (string, error) {
	op := mnemonic(text)

	switch {
	case divRE.MatchString(op):
		return "", fmt.Errorf("%s: %w", op, errDivision)
	case writesVectorMask(text):
		return "", fmt.Errorf("%s: %w", op, errVectorMask)
	case maskMoveRE.MatchString(op) && movesIntoMask(text):
		if r.text == "" {
			return "", fmt.Errorf("%q: %w", text, errBareMask)
		}

		line += " " + r.text
		r.text = ""
	case condJumpRE.MatchString(op) && op != "JMP":
		if r.text == "" {
			return "", fmt.Errorf("%q: %w", text, errBareJump)
		}

		line += " " + r.text
		r.text = ""
	case r.text != "" && text != "":
		return "", fmt.Errorf("line %d: %w", r.line, errStrayWhy)
	}

	return line, nil
}

// checkRequires fails if a "// Requires:" line names an instruction set that
// isn't in allowed.
func checkRequires(text string, allowed []string) error {
	for isa := range strings.SplitSeq(strings.TrimPrefix(text, requiresPrefix), ",") {
		if isa = strings.TrimSpace(isa); !slices.Contains(allowed, isa) {
			return fmt.Errorf("%s (allowed: %v): %w", isa, allowed, errISA)
		}
	}

	return nil
}

// checkEVEX fails if the instruction in text names a register that only an EVEX
// encoding can address: X16 to X31, Y16 to Y31, a zmm register or an opmask.
//
// postProcess calls it only for a unit that has no AVX512F in its allowlist.
// avo picks the form of an instruction from the operand types before it
// allocates registers, so a VEX form such as the ymm VAESENC, which avo labels
// VAES alone, passes [checkRequires]. The allocator then uses all 32 vector
// registers, and when it hands such a form X16 or higher, the assembler
// encodes the instruction in EVEX. A CPU without AVX-512 faults on it.
func checkEVEX(text string) error {
	if mnemonic(text) == "" {
		return nil
	}

	fields := code(text)
	if reg := evexRegRE.FindString(strings.Join(fields[1:], " ")); reg != "" {
		return fmt.Errorf("%q names %s: %w", text, reg, errEVEX)
	}

	return nil
}

// movesIntoMask reports whether the KMOV in text writes an opmask from a
// general register or from memory. A move between two opmasks, and a move out
// of an opmask, carry no new data into one.
func movesIntoMask(text string) bool {
	args := operands(code(text))
	src, dst := args[0], args[len(args)-1]

	return maskRegRE.MatchString(dst) && !maskRegRE.MatchString(src)
}

// writesVectorMask reports whether the instruction in text writes an opmask
// from vector data: its mnemonic, without a label or a ".SUFFIX" such as
// ".BCST" or ".SAE", doesn't start with K, and its last operand, the
// destination in Go assembly, is an opmask register. This covers the compares
// (VPCMP*, VCMP*), the tests (VPTESTM*, VPTESTNM*), the class test
// (VFPCLASS*), VPSHUFBITQMB and the sign-bit moves (VPMOV*2M), and leaves the
// instructions that only read an opmask, such as a masked load or store, and
// the compares whose destination is a vector register. A mask built from data
// that may be secret would let a masked load or store leak it through its
// timing, and ctcheck can't see a mask.
func writesVectorMask(text string) bool {
	fields := code(text)
	if len(fields) == 0 {
		return false
	}

	op, _, _ := strings.Cut(fields[0], ".")
	args := operands(fields)

	return !strings.HasPrefix(op, "K") && maskRegRE.MatchString(args[len(args)-1])
}

// code returns the fields of the instruction on a line of Go assembly, the
// mnemonic first: the line without its leading labels and trailing comment.
func code(text string) []string {
	text, _, _ = strings.Cut(text, "//")

	fields := strings.Fields(text)
	for len(fields) > 0 && strings.HasSuffix(fields[0], ":") {
		fields = fields[1:]
	}

	return fields
}

// operands returns the operands of the instruction whose fields code returned,
// which must not be empty: one empty operand for an instruction without any.
func operands(fields []string) []string {
	args := strings.Split(strings.Join(fields[1:], " "), ",")
	for i, arg := range args {
		args[i] = strings.TrimSpace(arg)
	}

	return args
}

// mnemonic returns the instruction of a line of Go assembly, or "" for a
// comment, a directive or an empty line. A leading label is skipped.
func mnemonic(text string) string {
	if strings.HasPrefix(text, "#") {
		return ""
	}

	fields := code(text)
	if len(fields) == 0 || fields[0] == "TEXT" || fields[0] == "DATA" || fields[0] == "GLOBL" {
		return ""
	}

	return fields[0]
}
