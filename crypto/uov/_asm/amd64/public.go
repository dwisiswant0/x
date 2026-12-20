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
// generation, so a kernel never reaches a .s file with a branch that nobody
// justified, an instruction that the CPU predicate of the tier that uses the
// file doesn't cover, or a register that only an EVEX encoding can name, which
// that predicate doesn't cover either.

const (
	publicPrefix   = "// public:"
	requiresPrefix = "// Requires:"
)

var (
	// condJumpRE matches the conditional jumps and loops of amd64: every J
	// mnemonic but JMP.
	condJumpRE = regexp.MustCompile(`^(J[A-Z]+|LOOP[A-Z]*)$`)

	// divRE matches the division instructions, whose timing depends on the
	// operands.
	divRE = regexp.MustCompile(`^I?DIV[BWLQ]?$`)

	// wideRegRE matches a ymm or zmm register anywhere in the operands. Code
	// that uses one has to clear the upper halves with VZEROUPPER before it
	// returns: until then, the SSE code that the caller runs pays a transition
	// penalty or a false dependency on them.
	wideRegRE = regexp.MustCompile(`\b[YZ](?:[12]?[0-9]|3[01])\b`)

	// evexZmmRE, evexXYRE and evexMaskRE match the operands that only an EVEX
	// encoding can name: any zmm register, X16 to X31 and Y16 to Y31, and any
	// opmask register. See [checkEVEX].
	evexZmmRE  = regexp.MustCompile(`\bZ(?:[12]?[0-9]|3[01])\b`)
	evexXYRE   = regexp.MustCompile(`\b[XY](?:1[6-9]|2[0-9]|3[01])\b`)
	evexMaskRE = regexp.MustCompile(`\bK[0-7]\b`)

	errISA        = errors.New("instruction set is not in the allowlist")
	errEVEX       = errors.New("register needs an EVEX encoding that the allowlist doesn't cover")
	errBareJump   = errors.New("conditional jump has no // public: reason")
	errDirtyUpper = errors.New("RET after ymm or zmm code has no VZEROUPPER just before it")
	errStrayWhy   = errors.New("a // public: reason is not followed by a conditional jump")
	errEmptyWhy   = errors.New("a // public: reason needs text")
	errDivision   = errors.New("division is not constant-time")
	errTwoReason  = errors.New("two // public: reasons in a row")
)

// postProcess rewrites the assembly that avo printed:
//
//   - a "// public: <reason>" line moves onto the conditional jump that
//     follows it;
//   - a conditional jump without one is an error, and so is a reason that
//     isn't followed by a conditional jump;
//   - a "// Requires:" line that names an instruction set outside allowed is
//     an error;
//   - a division is an error;
//   - an operand that only EVEX can name is an error unless the allowlist
//     covers it: see [checkEVEX];
//   - a RET after code that uses a ymm or zmm register needs a VZEROUPPER just
//     before it: see [upper].
func postProcess(src string, allowed []string) (string, error) {
	lines := strings.Split(src, "\n")
	out := make([]string, 0, len(lines))
	pending := reason{text: "", line: 0}
	state := upper{wide: false, last: ""}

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

		err := checkEVEX(text, allowed)
		if err != nil {
			return "", fmt.Errorf("line %d: %w", lineNo, err)
		}

		err = state.next(text)
		if err != nil {
			return "", fmt.Errorf("line %d: %w", lineNo, err)
		}

		line, err = pending.apply(line, text)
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
// after code that uses a ymm or zmm register comes just after a VZEROUPPER. A label
// clears the last instruction, because a jump to the label may skip the
// VZEROUPPER above it.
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

// apply returns the line with the waiting reason if it is a conditional jump,
// and fails for a conditional jump without a reason, a reason before another
// instruction, and a division.
func (r *reason) apply(line, text string) (string, error) {
	op := mnemonic(text)

	switch {
	case divRE.MatchString(op):
		return "", fmt.Errorf("%s: %w", op, errDivision)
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
// encoding can address, and that allowed doesn't cover: a zmm register needs
// AVX512F, X16 to X31 and Y16 to Y31 need AVX512VL, and an opmask register is
// never allowed.
//
// avo picks the form of an instruction from the operand types before it
// allocates registers, so a VEX form such as the ymm VPSHUFB, which avo labels
// AVX2, passes [checkRequires]. The allocator then may use all 32 vector
// registers, and when it hands such a form X16 or higher, the assembler encodes
// the instruction in EVEX. A CPU without AVX-512 faults on it, and one that has
// no AVX512VL faults on the EVEX form of a ymm register.
func checkEVEX(text string, allowed []string) error {
	if mnemonic(text) == "" {
		return nil
	}

	operands := strings.Join(code(text)[1:], " ")

	// The kernels use neither an opmask nor the extra registers of ymm, so the
	// allowlist of a unit has to name AVX512F for zmm, and no unit may use K.
	rules := []struct {
		reg *regexp.Regexp
		isa string // "" if no unit may name the register
	}{
		{evexZmmRE, "AVX512F"},
		{evexXYRE, "AVX512VL"},
		{evexMaskRE, ""},
	}

	for _, rule := range rules {
		if reg := rule.reg.FindString(operands); reg != "" && (rule.isa == "" || !slices.Contains(allowed, rule.isa)) {
			return fmt.Errorf("%q names %s: %w", text, reg, errEVEX)
		}
	}

	return nil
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
