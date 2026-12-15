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
// justified or an instruction that the tier's CPU predicate doesn't cover.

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

	errISA       = errors.New("instruction set is not in the allowlist")
	errBareJump  = errors.New("conditional jump has no // public: reason")
	errStrayWhy  = errors.New("a // public: reason is not followed by a conditional jump")
	errEmptyWhy  = errors.New("a // public: reason needs text")
	errDivision  = errors.New("division is not constant-time")
	errTwoReason = errors.New("two // public: reasons in a row")
)

// postProcess rewrites the assembly that avo printed:
//
//   - a "// public: <reason>" line moves onto the conditional jump that
//     follows it;
//   - a conditional jump without one is an error, and so is a reason that
//     isn't followed by a conditional jump;
//   - a "// Requires:" line that names an instruction set outside allowed is
//     an error;
//   - a division is an error.
func postProcess(src string, allowed []string) (string, error) {
	lines := strings.Split(src, "\n")
	out := make([]string, 0, len(lines))
	pending := reason{text: "", line: 0}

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
// and fails for a jump without a reason, a reason before another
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

// mnemonic returns the instruction of a line of Go assembly, or "" for a
// comment, a directive or an empty line. A leading label is skipped.
func mnemonic(text string) string {
	if text == "" || strings.HasPrefix(text, "//") || strings.HasPrefix(text, "#") {
		return ""
	}

	fields := strings.Fields(text)
	for len(fields) > 0 && strings.HasSuffix(fields[0], ":") {
		fields = fields[1:]
	}

	if len(fields) == 0 || fields[0] == "TEXT" || fields[0] == "DATA" || fields[0] == "GLOBL" {
		return ""
	}

	return fields[0]
}
