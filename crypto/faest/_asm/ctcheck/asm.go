package main

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	opCall = "CALL"
	opJump = "JMP"
)

// instr is one instruction of the compiler's assembly listing.
type instr struct {
	addr int // the pc, as the listing prints it
	file string
	line int
	op   string
	args string
}

// String formats the instruction without its position.
func (inst instr) String() string {
	return strings.TrimSpace(inst.op + " " + inst.args)
}

// function is one function of the listing.
type function struct {
	ins  []instr
	byPC map[int]int // the index of the first instruction at each pc
}

var (
	// headerRE matches the first line of a function in go tool compile -S
	// output: "pkg.Func STEXT size=...".
	headerRE = regexp.MustCompile(`^(\S+) STEXT\b`)

	// instrRE matches an instruction line: "\t0x0004 00004 (file.go:9)\tJLS\t85".
	// The hex dump lines and the relocation lines don't have a position.
	instrRE = regexp.MustCompile(`^\t0x[0-9a-f]+ (\d+) \((.*):(\d+)\)\t(\S+)(?:\t(.*))?$`)

	numberRE = regexp.MustCompile(`^\d+$`)
	symbolRE = regexp.MustCompile(`^(\S+)\(SB\)$`)
)

// parseListing splits the output of go build -gcflags=-S into functions by
// symbol.
func parseListing(out string) map[string]*function {
	funcs := map[string]*function{}
	canon := map[string]string{}

	var cur *function

	for line := range strings.SplitSeq(out, "\n") {
		if match := headerRE.FindStringSubmatch(line); match != nil {
			cur = &function{ins: nil, byPC: map[int]int{}}
			funcs[match[1]] = cur

			continue
		}

		match := instrRE.FindStringSubmatch(line)
		if match == nil || cur == nil {
			continue
		}

		switch match[4] {
		case "TEXT", "FUNCDATA", "PCDATA":
			continue
		}

		addr, _ := strconv.Atoi(match[1])
		lineNo, _ := strconv.Atoi(match[3])

		file, ok := canon[match[2]]
		if !ok {
			file = canonical(match[2])
			canon[match[2]] = file
		}

		if _, seen := cur.byPC[addr]; !seen {
			cur.byPC[addr] = len(cur.ins)
		}

		cur.ins = append(cur.ins, instr{
			addr: addr, file: file, line: lineNo, op: match[4], args: strings.TrimSpace(match[5]),
		})
	}

	return funcs
}

// finding is one violation.
type finding struct {
	fn    string
	arch  string // empty for a finding in the source
	instr string // empty for a finding in the source
	pos   string
	why   string
}

// String formats the finding as "pkg.Func (GOARCH): <instr> at <pos>: <why>".
func (f finding) String() string {
	var out strings.Builder

	out.WriteString(f.fn)

	if f.arch != "" {
		out.WriteString(" (" + f.arch + ")")
	}

	out.WriteString(":")

	if f.instr != "" {
		out.WriteString(" " + f.instr)
	}

	if f.pos != "" {
		out.WriteString(" at " + f.pos + ":")
	}

	out.WriteString(" " + f.why)

	return out.String()
}

// checker holds what the checks of one GOARCH need.
type checker struct {
	arch string
	src  *source
	root string // the module's directory, to shorten positions
}

// branchTarget returns the target of a branch instruction. The assembler
// prints it as the last operand, a bare number. A constant starts with $ and a
// memory operand ends with ), so no other instruction has such an operand.
func branchTarget(args string) (int, bool) {
	last := args
	if comma := strings.LastIndex(args, ","); comma >= 0 {
		last = strings.TrimSpace(args[comma+1:])
	}

	if !numberRE.MatchString(last) {
		return 0, false
	}

	target, err := strconv.Atoi(last)

	return target, err == nil
}

// check applies the contract to one function and returns the findings.
func (c *checker) check(name string, body *function) []finding {
	var out []finding

	report := func(inst instr, why string) {
		out = append(out, finding{
			fn:    name,
			arch:  c.arch,
			instr: inst.String(),
			pos:   shorten(c.root, inst.file) + ":" + strconv.Itoa(inst.line),
			why:   why,
		})
	}

	stackCheck := stackChecks(body)

	for idx, inst := range body.ins {
		target, isBranch := branchTarget(inst.args)

		switch {
		case inst.op == opCall:
			c.checkCall(inst, stackCheck[idx], report)
		case inst.op == opJump:
			c.checkJump(inst, report)
		case isBranch && !stackCheck[idx]:
			c.checkBranch(inst, target, report)
		}
	}

	return out
}

// stackChecks finds the stack check of the prologue: a conditional branch to a
// block that calls runtime.morestack* and jumps back to the entry. It returns
// the indexes of the branch and of the call.
func stackChecks(body *function) map[int]bool {
	found := map[int]bool{}

	for idx, inst := range body.ins {
		target, isBranch := branchTarget(inst.args)
		if !isBranch || inst.op == opJump {
			continue
		}

		if call, ok := growBlock(body, target); ok {
			found[idx] = true
			found[call] = true
		}
	}

	return found
}

// growBlock reports whether the block that starts at pc target is a
// stack-growth block: straight-line code that calls runtime.morestack* and
// ends with a jump to the function's entry. It returns the index of the call.
func growBlock(body *function, target int) (int, bool) {
	start, ok := body.byPC[target]
	if !ok {
		return 0, false
	}

	call := -1

	for idx := start; idx < len(body.ins); idx++ {
		inst := body.ins[idx]

		if inst.op == opJump {
			entry, isTarget := branchTarget(inst.args)

			return call, call >= 0 && isTarget && entry == body.ins[0].addr
		}

		if _, isBranch := branchTarget(inst.args); isBranch || inst.op == "RET" {
			return 0, false
		}

		if inst.op == opCall && strings.HasPrefix(inst.args, "runtime.morestack") {
			call = idx
		}
	}

	return 0, false
}

// checkCall applies the call rule: a call is allowed if it is the stack
// growth call of the prologue or goes directly to an annotated function.
func (c *checker) checkCall(inst instr, stackGrowth bool, report func(instr, string)) {
	match := symbolRE.FindStringSubmatch(inst.args)
	if match == nil {
		report(inst, "indirect call: the callee is not known at build time")

		return
	}

	callee := match[1]
	_, annotated := c.src.funcs[callee]

	switch {
	case strings.HasPrefix(callee, "runtime.morestack"):
		if !stackGrowth {
			report(inst, "runtime.morestack call outside the prologue's stack check")
		}
	case !annotated:
		report(inst, "call to "+callee+", which is not //faest:ct")
	}
}

// checkJump applies the rule for an unconditional jump: a jump inside the
// function is fine, a jump to a symbol is a call, and a jump through a
// register is indirect.
func (c *checker) checkJump(inst instr, report func(instr, string)) {
	if _, ok := branchTarget(inst.args); ok {
		return
	}

	if symbolRE.MatchString(inst.args) {
		c.checkCall(inst, false, report)

		return
	}

	// s390x returns with a jump to the link register.
	if c.arch == "s390x" && inst.args == "R14" {
		return
	}

	report(inst, "indirect jump: the target is not known at build time")
}

// checkBranch applies the conditional branch rule. A backward branch is a loop
// back-edge, which the source decides; every other branch is a finding.
func (c *checker) checkBranch(inst instr, target int, report func(instr, string)) {
	if target > inst.addr {
		report(inst, "conditional branch")

		return
	}

	found := false

	for _, header := range c.src.loops[inst.file] {
		if inst.line < header.first || inst.line > header.last {
			continue
		}

		found = true

		if header.problem != "" {
			report(inst, fmt.Sprintf("loop back-edge of the loop at line %d: %s", header.first, header.problem))

			return
		}
	}

	if !found {
		report(inst, "backward conditional branch that no for statement of the module accounts for")
	}
}
