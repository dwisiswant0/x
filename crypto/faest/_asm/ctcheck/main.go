// Command ctcheck enforces the //faest:ct contract of the faest module on the
// compiler's output.
//
// A function whose doc comment ends with the line //faest:ct handles secret
// data. The annotation must be the last line, so a //go:noinline directive
// goes before it. A comment that names the annotation anywhere else is a
// finding: in the doc comment above its last line, the function is checked all
// the same, and outside any function's doc comment, as when a blank line
// separates it from the func line, the function is not checked. Its compiled code may contain
//
//   - no conditional branch, except the stack check of the prologue and the
//     back-edge of a loop whose bound is a constant or a public value;
//   - no call, except the prologue's call to runtime.morestack*, and a direct
//     call to another //faest:ct function. A call through a func value, an
//     interface or a register fails, and so does a jump through a register
//     other than the return on s390x.
//
// Run it from the _asm directory:
//
//	go run ./ctcheck [-dir ..] [-arch amd64,arm64,s390x] [-tags purego]
//
// The command parses every package of the module at -dir, leaving out _asm
// and testdata, and finds the annotated functions, including methods. For
// each GOARCH it builds the module with go build -gcflags=<module>/...=-S for
// linux, parses the assembly of each annotated function and applies the rules.
// A finding reads
//
//	pkg.Func (GOARCH): <instruction> at file.go:12: <why>
//
// and any finding makes the command exit with status 1. A bad usage or a
// build failure exits with status 2.
//
// # Trust
//
// ctcheck trusts names, and checks no argument at a call site. A parameter
// whose name starts with lambda, or that a //faest:public line lists, is taken
// to hold a public value in every call. A secret passed for such a parameter,
// to an annotated function or to a helper that the compiler inlines, makes the
// loop bound secret and goes unnoticed. The author of the call has to keep
// secrets out of those parameters.
//
// # Loops
//
// A conditional branch that goes backward is the back-edge of a loop. The
// command accepts it only if the compiler attributes it to a for statement of
// the module whose bound is public:
//
//   - for i := range n, and for range over an array;
//   - for i := a; i < b; i++ and its variants: the post statement may be i++,
//     i-- or i op= e, and the comparison may be any of < <= > >= !=. The counter
//     changes only there, and a, b and e are public.
//
// A value is public if it is a constant expression, a parameter whose name
// starts with lambda, a parameter that a //faest:public line in the function's
// doc comment lists, or a local variable that is set once from public
// values. Arithmetic, conversions, len and field selection on public values
// keep a value public. Name a parameter in a //faest:public line to make its
// fields and its length public too, so list only parameters that hold no
// secret:
//
//	//faest:public p, n
//	//faest:ct
//
// A branch counts as a loop back-edge only if the compiler attributes it to
// the header of such a loop: the lines from for to the opening brace, where
// the loop condition and the post statement live. A loop inlined from a helper
// is judged by the helper's source, not the caller's. A secret branch inside
// the body has the line of its own statement. The compiler can lay such a
// branch out as a backward one, which then has no loop to account for it and is
// a finding, as is the forward branch of a break, a continue or a goto. A
// header that tests a secret, as in for i := 0; i < 8 && x != 0; i++, has a
// shape that is rejected.
//
// The compiler turns a loop into a jump to the loop condition, which sits at
// the bottom, so a loop that runs zero times has no forward branch to check.
// ctcheck relies on that: it accepts back-edges and nothing else, and a loop
// for which the compiler does emit an entry check shows up as a forward
// conditional branch finding. A loop that bounds-checks its indexes does the
// same, and so does a shift by a signed count, which needs a check for a
// negative count. Prove the bounds to the compiler, mask the index, and use an
// unsigned shift count.
//
// # Limits
//
// ctcheck looks for secret-dependent branches and calls. It does not look for
// the other ways to leak:
//
//   - A memory index that depends on a secret is fine to it, if the compiler
//     emits no bounds check. A variable-time instruction such as a divide is
//     fine too.
//   - It trusts the names. A parameter that starts with lambda, or that a
//     //faest:public line lists, is public, and so are all fields of a listed
//     struct. A local variable that a method with a pointer receiver changes
//     through an implicit address is taken to keep its first value.
//
// A function annotated //faest:ct is checked through its own body, which the
// compiler emits even if every caller inlines it. A copy inlined into a
// function without the annotation is not checked separately; the compiler may
// compile it differently there. Generic functions are rejected, and so is any
// function literal in an annotated function: a closure that the compiler
// inlines would put its branches under the line of whatever statement holds it.
// A range loop is accepted only over an integer bound or over an array
// variable or field, whose evaluation compiles to no branch.
//
// An annotated function that has no Go body, because a .s file implements it,
// may be called from annotated Go functions. The .s scan below is what covers
// its code.
//
// The checker takes the compiler's output as it is. A bounds check, a panic
// call or a call to runtime.memmove in an annotated function is a finding.
//
// # Assembly files
//
// Every .s and .h file below the module, except in _asm and testdata
// directories, is scanned. A line with a conditional branch of amd64, arm64 or
// s390x needs a comment "// public: <reason>" or "/* public: <reason> */" on the
// same line.
//
// The scan reads the text of each line and expands no macro. On a #define
// line it looks at every token, so a branch mnemonic that the macro body
// spells out is found where the macro is defined. A mnemonic that a macro
// receives as an argument, as in BR(JNE, x), is not found.
//
// A // comment that ends in a backslash is a finding, whatever it says. The
// assembler reads the backslash as part of the comment, ends the macro there
// and drops the lines that follow. Use /* */ for a comment before a line
// continuation.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

const (
	exitFindings = 1
	exitUsage    = 2
)

var errUsage = errors.New("usage")

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// config is the command line.
type config struct {
	dir   string
	archs []string
	tags  []string
}

// run is main, with the arguments and the streams as parameters. It returns
// the exit status.
func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("ctcheck", flag.ContinueOnError)
	flags.SetOutput(stderr)

	dir := flags.String("dir", "..", "the module to check")
	archs := flags.String("arch", "amd64,arm64,s390x", "comma-separated GOARCH values; GOOS is linux")
	tags := flags.String("tags", "", "comma-separated build tags")

	err := flags.Parse(args)
	if err != nil {
		return exitUsage
	}

	cfg := config{dir: *dir, archs: splitList(*archs), tags: splitList(*tags)}

	res, err := check(cfg)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "ctcheck:", err)

		return exitUsage
	}

	for _, f := range res.findings {
		_, _ = fmt.Fprintln(stdout, f)
	}

	_, _ = fmt.Fprintf(stdout, "ctcheck: %d findings; checked %d functions on %s and %d assembly files\n",
		len(res.findings), res.funcs, strings.Join(cfg.archs, ", "), res.sfiles)

	if len(res.findings) > 0 {
		return exitFindings
	}

	return 0
}

// splitList splits a comma-separated flag value.
func splitList(list string) []string {
	var out []string

	for item := range strings.SplitSeq(list, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}

	return out
}

// result is what check found.
type result struct {
	findings []finding
	funcs    int // annotated functions
	sfiles   int
	seen     map[finding]bool
}

// add records findings, leaving out one that an earlier architecture already
// reported.
func (r *result) add(found ...finding) {
	for _, f := range found {
		if !r.seen[f] {
			r.seen[f] = true
			r.findings = append(r.findings, f)
		}
	}
}

// check runs every check on the module at cfg.dir.
func check(cfg config) (*result, error) {
	root, err := filepath.Abs(cfg.dir)
	if err == nil {
		root, err = filepath.EvalSymlinks(root)
	}

	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", cfg.dir, err)
	}

	modPath, err := modulePath(root)
	if err != nil {
		return nil, err
	}

	res := &result{findings: nil, funcs: 0, sfiles: 0, seen: map[finding]bool{}}

	for _, arch := range cfg.archs {
		src, err := loadSource(root, modPath, arch, cfg.tags)
		if err != nil {
			return nil, err
		}

		listing, err := compile(root, modPath, arch, cfg.tags)
		if err != nil {
			return nil, err
		}

		res.funcs = max(res.funcs, len(src.funcs))
		res.add(src.problems...)
		res.add(checkArch(root, arch, src, listing)...)
	}

	files, found, err := checkSFiles(root)
	if err != nil {
		return nil, err
	}

	res.sfiles = files
	res.add(found...)

	if res.funcs == 0 && files == 0 {
		return nil, fmt.Errorf("%s has no //faest:ct function and no .s file: %w", root, errUsage)
	}

	return res, nil
}

// checkArch checks every annotated function against the listing of one GOARCH.
func checkArch(root, arch string, src *source, listing map[string]*function) []finding {
	checker := &checker{arch: arch, src: src, root: root}

	names := make([]string, 0, len(src.funcs))
	for name := range src.funcs {
		names = append(names, name)
	}

	sort.Strings(names)

	var out []finding

	for _, name := range names {
		if src.asm[name] {
			continue
		}

		body := listing[name]
		if body == nil {
			out = append(out, finding{
				fn: name, arch: arch, instr: "", pos: src.funcs[name],
				why: "no function body in the compiler output, so there is nothing to check; is it implemented in assembly?",
			})

			continue
		}

		out = append(out, checker.check(name, body)...)
	}

	return out
}

// modulePath returns the module path of the module at root.
func modulePath(root string) (string, error) {
	cmd := exec.CommandContext(context.Background(), "go", "list", "-m")
	cmd.Dir = root

	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("go list -m in %s: %w", root, err)
	}

	return strings.TrimSpace(string(out)), nil
}

// compile builds the module for linux/arch and returns the functions of the
// compiler's assembly listing. The go command replays the listing from its
// cache, so a repeated run needs no recompilation.
func compile(root, modPath, arch string, tags []string) (map[string]*function, error) {
	args := []string{"build", "-gcflags=" + modPath + "/...=-S"}
	if len(tags) > 0 {
		args = append(args, "-tags", strings.Join(tags, ","))
	}

	args = append(args, "./...")

	//nolint:gosec // The arguments are the tool's own flags.
	cmd := exec.CommandContext(context.Background(), "go", args...)
	cmd.Dir = root

	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0")

	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("go build for %s: %w\n%s", arch, err, out)
	}

	return parseListing(string(out)), nil
}
