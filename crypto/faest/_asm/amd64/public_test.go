package main

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.dw1.io/x/crypto/faest/internal/cpu" //nolint:depguard // depguard has no allowlist without a config
)

// postCase is one input of postProcess: it either gives want or fails with
// err.
type postCase struct {
	name string
	src  string
	want string
	err  error
}

func accepts(name, src, want string) postCase {
	return postCase{name: name, src: src, want: want, err: nil}
}

func rejects(name, src string, err error) postCase {
	return postCase{name: name, src: src, want: "", err: err}
}

func TestPostProcess(t *testing.T) {
	t.Parallel()

	const reason = "\t// public: n is a length\n"

	tests := []postCase{
		accepts("reason moves onto the jump",
			"\tTESTQ AX, AX\n"+reason+"\tJNZ   loop\n",
			"\tTESTQ AX, AX\n\tJNZ   loop // public: n is a length\n"),
		accepts("unconditional jump needs no reason", "\tJMP done\n", "\tJMP done\n"),
		accepts("instruction set in the allowlist", "// Requires: AES, AVX\n\tNOP\n", "// Requires: AES, AVX\n\tNOP\n"),
		rejects("bare conditional jump", "\tTESTQ AX, AX\n\tJNZ   loop\n", errBareJump),
		rejects("bare loop instruction", "\tLOOP  again\n", errBareJump),
		rejects("bare jump after a label", "top:\n\tJLS top\n", errBareJump),
		rejects("reason before a plain instruction", reason+"\tADDQ $1, AX\n", errStrayWhy),
		rejects("reason at the end", reason, errStrayWhy),
		rejects("two reasons", reason+reason+"\tJNZ loop\n", errTwoReason),
		rejects("reason without text", "\t// public:\n\tJNZ loop\n", errEmptyWhy),
		rejects("instruction set outside the allowlist", "// Requires: AES, AVX512F\n\tNOP\n", errISA),
		rejects("division", "\tDIVQ CX\n", errDivision),
	}

	for _, tc := range tests { //nolint:varnamelen // test code uses short names
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := postProcess(tc.src, []string{"AES", "AVX", "SSE2"})

			switch {
			case tc.err != nil:
				if !errors.Is(err, tc.err) {
					t.Fatalf("postProcess() error = %v, want %v", err, tc.err)
				}
			case err != nil:
				t.Fatalf("postProcess() error = %v", err)
			case got != tc.want:
				t.Fatalf("postProcess() = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestAllowedISAs checks that the allowlist is the tier's feature list: every
// ISA that the predicate tests is allowed, and the list is the one that
// internal/cpu reports.
func TestAllowedISAs(t *testing.T) {
	t.Parallel()

	got := allowedISAs()
	if want := cpu.AESNI().ISAs(); !slices.Equal(got, want) {
		t.Fatalf("allowedISAs() = %v, want cpu.AESNI().ISAs() = %v", got, want)
	}

	for _, isa := range []string{"AES", "PCLMULQDQ", "BMI2", "POPCNT", "AVX2"} {
		if !slices.Contains(got, isa) {
			t.Errorf("allowedISAs() = %v lacks %s, which the tier predicate tests", got, isa)
		}
	}

	if slices.Contains(got, "AVX512F") {
		t.Errorf("allowedISAs() = %v allows AVX512F", got)
	}
}

// goConst returns the value of the integer constant name in the Go file.
func goConst(t *testing.T, file, name string) int {
	t.Helper()

	parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
	if err != nil {
		t.Fatal(err)
	}

	for _, decl := range parsed.Decls {
		gen, isGen := decl.(*ast.GenDecl)
		if !isGen {
			continue
		}

		for _, spec := range gen.Specs {
			if lit := literalOf(spec, name); lit != nil {
				n, err := strconv.Atoi(lit.Value)
				if err != nil {
					t.Fatal(err)
				}

				return n
			}
		}
	}

	t.Fatalf("%s: no integer constant %s", file, name)

	return 0
}

// literalOf returns the literal that spec assigns to name, or nil.
func literalOf(spec ast.Spec, name string) *ast.BasicLit {
	vs, isValue := spec.(*ast.ValueSpec)
	if !isValue || len(vs.Names) != 1 || vs.Names[0].Name != name || len(vs.Values) != 1 {
		return nil
	}

	lit, _ := vs.Values[0].(*ast.BasicLit)

	return lit
}

// TestScratchSizes checks that the scratch sizes that the generator lays out
// are those that the Go wrappers check for.
func TestScratchSizes(t *testing.T) {
	t.Parallel()

	if got, want := goConst(t, "../../internal/aes/prg_amd64.go", "ScratchAESNI"), scratchAES; got != want {
		t.Errorf("aes.ScratchAESNI = %d, the generator lays out %d", got, want)
	}

	if got, want := goConst(t, "../../internal/gf/gf_amd64.go", "ScratchPCLMUL"), max(scratchGF, scratchVH); got != want {
		t.Errorf("gf.ScratchPCLMUL = %d, the generator lays out %d", got, want)
	}

	if got, want := goConst(t, "../../internal/keccak/keccak_amd64.go", "ScratchAVX2"), scratchKC; got != want {
		t.Errorf("keccak.ScratchAVX2 = %d, the generator lays out %d", got, want)
	}

	if got, want := goConst(t, "../../internal/core/qs_amd64.go", "scratchQS"), scratchQS; got != want {
		t.Errorf("core.scratchQS = %d, the generator lays out %d", got, want)
	}
}

// TestGenerate runs the generator for every unit, as go generate does, and
// compares the output with the committed files. It shows that the GOARCH that
// main sets applies to package loading on a host of another architecture,
// that the -unit flag doesn't collide with avo's, and that Generate returns,
// so the post-pass runs.
func TestGenerate(t *testing.T) {
	t.Parallel()

	if testing.Short() {
		t.Skip("short run: go run takes seconds")
	}

	for unit, committed := range map[string]string{
		"aes":    "../../internal/aes/prg_amd64.s",
		"gf":     "../../internal/gf/gf_amd64.s",
		"core":   "../../internal/core/qs_amd64.s",
		"keccak": "../../internal/keccak/keccak_amd64.s",
		"linalg": "../../internal/linalg/linalg_amd64.s",
	} {
		t.Run(unit, func(t *testing.T) {
			t.Parallel()

			tmp := filepath.Join(t.TempDir(), "out.s")

			//nolint:gosec // fixed arguments
			cmd := exec.CommandContext(t.Context(), "go", "run", ".", "-unit", unit, "-out", tmp)

			got, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("go run: %v\n%s", err, got)
			}

			got, err = os.ReadFile(tmp) //nolint:gosec // a file of the test's own temporary directory
			if err != nil {
				t.Fatal(err)
			}

			want, err := os.ReadFile(committed) //nolint:gosec // a fixed path
			if err != nil {
				t.Fatal(err)
			}

			// The first line names the -out file, which differs.
			if dropHeader(string(got)) != dropHeader(string(want)) {
				t.Errorf("%s is stale: run go generate", committed)
			}
		})
	}
}

// dropHeader drops the first line, the "Code generated by command" header.
func dropHeader(s string) string {
	_, rest, _ := strings.Cut(s, "\n")

	return rest
}
