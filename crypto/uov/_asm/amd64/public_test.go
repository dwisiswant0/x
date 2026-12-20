package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.dw1.io/x/crypto/uov/internal/cpu" //nolint:depguard // depguard has no allowlist without a config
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

// TestPostProcess runs the cases against the allowlist of the avx2 tier.
func TestPostProcess(t *testing.T) {
	t.Parallel()

	const reason = "\t// public: n is a length\n"

	tests := []postCase{
		accepts("reason moves onto the jump",
			"\tTESTQ AX, AX\n"+reason+"\tJNZ   loop\n",
			"\tTESTQ AX, AX\n\tJNZ   loop // public: n is a length\n"),
		accepts("unconditional jump needs no reason", "\tJMP done\n", "\tJMP done\n"),
		accepts("instruction set in the allowlist", "// Requires: AVX, AVX2\n\tNOP\n", "// Requires: AVX, AVX2\n\tNOP\n"),
		rejects("bare conditional jump", "\tTESTQ AX, AX\n\tJNZ   loop\n", errBareJump),
		rejects("bare loop instruction", "\tLOOP  again\n", errBareJump),
		rejects("bare jump after a label", "top:\n\tJLS top\n", errBareJump),
		rejects("reason before a plain instruction", reason+"\tADDQ $1, AX\n", errStrayWhy),
		rejects("reason at the end", reason, errStrayWhy),
		rejects("two reasons", reason+reason+"\tJNZ loop\n", errTwoReason),
		rejects("reason without text", "\t// public:\n\tJNZ loop\n", errEmptyWhy),
		rejects("instruction set outside the allowlist", "// Requires: AVX2, AVX512F\n\tNOP\n", errISA),
		rejects("division", "\tDIVQ CX\n", errDivision),
	}

	runPostCases(t, tests)
}

// TestPostProcessRegisters covers the checks of the registers that the code uses.
func TestPostProcessRegisters(t *testing.T) {
	t.Parallel()

	tests := []postCase{
		accepts("VZEROUPPER before the return of ymm code",
			"TEXT ·f(SB), NOSPLIT, $0-8\n\tVPXOR Y1, Y2, Y3\n\tVZEROUPPER\n\tRET\n",
			"TEXT ·f(SB), NOSPLIT, $0-8\n\tVPXOR Y1, Y2, Y3\n\tVZEROUPPER\n\tRET\n"),
		accepts("xmm code needs no VZEROUPPER",
			"TEXT ·f(SB), NOSPLIT, $0-8\n\tVPXOR X1, X2, X3\n\tRET\n",
			"TEXT ·f(SB), NOSPLIT, $0-8\n\tVPXOR X1, X2, X3\n\tRET\n"),
		accepts("each function starts clean",
			"TEXT ·f(SB), NOSPLIT, $0-8\n\tVPXOR Y1, Y2, Y3\n\tVZEROUPPER\n\tRET\nTEXT ·g(SB), NOSPLIT, $0-8\n\tRET\n",
			"TEXT ·f(SB), NOSPLIT, $0-8\n\tVPXOR Y1, Y2, Y3\n\tVZEROUPPER\n\tRET\nTEXT ·g(SB), NOSPLIT, $0-8\n\tRET\n"),
		rejects("return of ymm code without VZEROUPPER",
			"TEXT ·f(SB), NOSPLIT, $0-8\n\tVPXOR Y1, Y2, Y3\n\tRET\n", errDirtyUpper),
		rejects("return of ymm code after another instruction",
			"TEXT ·f(SB), NOSPLIT, $0-8\n\tVMOVDQU Y1, (AX)\n\tVZEROUPPER\n\tMOVQ AX, BX\n\tRET\n", errDirtyUpper),
		rejects("label between VZEROUPPER and the return",
			"TEXT ·f(SB), NOSPLIT, $0-8\n\tVPXOR Y1, Y2, Y3\n\tVZEROUPPER\ndone:\n\tRET\n", errDirtyUpper),
		rejects("ymm 16", "\tVPXOR Y16, Y0, Y1\n", errEVEX),
		accepts("xmm and ymm up to 15", "\tVPSHUFB Y15, Y0, Y14\n\tVPXOR X15, X0, X1\n",
			"\tVPSHUFB Y15, Y0, Y14\n\tVPXOR X15, X0, X1\n"),
		accepts("a memory operand", "\tVPSHUFB 16(AX)(CX*1), Y1, Y2\n", "\tVPSHUFB 16(AX)(CX*1), Y1, Y2\n"),
		accepts("general registers and a label", "top:\tMOVQ R15, R8\n", "top:\tMOVQ R15, R8\n"),
		accepts("a register named in a comment", "\tNOP // X16 and K1\n", "\tNOP // X16 and K1\n"),
		accepts("a register named in a directive", "TEXT ·Z0(SB), NOSPLIT, $0-8\n", "TEXT ·Z0(SB), NOSPLIT, $0-8\n"),
		rejects("xmm 16", "\tVPXOR X16, X0, X1\n", errEVEX),
		rejects("xmm 31 as the destination", "\tVPXOR X0, X1, X31\n", errEVEX),
		rejects("ymm 29 in the middle", "\tVPSHUFB Y1, Y29, Y2\n", errEVEX),
		rejects("zmm 0", "\tVPXORQ Z0, Z1, Z2\n", errEVEX),
		rejects("opmask", "\tKMOVW K1, K2\n", errEVEX),
		rejects("opmask 0 as a write mask", "\tVMOVDQU64 Y1, K0, (AX)\n", errEVEX),
		rejects("after a label", "top:\tVPXOR X20, X0, X1\n", errEVEX),
	}

	runPostCases(t, tests)
}

// TestPostProcessAVX512 covers the registers of a unit with AVX512F, which has
// no AVX512VL: zmm is allowed, and the registers that need more are not.
func TestPostProcessAVX512(t *testing.T) {
	t.Parallel()

	const (
		clean = "TEXT ·f(SB), NOSPLIT, $0-8\n\tVPXORQ Z0, Z1, Z31\n\tVZEROUPPER\n\tRET\n"
		dirty = "TEXT ·f(SB), NOSPLIT, $0-8\n\tVMOVDQU64 Z0, (AX)\n\tRET\n"
	)

	tests := []postCase{
		accepts("zmm 0 to 31", clean, clean),
		accepts("a zmm register in a memory form", "\tVMOVDQU64 (AX), Z15\n", "\tVMOVDQU64 (AX), Z15\n"),
		accepts("ymm up to 15", "\tVGF2P8MULB Y15, Y0, Y14\n", "\tVGF2P8MULB Y15, Y0, Y14\n"),
		rejects("return of zmm code without VZEROUPPER", dirty, errDirtyUpper),
		rejects("return of zmm code after another instruction",
			"TEXT ·f(SB), NOSPLIT, $0-8\n\tVPXORQ Z0, Z1, Z2\n\tVZEROUPPER\n\tMOVQ AX, BX\n\tRET\n", errDirtyUpper),
		rejects("ymm 16 without AVX512VL", "\tVPXOR Y16, Y0, Y1\n", errEVEX),
		rejects("xmm 31 without AVX512VL", "\tVPXOR X0, X1, X31\n", errEVEX),
		rejects("opmask 1", "\tKMOVW K1, K2\n", errEVEX),
		rejects("opmask 0 as a write mask", "\tVMOVDQU64 Z1, K0, (AX)\n", errEVEX),
		rejects("opmask after a label", "top:\tKMOVQ K7, AX\n", errEVEX),
	}

	runPostCasesWith(t, cpu.AVX512().ISAs(), tests)
}

// TestPostProcessVL checks that an allowlist with AVX512VL covers the extra
// registers of ymm and xmm, and still refuses an opmask.
func TestPostProcessVL(t *testing.T) {
	t.Parallel()

	isas := append(cpu.AVX512().ISAs(), "AVX512VL")
	tests := []postCase{
		accepts("ymm 16", "\tVPXOR Y16, Y0, Y1\n", "\tVPXOR Y16, Y0, Y1\n"),
		rejects("opmask", "\tKMOVW K1, K2\n", errEVEX),
	}

	runPostCasesWith(t, isas, tests)
}

// runPostCases runs each case through postProcess with the allowlist of the
// avx2 tier.
func runPostCases(t *testing.T, tests []postCase) {
	t.Helper()

	runPostCasesWith(t, cpu.AVX2().ISAs(), tests)
}

// runPostCasesWith runs each case through postProcess with the allowlist isas.
func runPostCasesWith(t *testing.T, isas []string, tests []postCase) {
	t.Helper()

	for _, tc := range tests { //nolint:varnamelen // test code uses short names
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := postProcess(tc.src, isas)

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

// TestUnitsUseTheirTiersPredicate checks that each generated file takes the
// instruction sets of the predicate of the narrowest tier that uses it. An
// instruction of another set in an avx2 file would fault on a CPU that runs
// the tier without it, and so would one of AVX-512 in a gfni file.
func TestUnitsUseTheirTiersPredicate(t *testing.T) {
	t.Parallel()

	owner := map[string]cpu.Set{
		"internal/gf/avx2_amd64.s":   cpu.AVX2(),
		"internal/gf/gfni_amd64.s":   cpu.GFNI(),
		"internal/gf/avx512_amd64.s": cpu.AVX512(),
	}

	for name, file := range units {
		set, ok := owner[file.path]
		if !ok {
			t.Errorf("unit %s: %s has no expected tier; add it to this test", name, file.path)

			continue
		}

		if !slices.Equal(file.isas, set.ISAs()) {
			t.Errorf("unit %s: the ISAs are %v, want %v", name, file.isas, set.ISAs())
		}
	}

	if len(units) != len(owner) {
		t.Errorf("%d units, but the test expects %d generated files", len(units), len(owner))
	}

	for name, set := range map[string]cpu.Set{"AVX2": cpu.AVX2(), "GFNI": cpu.GFNI()} {
		if slices.Contains(set.ISAs(), "AVX512F") {
			t.Errorf("cpu.%s().ISAs() allows AVX512F", name)
		}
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

	for unit, file := range units {
		committed := filepath.Join("..", "..", file.path)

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
