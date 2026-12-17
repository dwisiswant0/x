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

// runPostCases runs each case through postProcess with the allowlist isas.
func runPostCases(t *testing.T, isas []string, tests []postCase) {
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

// TestPostProcess runs the cases against an allowlist with AVX512F, which
// lets a unit use any register. TestPostProcessVEXOnly covers one without.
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
		rejects("instruction set outside the allowlist", "// Requires: AES, VAES\n\tNOP\n", errISA),
		rejects("division", "\tDIVQ CX\n", errDivision),
		accepts("VZEROUPPER before the return of zmm code",
			"TEXT ·f(SB), NOSPLIT, $0-8\n\tVPXORQ Z1, Z2, Z3\n\tVZEROUPPER\n\tRET\n",
			"TEXT ·f(SB), NOSPLIT, $0-8\n\tVPXORQ Z1, Z2, Z3\n\tVZEROUPPER\n\tRET\n"),
		accepts("xmm code needs no VZEROUPPER",
			"TEXT ·f(SB), NOSPLIT, $0-8\n\tVPXOR X1, X2, X3\n\tRET\n",
			"TEXT ·f(SB), NOSPLIT, $0-8\n\tVPXOR X1, X2, X3\n\tRET\n"),
		accepts("each function starts clean",
			"TEXT ·f(SB), NOSPLIT, $0-8\n\tVPXOR Y1, Y2, Y3\n\tVZEROUPPER\n\tRET\nTEXT ·g(SB), NOSPLIT, $0-8\n\tRET\n",
			"TEXT ·f(SB), NOSPLIT, $0-8\n\tVPXOR Y1, Y2, Y3\n\tVZEROUPPER\n\tRET\nTEXT ·g(SB), NOSPLIT, $0-8\n\tRET\n"),
		rejects("return of ymm code without VZEROUPPER",
			"TEXT ·f(SB), NOSPLIT, $0-8\n\tVPXOR Y1, Y2, Y3\n\tRET\n", errDirtyUpper),
		rejects("return of zmm code after another instruction",
			"TEXT ·f(SB), NOSPLIT, $0-8\n\tVMOVDQU64 Z1, (AX)\n\tVZEROUPPER\n\tMOVQ AX, BX\n\tRET\n", errDirtyUpper),
		rejects("label between VZEROUPPER and the return",
			"TEXT ·f(SB), NOSPLIT, $0-8\n\tVPXORQ Z1, Z2, Z3\n\tVZEROUPPER\ndone:\n\tRET\n", errDirtyUpper),
		rejects("ymm index of a gather",
			"TEXT ·f(SB), NOSPLIT, $0-8\n\tVPGATHERQD X2, (AX)(Y1*8), X0\n\tRET\n", errDirtyUpper),
		accepts("reason moves onto the mask from a register",
			"\tMOVQ $-1, AX\n\tBZHIQ CX, AX, AX\n"+reason+"\tKMOVQ AX, K1\n",
			"\tMOVQ $-1, AX\n\tBZHIQ CX, AX, AX\n\tKMOVQ AX, K1 // public: n is a length\n"),
		accepts("reason moves onto the mask from memory",
			reason+"\tKMOVW (AX), K2\n", "\tKMOVW (AX), K2 // public: n is a length\n"),
		accepts("mask to mask needs no reason", "\tKMOVW K1, K2\n", "\tKMOVW K1, K2\n"),
		accepts("mask to register needs no reason", "\tKMOVQ K1, AX\n", "\tKMOVQ K1, AX\n"),
		accepts("mask from a register after a label",
			"top:\n"+reason+"top2: KMOVD AX, K3\n", "top:\ntop2: KMOVD AX, K3 // public: n is a length\n"),
		rejects("bare mask from a register", "\tKMOVQ AX, K1\n", errBareMask),
		rejects("bare mask from memory", "\tKMOVB 8(SP), K1\n", errBareMask),
		rejects("reason before a mask to a register", reason+"\tKMOVQ K1, AX\n", errStrayWhy),
		rejects("compare into a mask", "\tVPCMPEQQ Z1, Z2, K1\n", errVectorMask),
		rejects("unsigned compare into a mask", "\tVPCMPUB $1, Z1, Z2, K1\n", errVectorMask),
		rejects("float compare into a mask", "\tVCMPPD $1, Z1, Z2, K1\n", errVectorMask),
		rejects("test into a mask", "\tVPTESTMD Z1, Z2, K1\n", errVectorMask),
		rejects("negated test into a mask", "\tVPTESTNMQ Z1, Z2, K1\n", errVectorMask),
		rejects("sign bits into a mask", "\tVPMOVB2M Z1, K1\n", errVectorMask),
		rejects("class test into a mask", "\tVFPCLASSPDX $1, X1, K1\n", errVectorMask),
		rejects("256-bit class test into a mask", "\tVFPCLASSPDY $1, Y1, K1\n", errVectorMask),
		rejects("512-bit class test into a mask", "\tVFPCLASSPDZ $1, Z1, K1\n", errVectorMask),
		rejects("broadcast class test into a mask", "\tVFPCLASSPDZ.BCST $1, (AX), K1\n", errVectorMask),
		rejects("broadcast compare into a mask", "\tVPCMPQ.BCST $1, (AX), Z1, K1\n", errVectorMask),
		rejects("broadcast equality into a mask", "\tVPCMPEQQ.BCST (AX), Z1, K1\n", errVectorMask),
		rejects("broadcast test into a mask", "\tVPTESTMD.BCST (AX), Z1, K1\n", errVectorMask),
		rejects("float compare with SAE into a mask", "\tVCMPPD.SAE $1, Z1, Z2, K1\n", errVectorMask),
		rejects("scalar compare with SAE into a mask", "\tVCMPSD.SAE $1, X1, X2, K1\n", errVectorMask),
		rejects("bit shuffle into a mask", "\tVPSHUFBITQMB Z1, Z2, K1\n", errVectorMask),
		rejects("compare into a mask under a write mask", "\tVPCMPEQQ Z1, Z2, K2, K1\n", errVectorMask),
		rejects("compare into a mask after a label", "top: VPCMPEQQ Z1, Z2, K1\n", errVectorMask),
		rejects("compare into a mask with a comment", "\tVPCMPEQQ Z1, Z2, K1 // not a reason\n", errVectorMask),
		accepts("mask into a vector", "\tVPMOVM2B K1, Z1\n", "\tVPMOVM2B K1, Z1\n"),
		accepts("integer move that isn't a compare", "\tVPMOVZXBD X1, Y1\n", "\tVPMOVZXBD X1, Y1\n"),
		accepts("compare into a vector", "\tVPCMPEQB Y1, Y2, Y3\n", "\tVPCMPEQB Y1, Y2, Y3\n"),
		accepts("greater-than into a vector", "\tVPCMPGTD X1, X2, X3\n", "\tVPCMPGTD X1, X2, X3\n"),
		accepts("float compare into a vector", "\tVCMPPD $1, Y1, Y2, Y3\n", "\tVCMPPD $1, Y1, Y2, Y3\n"),
		accepts("string compare into a register", "\tVPCMPISTRI $0, X1, X2\n", "\tVPCMPISTRI $0, X1, X2\n"),
		accepts("mask to memory", "\tKMOVW K1, (AX)\n", "\tKMOVW K1, (AX)\n"),
		accepts("mask to a register without a size", "\tKMOVW K1, AX\n", "\tKMOVW K1, AX\n"),
		accepts("mask logic", "\tKANDW K1, K2, K3\n", "\tKANDW K1, K2, K3\n"),
		accepts("mask shift", "\tKSHIFTLW $1, K1, K2\n", "\tKSHIFTLW $1, K1, K2\n"),
		accepts("masked store", "\tVMOVDQU64 Z1, K1, (AX)\n", "\tVMOVDQU64 Z1, K1, (AX)\n"),
		accepts("masked load", "\tVMOVDQU64 (AX), K1, Z1\n", "\tVMOVDQU64 (AX), K1, Z1\n"),
		accepts("masked load with zeroing", "\tVMOVDQU64.Z (AX), K1, Z1\n", "\tVMOVDQU64.Z (AX), K1, Z1\n"),
		accepts("gather", "\tVPGATHERDD (AX)(Z1*4), K1, Z2\n", "\tVPGATHERDD (AX)(Z1*4), K1, Z2\n"),
		accepts("scatter", "\tVPSCATTERDD Z1, K1, (AX)(Z2*4)\n", "\tVPSCATTERDD Z1, K1, (AX)(Z2*4)\n"),
		rejects("bare word mask from a register", "\tKMOVW AX, K1\n", errBareMask),
		rejects("bare word mask from memory", "\tKMOVW (AX), K1\n", errBareMask),
	}

	runPostCases(t, []string{"AES", "AVX", "AVX512F", "SSE2"}, tests)
}

// TestPostProcessVEXOnly checks that a unit without AVX512F in its allowlist
// rejects every register that only EVEX can name, and accepts the ones that
// VEX can.
func TestPostProcessVEXOnly(t *testing.T) {
	t.Parallel()

	tests := []postCase{
		accepts("xmm and ymm up to 15", "\tVAESENC Y15, Y0, Y14\n\tVPXOR X15, X0, X1\n",
			"\tVAESENC Y15, Y0, Y14\n\tVPXOR X15, X0, X1\n"),
		accepts("a memory operand", "\tVAESENC 16(AX)(CX*1), Y1, Y2\n", "\tVAESENC 16(AX)(CX*1), Y1, Y2\n"),
		accepts("general registers and a label", "top:\tMOVQ R15, R8\n", "top:\tMOVQ R15, R8\n"),
		accepts("a register named in a comment", "\tNOP // X16 and K1\n", "\tNOP // X16 and K1\n"),
		accepts("a register named in a directive", "TEXT ·Z0(SB), NOSPLIT, $0-8\n", "TEXT ·Z0(SB), NOSPLIT, $0-8\n"),
		rejects("xmm 16", "\tVPXOR X16, X0, X1\n", errEVEX),
		rejects("xmm 31 as the destination", "\tVPXOR X0, X1, X31\n", errEVEX),
		rejects("ymm 16", "\tVAESENC Y16, Y1, Y2\n", errEVEX),
		rejects("ymm 29 in the middle", "\tVAESENC Y1, Y29, Y2\n", errEVEX),
		rejects("zmm 0", "\tVPXORQ Z0, Z1, Z2\n", errEVEX),
		rejects("zmm 31", "\tVMOVDQU64 Z31, (AX)\n", errEVEX),
		rejects("opmask", "\tKMOVW K1, K2\n", errEVEX),
		rejects("opmask 0 as a write mask", "\tVMOVDQU64 Y1, K0, (AX)\n", errEVEX),
		rejects("ymm 16 as a gather index", "\tVPGATHERDD (AX)(Y16*4), X1, X2\n", errEVEX),
		rejects("after a label", "top:\tVPXOR X20, X0, X1\n", errEVEX),
	}

	runPostCases(t, []string{"AES", "AVX", "AVX2", "SSE2", "VAES"}, tests)
}

// TestUnitsUseTheirTiersPredicate checks that each generated file takes the
// instruction sets of the predicate of the narrowest tier that uses it. An
// AVX-512 instruction in an aesni file would fault on a CPU that has AVX2 but
// not AVX-512, and a VAES instruction in a file that the aesni_avx512 tier
// uses would fault on a CPU that has AVX-512 but not VAES.
func TestUnitsUseTheirTiersPredicate(t *testing.T) {
	t.Parallel()

	owner := map[string]cpu.Set{
		"internal/aes/prg_amd64.s":              cpu.AESNI(),
		"internal/aes/prg_vaes_avx2_amd64.s":    cpu.VAESAVX2(),
		"internal/aes/prg_avx512_amd64.s":       cpu.AVX512(),
		"internal/gf/gf_amd64.s":                cpu.AESNI(),
		"internal/gf/gf_avx512_amd64.s":         cpu.AVX512(),
		"internal/linalg/linalg_amd64.s":        cpu.AESNI(),
		"internal/linalg/linalg_avx512_amd64.s": cpu.AVX512(),
		"internal/core/qs_amd64.s":              cpu.AESNI(),
		"internal/core/qs_avx512_amd64.s":       cpu.AVX512(),
		"internal/keccak/keccak_amd64.s":        cpu.AESNI(),
		"internal/keccak/keccak_avx512_amd64.s": cpu.AESNIAVX512(),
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

	if slices.Contains(cpu.AESNI().ISAs(), "AVX512F") {
		t.Errorf("cpu.AESNI().ISAs() allows AVX512F")
	}

	if slices.Contains(cpu.AESNIAVX512().ISAs(), "VAES") {
		t.Errorf("cpu.AESNIAVX512().ISAs() allows VAES")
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

	vaesFile := "../../internal/aes/prg_vaes_avx2_amd64.go"
	if got, want := goConst(t, vaesFile, "ScratchVAESAVX2"), scratchAESAVX2; got != want {
		t.Errorf("aes.ScratchVAESAVX2 = %d, the generator lays out %d", got, want)
	}

	if got, want := goConst(t, "../../internal/aes/prg_avx512_amd64.go", "ScratchAVX512"), scratchAES512; got != want {
		t.Errorf("aes.ScratchAVX512 = %d, the generator lays out %d", got, want)
	}

	if got, want := goConst(t, "../../internal/gf/gf_amd64.go", "ScratchPCLMUL"), max(scratchGF, scratchVH); got != want {
		t.Errorf("gf.ScratchPCLMUL = %d, the generator lays out %d", got, want)
	}

	if got, want := goConst(t, "../../internal/gf/gf_avx512_amd64.go", "ScratchAVX512"), scratchGFAVX512; got != want {
		t.Errorf("gf.ScratchAVX512 = %d, the generator lays out %d", got, want)
	}

	linalgFile := "../../internal/linalg/linalg_avx512_amd64.go"
	if got, want := goConst(t, linalgFile, "ScratchAVX512"), scratchLift512; got != want {
		t.Errorf("linalg.ScratchAVX512 = %d, the generator lays out %d", got, want)
	}

	if got, want := goConst(t, "../../internal/keccak/keccak_amd64.go", "ScratchAVX2"), scratchKC; got != want {
		t.Errorf("keccak.ScratchAVX2 = %d, the generator lays out %d", got, want)
	}

	if got, want := goConst(t, "../../internal/keccak/keccak_avx512_amd64.go", "ScratchAVX512"), scratchKC8; got != want {
		t.Errorf("keccak.ScratchAVX512 = %d, the generator lays out %d", got, want)
	}

	if got, want := goConst(t, "../../internal/core/qs_amd64.go", "scratchQS"), scratchQS; got != want {
		t.Errorf("core.scratchQS = %d, the generator lays out %d", got, want)
	}

	if got, want := goConst(t, "../../internal/core/qs_avx512_amd64.go", "scratchQS512"), scratchQS512; got != want {
		t.Errorf("core.scratchQS512 = %d, the generator lays out %d", got, want)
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
