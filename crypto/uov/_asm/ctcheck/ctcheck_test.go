package main

import (
	"bytes"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	amd64 = "amd64"
	s390x = "s390x"
	opJEQ = "JEQ"

	whyBranch = "conditional branch"
	whyLoop   = "loop back-edge"
	whyCall   = "indirect call"

	flagDir = "-dir"
)

// allArchs are the architectures that the command checks by default.
//
//nolint:gochecknoglobals // A fixed list shared by the tests.
var allArchs = []string{amd64, "arm64", s390x}

// byFunc groups the findings by function.
func byFunc(findings []finding) map[string][]finding {
	out := map[string][]finding{}
	for _, f := range findings {
		out[f.fn] = append(out[f.fn], f)
	}

	return out
}

func TestFixture(t *testing.T) {
	t.Parallel()

	res, err := check(config{dir: "testdata/ct", archs: allArchs, tags: nil})
	if err != nil {
		t.Fatal(err)
	}

	found := byFunc(res.findings)
	pass := testFixturePass(t, found)
	fail := testFixtureFail(t, found)

	// The generic function is not counted, and FailUnknownMark is an
	// ordinary function with a bad doc comment.
	if want := len(pass) + len(fail) + 1; res.funcs != want {
		t.Errorf("checked %d functions, want %d", res.funcs, want)
	}

	// These are found in the source, and so once for all architectures. Some
	// of the functions have findings in the listing as well.
	for name, why := range map[string]string{
		"ctfixture/ct.FailGeneric":       "generic functions are not supported",
		"ctfixture/ct.FailUnknownMark":   "//uov:public names no parameter: nothing",
		"ctfixture/ct.FailMisplaced":     "//uov:ct must be the last line of the doc comment",
		"ctfixture/ct.FailHeaderClosure": "function literals are not supported",
	} {
		var got []finding

		for _, f := range found[name] {
			if f.arch == "" {
				got = append(got, f)
			}
		}

		if len(got) != 1 || !strings.Contains(got[0].why, why) {
			t.Errorf("%s: got %v, want one finding in the source with %q", name, got, why)
		}
	}

	// A detached annotation belongs to no function, so its finding names the
	// package.
	detached := byFunc(res.findings)["ctfixture/ct"]
	if len(detached) != 1 || !strings.Contains(detached[0].why, "outside the doc comment of a function") {
		t.Errorf("detached annotation: got %v, want one finding", detached)
	}
}

// testFixturePass checks that the functions that must pass have no finding.
func testFixturePass(t *testing.T, found map[string][]finding) []string {
	t.Helper()

	const pkg = "ctfixture/ct."

	pass := []string{
		pkg + "PassClean",
		pkg + "PassConstLoop",
		pkg + "PassThreeClause",
		pkg + "PassPublicLocal",
		pkg + "PassMarkedLoop",
		pkg + "PassMarkedStruct",
		pkg + "PassCountDown",
		pkg + "PassCallsAnnotated",
		pkg + "PassCallsValueMethod",
		pkg + "passHelper",
		pkg + "passInlined",
		"ctfixture/ct/lib.Mix",
		"ctfixture/ct/lib.(*T).Ptr",
		"ctfixture/ct/lib.T.Val",
	}

	for _, name := range pass {
		if got := found[name]; len(got) > 0 {
			t.Errorf("%s: want no finding, got %v", name, got)
		}
	}

	return pass
}

// testFixtureFail checks that each function that must fail is flagged on
// every architecture, with each reason that its row lists.
func testFixtureFail(t *testing.T, found map[string][]finding) []string {
	t.Helper()

	const noLoop = "no for statement"

	fail := []struct {
		name string
		whys []string
	}{
		{"FailBranch", []string{whyBranch}},
		{"FailLoop", []string{whyLoop}},
		{"FailWhile", []string{whyLoop}},
		{"FailInlinedLoop", []string{whyLoop}},
		{"FailBounds", []string{"runtime.panicBounds"}},
		{"FailCallsPlain", []string{"ctfixture/ct/lib.Plain, which is not //uov:ct"}},
		{"FailFuncValue", []string{whyCall}},
		{"FailInterface", []string{whyCall}},
		// A secret branch inside a constant loop. The compiler can lay it
		// out as a backward branch, which must not pass for a back-edge.
		{"FailBreak", []string{whyBranch, noLoop}},
		{"FailContinue", []string{whyBranch, noLoop}},
		{"FailSecretIfInLoop", []string{whyBranch, noLoop}},
		{"FailGoto", []string{whyBranch, noLoop}},
		{"FailHeaderSecret", []string{whyBranch, whyLoop}},
		// Two ways to pass a secret branch that a doc comment or a function
		// literal can hide.
		{"FailMisplaced", []string{whyBranch}},
		{"FailHeaderClosure", []string{whyLoop}},
	}

	names := make([]string, 0, len(fail))

	for _, test := range fail {
		names = append(names, test.name)

		for _, why := range test.whys {
			var archs []string

			for _, f := range found["ctfixture/ct."+test.name] {
				if strings.Contains(f.why, why) && !slices.Contains(archs, f.arch) {
					archs = append(archs, f.arch)
				}
			}

			slices.Sort(archs)

			if !slices.Equal(archs, allArchs) {
				t.Errorf("%s: flagged %q on %v, want %v", test.name, why, archs, allArchs)
			}
		}
	}

	return names
}

func TestClean(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer

	if status := run([]string{flagDir, "testdata/clean"}, &stdout, &stderr); status != 0 {
		t.Fatalf("status %d\n%s%s", status, stdout.String(), stderr.String())
	}

	const want = "ctcheck: 0 findings; checked 2 functions on amd64, arm64, s390x and 0 assembly files\n"
	if stdout.String() != want {
		t.Errorf("output %q, want %q", stdout.String(), want)
	}
}

// TestOtherModule checks a module that imports a package from another module,
// which only the checked module's go.mod can resolve.
func TestOtherModule(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer

	if status := run([]string{flagDir, "testdata/deps"}, &stdout, &stderr); status != 0 {
		t.Fatalf("status %d\n%s%s", status, stdout.String(), stderr.String())
	}

	if !strings.Contains(stdout.String(), "ctcheck: 0 findings") {
		t.Errorf("output %q lacks 0 findings", stdout.String())
	}
}

func TestExitStatus(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		args   []string
		status int
		out    string
	}{
		{"findings", []string{flagDir, "testdata/asm", "-arch", amd64}, 1, "3 findings"},
		{"no module", []string{flagDir, "testdata/missing"}, 2, ""},
		{"bad flag", []string{"-nope"}, 2, ""},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer

			if status := run(test.args, &stdout, &stderr); status != test.status {
				t.Errorf("status %d, want %d\n%s%s", status, test.status, stdout.String(), stderr.String())
			}

			if !strings.Contains(stdout.String(), test.out) {
				t.Errorf("output %q lacks %q", stdout.String(), test.out)
			}
		})
	}
}

func TestSFiles(t *testing.T) {
	t.Parallel()

	res, err := check(config{dir: "testdata/asm", archs: []string{amd64}, tags: nil})
	if err != nil {
		t.Fatal(err)
	}

	// Unmarked has the bare JEQ on line 8; Marked and the second macro have a
	// reason. The first macro of the header has none. SKIP_BLOCK keeps its
	// code and has a reason in a block comment. In SKIP_SWALLOWED a line
	// comment ends in a backslash, which the assembler reads as the end of the
	// macro whatever the comment says.
	got := make([]string, 0, len(res.findings))

	for _, f := range res.findings {
		got = append(got, strings.TrimSpace(f.instr+" at "+f.pos))
	}

	want := []string{"JEQ at asm_amd64.s:8", "JEQ at macros_amd64.h:2", "at macros_amd64.h:10"}
	if !slices.Equal(got, want) || res.sfiles != 2 {
		t.Errorf("got %v in %d files, want %v in 2 files", got, res.sfiles, want)
	}

	// Marked has no Go body, which is no finding.
	if res.funcs != 1 {
		t.Errorf("checked %d annotated functions, want 1", res.funcs)
	}
}

func TestBranchesIn(t *testing.T) {
	t.Parallel()

	tests := []struct {
		line string
		want []string
	}{
		{"\tJEQ done", []string{opJEQ}},
		{"\tJMP done", nil},
		{"loop: JNE loop", []string{"JNE"}},
		{"\tMOVQ AX, BX; JLS out", []string{"JLS"}},
		{"\tBEQ done", []string{"BEQ"}},
		{"\tCBNZ R0, done", []string{"CBNZ"}},
		{"\tTBZ $3, R1, done", []string{"TBZ"}},
		{"\tCMPUBGE R1, R2, done", []string{"CMPUBGE"}},
		{"\tCLGIJ $4, R1, $64, done", []string{"CLGIJ"}},
		{"\tBRCTG R1, done", []string{"BRCTG"}},
		{"#define BR JEQ done \\", []string{opJEQ}},
		{"#include \"textflag.h\"", nil},
		{"\tMOVQ JEQ+0(FP), AX", nil},
		{"\tBFI $1, R1, $2, R3", nil},
		{"\tRET", nil},
		{"", nil},
	}

	for _, test := range tests {
		t.Run(test.line, func(t *testing.T) {
			t.Parallel()

			if got := branchesIn(test.line); !slices.Equal(got, test.want) {
				t.Errorf("got %v, want %v", got, test.want)
			}
		})
	}
}

// listingTest is a listing that the compiler didn't write, for the parts of
// the contract that no fixture exercises on every architecture.
type listingTest struct {
	name    string
	arch    string
	listing string
	want    []string // substrings of the findings, in order
}

func runListingTests(t *testing.T, tests []listingTest) {
	t.Helper()

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			chk := &checker{
				arch: test.arch,
				src: &source{
					root:     "/other",
					funcs:    map[string]string{"m.F": ""},
					asm:      map[string]bool{},
					loops:    map[string][]loop{},
					problems: nil,
				},
				root: "/other",
			}

			fn := parseListing(test.listing)["m.F"]
			if fn == nil {
				t.Fatal("no function in the listing")
			}

			got := chk.check("m.F", fn)
			if len(got) != len(test.want) {
				t.Fatalf("got %v, want findings with %q", got, test.want)
			}

			for i, want := range test.want {
				if !strings.Contains(got[i].String(), want) {
					t.Errorf("finding %d is %q, want it to contain %q", i, got[i], want)
				}
			}
		})
	}
}

const (
	listHeader = "m.F STEXT size=64 args=0x8 locals=0x8 funcid=0x0\n"
	listStack  = "\t0x0000 00000 (/m/f.go:3)\tCMPQ\tSP, 16(R14)\n" +
		"\t0x0004 00004 (/m/f.go:3)\tJLS\t20\n"
	listBody = "\t0x0006 00006 (/m/f.go:4)\tRET\n"
	listGrow = "\t0x0014 00020 (/m/f.go:3)\tCALL\truntime.morestack_noctxt(SB)\n" +
		"\t0x0019 00025 (/m/f.go:3)\tJMP\t0\n"
)

func TestListingBranches(t *testing.T) {
	t.Parallel()

	// ctcheck prints a file outside the module as an absolute path, which on
	// Windows gains a drive and backslashes.
	file, err := filepath.Abs("/m/f.go")
	if err != nil {
		t.Fatal(err)
	}

	runListingTests(t, []listingTest{
		{"stack check", amd64, listHeader + listStack + listBody + listGrow, nil},
		{
			"morestack without a branch", amd64, listHeader + listBody + listGrow,
			[]string{"runtime.morestack call outside"},
		},
		{
			"stack block that does not return to the entry", amd64,
			listHeader + listStack + listBody + strings.Replace(listGrow, "JMP\t0", "JMP\t6", 1),
			[]string{whyBranch, "runtime.morestack call outside"},
		},
		{
			"forward branch", amd64,
			listHeader + "\t0x0000 00000 (/m/f.go:3)\tJEQ\t6\n" + listBody,
			[]string{"JEQ 6 at " + file + ":3: " + whyBranch},
		},
		{
			"arm64 compare and branch", "arm64",
			listHeader + "\t0x0000 00000 (/m/f.go:3)\tCBZ\tR0, 6\n" + listBody,
			[]string{whyBranch},
		},
		{
			"s390x compare and branch", s390x,
			listHeader + "\t0x0000 00000 (/m/f.go:3)\tCLGIJ\t$4, R1, $64, 6\n" + listBody,
			[]string{whyBranch},
		},
		{
			"back-edge outside any loop", amd64,
			listHeader + "\t0x0000 00000 (/m/f.go:4)\tJLS\t0\n",
			[]string{"no for statement"},
		},
	})
}

func TestListingJumpsAndCalls(t *testing.T) {
	t.Parallel()

	runListingTests(t, []listingTest{
		{"s390x return", s390x, listHeader + "\t0x0000 00000 (/m/f.go:4)\tJMP\tR14\n", nil},
		{"jump through a register", amd64, listHeader + "\t0x0000 00000 (/m/f.go:4)\tJMP\tAX\n", []string{"indirect jump"}},
		{
			"s390x jump through another register", s390x,
			listHeader + "\t0x0000 00000 (/m/f.go:4)\tJMP\tR1\n", []string{"indirect jump"},
		},
		{
			"tail call", amd64,
			listHeader + "\t0x0000 00000 (/m/f.go:4)\tJMP\tm.G(SB)\n",
			[]string{"call to m.G, which is not //uov:ct"},
		},
		{"call to an annotated function", amd64, listHeader + "\t0x0000 00000 (/m/f.go:4)\tCALL\tm.F(SB)\n", nil},
		{"call through a register", amd64, listHeader + "\t0x0000 00000 (/m/f.go:4)\tCALL\tAX\n", []string{whyCall}},
	})
}

func TestPathPrefix(t *testing.T) {
	t.Parallel()

	for path, want := range map[string]string{
		"go.dw1.io/x/crypto/uov/internal/gf": "go.dw1.io/x/crypto/uov/internal/gf",
		"example.com/foo.v2":                 "example.com/foo%2ev2",
		"plain":                              "plain",
	} {
		if got := pathPrefix(path); got != want {
			t.Errorf("pathPrefix(%q) = %q, want %q", path, got, want)
		}
	}
}
