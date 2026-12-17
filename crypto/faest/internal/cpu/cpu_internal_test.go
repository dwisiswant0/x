package cpu

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"

	xcpu "golang.org/x/sys/cpu" //nolint:depguard // depguard has no allowlist without a config
)

// childEnv makes the test binary print the tier predicate and exit, which
// TestGODEBUGDisablesTier uses to read the predicate under another GODEBUG.
const childEnv = "FAEST_CPU_TEST_CHILD"

// Tier names, as libfaest spells them.
const (
	tierAESNI   = "aesni"
	tierNEONAES = "neon_aes"
)

func TestMain(m *testing.M) {
	if os.Getenv(childEnv) != "" {
		set, _ := archSet()

		_, err := fmt.Fprintf(os.Stdout, "usable=%t\n", set.Usable())
		if err != nil {
			os.Exit(1)
		}

		return
	}

	os.Exit(m.Run())
}

// archSet returns the tier set for the running architecture. It reports false
// where no accelerated tier exists.
func archSet() (Set, bool) {
	var none Set

	switch runtime.GOARCH {
	case "amd64":
		return AESNI(), true
	case "arm64":
		return NEONAES(), true
	}

	return none, false
}

func TestUsableMatchesXSys(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		set  Set
		want bool
	}{
		{
			tierAESNI, AESNI(),
			xcpu.X86.HasAES && xcpu.X86.HasPCLMULQDQ && xcpu.X86.HasBMI2 && xcpu.X86.HasPOPCNT && xcpu.X86.HasAVX2,
		},
		{tierNEONAES, NEONAES(), xcpu.ARM64.HasAES && xcpu.ARM64.HasPMULL},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := test.set.Usable(); got != test.want {
				t.Errorf("Usable() = %t, want %t", got, test.want)
			}
		})
	}

	t.Logf("x86: AES=%t PCLMULQDQ=%t BMI2=%t POPCNT=%t AVX=%t AVX2=%t",
		xcpu.X86.HasAES, xcpu.X86.HasPCLMULQDQ, xcpu.X86.HasBMI2, xcpu.X86.HasPOPCNT,
		xcpu.X86.HasAVX, xcpu.X86.HasAVX2)
	t.Logf("arm64: ASIMD=%t AES=%t PMULL=%t SHA3=%t",
		xcpu.ARM64.HasASIMD, xcpu.ARM64.HasAES, xcpu.ARM64.HasPMULL, xcpu.ARM64.HasSHA3)
}

// TestUsableFollowsEveryFeature clears each feature of a set in turn and
// checks that the predicate turns false, so no feature is left out of it. It
// sets the x/sys flags, which exist on every GOARCH, so it needs no hardware.
//
//nolint:paralleltest // it writes the x/sys feature flags, which parallel tests read
func TestUsableFollowsEveryFeature(t *testing.T) {
	for name, set := range map[string]Set{tierAESNI: AESNI(), tierNEONAES: NEONAES()} {
		t.Run(name, func(t *testing.T) {
			for _, feat := range set.features {
				saved := *feat.has

				t.Cleanup(func() { *feat.has = saved })

				*feat.has = true
			}

			if !set.Usable() {
				t.Fatal("Usable() = false with every feature set")
			}

			for _, feat := range set.features {
				*feat.has = false
				if set.Usable() {
					t.Errorf("Usable() = true with %s cleared", feat.isa)
				}

				*feat.has = true
			}
		})
	}
}

func TestISAs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		set  Set
		want []string
	}{
		{
			tierAESNI, AESNI(),
			[]string{
				"AES", "AVX", "AVX2", "BMI2", "CMOV", "PCLMULQDQ", "POPCNT", "SSE", "SSE2", "SSE3", "SSE4.1", "SSSE3",
			},
		},
		{tierNEONAES, NEONAES(), []string{"AES", "ASIMD", "PMULL"}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got := test.set.ISAs()
			if !slices.Equal(got, test.want) {
				t.Errorf("ISAs() = %q, want %q", got, test.want)
			}

			// A caller must not be able to change the next answer.
			clear(got)

			if again := test.set.ISAs(); !slices.Equal(again, test.want) {
				t.Errorf("ISAs() after the caller cleared a result = %q, want %q", again, test.want)
			}
		})
	}
}

// TestGODEBUGDisablesTier re-runs the test binary with one cpu.<feature>=off
// option at a time and checks that the tier predicate turns false. x/sys reads
// GODEBUG when the program starts (cpu.go, processOptions), so a child
// process is the only way to test it. The option name is the lower-case ISA
// name: avx2 and aes in x86's table (cpu_x86.go), aes and pmull in arm64's
// (cpu_arm64.go).
func TestGODEBUGDisablesTier(t *testing.T) {
	t.Parallel()

	set, ok := archSet()
	if !ok {
		t.Skipf("no accelerated tier on %s", runtime.GOARCH)
	}

	// Without GODEBUG the child must report what this process reports, or a
	// false below would only show that the child failed to start.
	t.Run("control", func(t *testing.T) {
		t.Parallel()

		stdout, stderr := runChild(t, "")
		if want := fmt.Sprintf("usable=%t", set.Usable()); stdout != want {
			t.Errorf("child printed %q, want %q (stderr %q)", stdout, want, stderr)
		}
	})

	for _, feat := range set.features {
		option := "cpu." + strings.ToLower(feat.isa)

		t.Run(option, func(t *testing.T) {
			t.Parallel()

			stdout, stderr := runChild(t, option+"=off")
			if stdout != "usable=false" {
				t.Errorf("child printed %q with GODEBUG=%s=off, want %q (stderr %q)",
					stdout, option, "usable=false", stderr)
			}

			// x/sys prints a line for an option it doesn't know, and the
			// tier would stay usable on hardware that has the feature.
			if strings.Contains(stderr, "GODEBUG sys/cpu") {
				t.Errorf("x/sys rejected GODEBUG=%s=off: %q", option, stderr)
			}
		})
	}
}

// runChild runs this test binary as the child of TestMain with the given
// GODEBUG value, and returns its trimmed stdout and stderr.
func runChild(t *testing.T, godebug string) (string, string) {
	t.Helper()

	var stdout, stderr bytes.Buffer

	cmd := exec.CommandContext(t.Context(), os.Args[0]) //nolint:gosec // it re-runs this test binary

	cmd.Env = append(os.Environ(), childEnv+"=1")

	if godebug != "" {
		// The last of two duplicate keys wins in cmd.Env, so this replaces
		// any GODEBUG this process has.
		cmd.Env = append(cmd.Env, "GODEBUG="+godebug)
	}

	cmd.Stdout, cmd.Stderr = &stdout, &stderr

	err := cmd.Run()
	if err != nil {
		t.Fatalf("running the child: %v (stderr %q)", err, stderr.String())
	}

	return strings.TrimSpace(stdout.String()), strings.TrimSpace(stderr.String())
}
