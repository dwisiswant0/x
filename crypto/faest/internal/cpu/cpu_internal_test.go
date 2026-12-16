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

// childEnv makes the test binary print the predicate of the tier that it names
// and exit, which TestGODEBUGDisablesTier uses to read the predicate under
// another GODEBUG. Its value is "<tier>" or "<tier>/<isa>", and the second form
// also prints the tier's feature of that ISA name.
const childEnv = "FAEST_CPU_TEST_CHILD"

// Tier names, as libfaest spells them.
const (
	tierAVX512      = "avx512"
	tierVAESAVX2    = "vaes_avx2"
	tierAESNIAVX512 = "aesni_avx512"
	tierAESNI       = "aesni"
	tierNEONAES     = "neon_aes"
	tierNEONSHA3    = "neon_sha3"
)

func TestMain(m *testing.M) {
	if spec := os.Getenv(childEnv); spec != "" {
		tier, isa, _ := strings.Cut(spec, "/")
		sets, _ := archSets()

		_, err := fmt.Fprintln(os.Stdout, childReport(sets[tier], isa))
		if err != nil {
			os.Exit(1)
		}

		return
	}

	os.Exit(m.Run())
}

// childReport is what the child prints: the predicate of the set and, if the
// set has a feature named isa, the flag of that feature.
func childReport(set Set, isa string) string {
	report := fmt.Sprintf("usable=%t", set.Usable())

	for _, feat := range set.features {
		if feat.isa == isa {
			return fmt.Sprintf("%s has=%t", report, *feat.has)
		}
	}

	return report
}

// archSets returns the tier sets of the running architecture by tier name. It
// reports false where no accelerated tier exists.
func archSets() (map[string]Set, bool) {
	switch runtime.GOARCH {
	case "amd64":
		return map[string]Set{
			tierAVX512: AVX512(), tierVAESAVX2: VAESAVX2(), tierAESNIAVX512: AESNIAVX512(), tierAESNI: AESNI(),
		}, true
	case "arm64":
		return map[string]Set{tierNEONAES: NEONAES(), tierNEONSHA3: NEONSHA3()}, true
	}

	return nil, false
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
		{
			tierVAESAVX2, VAESAVX2(),
			xcpu.X86.HasAES && xcpu.X86.HasPCLMULQDQ && xcpu.X86.HasBMI2 && xcpu.X86.HasPOPCNT && xcpu.X86.HasAVX2 &&
				hasVAES && xcpu.X86.HasVPCLMULQDQ,
		},
		{
			tierAESNIAVX512, AESNIAVX512(),
			xcpu.X86.HasAES && xcpu.X86.HasPCLMULQDQ && xcpu.X86.HasBMI2 && xcpu.X86.HasPOPCNT && xcpu.X86.HasAVX2 &&
				xcpu.X86.HasAVX512F && xcpu.X86.HasAVX512BW && xcpu.X86.HasAVX512DQ && xcpu.X86.HasAVX512VL,
		},
		{
			tierAVX512, AVX512(),
			xcpu.X86.HasAES && xcpu.X86.HasPCLMULQDQ && xcpu.X86.HasBMI2 && xcpu.X86.HasPOPCNT && xcpu.X86.HasAVX2 &&
				xcpu.X86.HasAVX512F && xcpu.X86.HasAVX512BW && xcpu.X86.HasAVX512DQ && xcpu.X86.HasAVX512VL &&
				xcpu.X86.HasAVX512VBMI && xcpu.X86.HasAVX512VBMI2 && xcpu.X86.HasAVX512VAES &&
				xcpu.X86.HasAVX512VPCLMULQDQ && xcpu.X86.HasAVX512GFNI,
		},
		{tierNEONAES, NEONAES(), xcpu.ARM64.HasAES && xcpu.ARM64.HasPMULL},
		{tierNEONSHA3, NEONSHA3(), xcpu.ARM64.HasAES && xcpu.ARM64.HasPMULL && xcpu.ARM64.HasSHA3},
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
	t.Logf("vaes_avx2: VAES=%t VPCLMULQDQ=%t", hasVAES, xcpu.X86.HasVPCLMULQDQ)
	t.Logf("avx512: F=%t BW=%t DQ=%t VL=%t VBMI=%t VBMI2=%t VAES=%t VPCLMULQDQ=%t GFNI=%t",
		xcpu.X86.HasAVX512F, xcpu.X86.HasAVX512BW, xcpu.X86.HasAVX512DQ, xcpu.X86.HasAVX512VL,
		xcpu.X86.HasAVX512VBMI, xcpu.X86.HasAVX512VBMI2, xcpu.X86.HasAVX512VAES,
		xcpu.X86.HasAVX512VPCLMULQDQ, xcpu.X86.HasAVX512GFNI)
	t.Logf("arm64: ASIMD=%t AES=%t PMULL=%t SHA3=%t",
		xcpu.ARM64.HasASIMD, xcpu.ARM64.HasAES, xcpu.ARM64.HasPMULL, xcpu.ARM64.HasSHA3)
}

// TestUsableFollowsEveryFeature clears each feature of a set in turn and
// checks that the predicate turns false, so no feature is left out of it. It
// sets the x/sys flags, which exist on every GOARCH, so it needs no hardware.
//
//nolint:paralleltest // it writes the x/sys feature flags, which parallel tests read
func TestUsableFollowsEveryFeature(t *testing.T) {
	sets := map[string]Set{
		tierAVX512: AVX512(), tierVAESAVX2: VAESAVX2(), tierAESNIAVX512: AESNIAVX512(), tierAESNI: AESNI(),
		tierNEONAES: NEONAES(), tierNEONSHA3: NEONSHA3(),
	}

	for name, set := range sets {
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
		{
			tierVAESAVX2, VAESAVX2(),
			[]string{
				"AES", "AVX", "AVX2", "BMI2", "CMOV", "PCLMULQDQ", "POPCNT", "SSE", "SSE2", "SSE3", "SSE4.1", "SSSE3",
				"VAES", "VPCLMULQDQ",
			},
		},
		{
			tierAESNIAVX512, AESNIAVX512(),
			[]string{
				"AES", "AVX", "AVX2", "AVX512BW", "AVX512DQ", "AVX512F", "AVX512VL", "BMI2", "CMOV", "PCLMULQDQ", "POPCNT",
				"SSE", "SSE2", "SSE3", "SSE4.1", "SSSE3",
			},
		},
		{
			tierAVX512, AVX512(),
			[]string{
				"AES", "AVX", "AVX2", "AVX512BW", "AVX512DQ", "AVX512F", "AVX512VBMI", "AVX512VBMI2", "AVX512VL", "BMI2",
				"CMOV", "GFNI", "PCLMULQDQ", "POPCNT", "SSE", "SSE2", "SSE3", "SSE4.1", "SSSE3", "VAES", "VPCLMULQDQ",
			},
		},
		{tierNEONAES, NEONAES(), []string{"AES", "ASIMD", "PMULL"}},
		{tierNEONSHA3, NEONSHA3(), []string{"AES", "ASIMD", "PMULL", "SHA3"}},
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
// option at a time and checks that the predicate of each tier of the
// architecture turns false, and that so does the flag of the feature that the
// option names. A predicate that turns false only shows that the option names
// some flag of the tier: a feature whose option names another flag of the same
// tier would pass it. x/sys reads GODEBUG when the program starts (cpu.go,
// processOptions), so a child process is the only way to test it. The option
// names are the feature's option field, which has to be a name that x/sys
// knows: avx512vaes and avx512gfni, for example, are not the lower-case ISA
// names. On a CPU that lacks the feature the flag is false to begin with, so
// only a CPU that has it can catch a wrong option name.
func TestGODEBUGDisablesTier(t *testing.T) {
	t.Parallel()

	sets, ok := archSets()
	if !ok {
		t.Skipf("no accelerated tier on %s", runtime.GOARCH)
	}

	for name, set := range sets {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// Without GODEBUG the child must report what this process reports,
			// or a false below would only show that the child failed to start.
			t.Run("control", func(t *testing.T) {
				t.Parallel()

				stdout, stderr := runChild(t, name, "")
				if want := fmt.Sprintf("usable=%t", set.Usable()); stdout != want {
					t.Errorf("child printed %q, want %q (stderr %q)", stdout, want, stderr)
				}
			})

			for _, feat := range set.features {
				option := "cpu." + feat.option

				t.Run(option, func(t *testing.T) {
					t.Parallel()

					stdout, stderr := runChild(t, name+"/"+feat.isa, option+"=off")
					if want := "usable=false has=false"; stdout != want {
						t.Errorf("child printed %q with GODEBUG=%s=off, want %q (stderr %q)",
							stdout, option, want, stderr)
					}

					// x/sys prints a line for an option it doesn't know, and the
					// tier would stay usable on hardware that has the feature.
					if strings.Contains(stderr, "GODEBUG sys/cpu") {
						t.Errorf("x/sys rejected GODEBUG=%s=off: %q", option, stderr)
					}
				})
			}
		})
	}
}

// runChild runs this test binary as the child of TestMain, which prints the
// predicate of the tier that spec names, with the given GODEBUG value. It
// returns the trimmed stdout and stderr.
func runChild(t *testing.T, spec, godebug string) (string, string) {
	t.Helper()

	var stdout, stderr bytes.Buffer

	cmd := exec.CommandContext(t.Context(), os.Args[0]) //nolint:gosec // it re-runs this test binary

	cmd.Env = append(os.Environ(), childEnv+"="+spec)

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
