package gf

import (
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

func TestTiers(t *testing.T) {
	t.Parallel()

	tiers := Tiers()
	if len(tiers) == 0 || tiers[len(tiers)-1] != generic {
		t.Fatalf("Tiers() = %v, want generic last", tierNames())
	}

	if !generic.Usable() || !Default().Usable() || !slices.Contains(tiers, Default()) {
		t.Errorf("Default() = %s, want a usable tier of %v", Default().Name, tierNames())
	}

	for _, tier := range tiers {
		checkField(t, tier.Name, tier.GF16, bits16)
		checkField(t, tier.Name, tier.GF256, bits256)
	}
}

// checkField checks that field, of the tier name, is complete and has
// elements of the given size.
func checkField(t *testing.T, name string, field *Field, bits int) {
	t.Helper()

	complete := field != nil && field.Prepare != nil && field.MulAdd != nil && field.Inverse != nil &&
		field.MultiplierLen > 0 && field.Batch > 0
	if !complete {
		t.Errorf("%s: incomplete field %+v", name, field)
	} else if field.Bits != bits {
		t.Errorf("%s: a field of %d bits, want %d", name, field.Bits, bits)
	}
}

// wantDefaultEnv names the tier that Default must return, for CI to say what
// the runner should pick.
const wantDefaultEnv = "UOV_WANT_DEFAULT"

// TestDefaultTier asserts that Default returns the tier that UOV_WANT_DEFAULT
// names. It skips when the variable is unset, and fails for a name that is not
// a tier of this build.
func TestDefaultTier(t *testing.T) {
	t.Parallel()

	want := os.Getenv(wantDefaultEnv)
	if want == "" {
		t.Skipf("%s is not set", wantDefaultEnv)
	}

	if !slices.ContainsFunc(Tiers(), func(tier *Tier) bool { return tier.Name == want }) {
		t.Fatalf("%s=%q names no tier of this build, which has %v", wantDefaultEnv, want, tierNames())
	}

	if got := Default().Name; got != want {
		t.Errorf("Default() = %q, want %q", got, want)
	}
}

// TestDefaultTierGODEBUG runs TestDefaultTier in a copy of the test binary with
// the CPU feature that an accelerated tier needs switched off through GODEBUG,
// and wants the tier that comes next. A tier whose feature the environment
// switches off mustn't be picked, even though the hardware has it.
//
// A build without the tier, or a CPU that can't run it, skips its case: there
// the child would get another tier whatever GODEBUG says.
func TestDefaultTierGODEBUG(t *testing.T) {
	t.Parallel()

	tests := []struct{ tier, godebug, want string }{
		{"avx2", "cpu.avx2=off", "generic"},
		{"gfni", "cpu.avx=off", "avx2"},
		{"avx512", "cpu.avx512f=off", "gfni"},
		{"avx512", "cpu.avx512bw=off", "gfni"},
	}

	env := slices.DeleteFunc(os.Environ(), func(kv string) bool {
		return strings.HasPrefix(kv, wantDefaultEnv+"=") || strings.HasPrefix(kv, "GODEBUG=")
	})

	for _, test := range tests {
		t.Run(test.godebug, func(t *testing.T) {
			t.Parallel()

			if !slices.ContainsFunc(Tiers(), func(tier *Tier) bool { return tier.Name == test.tier && tier.Usable() }) {
				t.Skipf("this build has no %s tier, or this CPU can't run it", test.tier)
			}

			//nolint:gosec // the command is this test binary
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestDefaultTier$", "-test.v")
			cmd.Env = slices.Concat(env, []string{wantDefaultEnv + "=" + test.want, "GODEBUG=" + test.godebug})

			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%s with GODEBUG=%s: %v\n%s", os.Args[0], test.godebug, err, out)
			}

			// A skipped child would pass as well, so ask for the test to have run.
			if !strings.Contains(string(out), "--- PASS: TestDefaultTier ") {
				t.Fatalf("the child did not run TestDefaultTier to a pass:\n%s", out)
			}
		})
	}
}

// tierNames lists the names of Tiers.
func tierNames() []string {
	tiers := Tiers()
	names := make([]string, len(tiers))

	for i, tier := range tiers {
		names[i] = tier.Name
	}

	return names
}
