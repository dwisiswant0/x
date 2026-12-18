package gf

import (
	"os"
	"slices"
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

	if field == nil || field.Prepare == nil || field.MulAdd == nil || field.MultiplierLen <= 0 || field.Batch <= 0 {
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

// tierNames lists the names of Tiers.
func tierNames() []string {
	tiers := Tiers()
	names := make([]string, len(tiers))

	for i, tier := range tiers {
		names[i] = tier.Name
	}

	return names
}
