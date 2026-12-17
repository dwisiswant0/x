package faest

import (
	"os"
	"testing"

	"go.dw1.io/x/crypto/faest/internal/core" //nolint:depguard // depguard has no allowlist without a config
)

// implementationEnv names the tier a test run is restricted to. It is the
// counterpart of libfaest's variable of the same name, and testTiers is the
// only place that reads it.
const implementationEnv = "FAEST_IMPLEMENTATION"

// allSets lists the 12 parameter sets in the order of the golden vectors.
func allSets() []*Params {
	return []*Params{
		FAEST128s(), FAEST128f(), FAEST192s(), FAEST192f(), FAEST256s(), FAEST256f(),
		FAESTEM128s(), FAESTEM128f(), FAESTEM192s(), FAESTEM192f(), FAESTEM256s(), FAESTEM256f(),
	}
}

// setByName returns the parameter set that String names.
func setByName(tb testing.TB, name string) *Params {
	tb.Helper()

	for _, p := range allSets() {
		if p.String() == name {
			return p
		}
	}

	tb.Fatalf("no parameter set %q", name)

	return nil
}

// testTiers returns the tiers a test should cover. With FAEST_IMPLEMENTATION
// unset or empty that is every usable tier. With a name it is that tier alone:
// the test fails for an unknown name and skips for a tier this CPU can't run.
func testTiers(tb testing.TB) []*core.Tier {
	tb.Helper()

	name := os.Getenv(implementationEnv)
	tiers := core.Tiers()

	if name == "" {
		usable := make([]*core.Tier, 0, len(tiers))

		for _, tier := range tiers {
			if tier.Usable() {
				usable = append(usable, tier)
			}
		}

		return usable
	}

	for _, tier := range tiers {
		if tier.Name != name {
			continue
		}

		if !tier.Usable() {
			tb.Skipf("%s=%s: the tier is not usable on this CPU", implementationEnv, name)
		}

		return []*core.Tier{tier}
	}

	tb.Fatalf("unknown %s %q", implementationEnv, name)

	return nil
}

func TestTestTiers(t *testing.T) {
	t.Setenv(implementationEnv, "")

	all := testTiers(t)
	if len(all) == 0 {
		t.Fatal("testTiers() found no usable tier")
	}

	for _, tier := range all {
		if !tier.Usable() {
			t.Errorf("testTiers() returned the unusable tier %s", tier.Name)
		}
	}

	t.Setenv(implementationEnv, "generic")

	got := testTiers(t)
	if len(got) != 1 || got[0].Name != "generic" {
		t.Errorf("testTiers() with %s=generic = %v, want the generic tier", implementationEnv, got)
	}
}
