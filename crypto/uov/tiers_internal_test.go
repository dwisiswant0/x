package uov

import (
	"os"
	"testing"

	"go.dw1.io/x/crypto/uov/internal/gf" //nolint:depguard // depguard has no allowlist without a config
)

// implementationEnv names the tier a test run is restricted to, and testTiers
// is the only place that reads it.
const implementationEnv = "UOV_IMPLEMENTATION"

// allSets lists the four parameter sets.
func allSets() []*Params { return []*Params{IS(), IP(), III(), V()} }

// testSets returns the sets that the slow tests cover: all four, or IS and IP
// with -short or the race detector. The repository's tests.yaml runs -race
// without -short, and under the race detector the generic tier's KATs of III
// and V outlast go test's default timeout of 10 minutes.
func testSets() []*Params {
	if testing.Short() || raceEnabled {
		return []*Params{IS(), IP()}
	}

	return allSets()
}

// testTiers returns the tiers a test should cover. With UOV_IMPLEMENTATION
// unset or empty that is every usable tier. With a name it is that tier alone:
// the test fails for an unknown name and skips for a tier this CPU can't run.
func testTiers(tb testing.TB) []*gf.Tier {
	tb.Helper()

	name := os.Getenv(implementationEnv)
	tiers := gf.Tiers()

	if name == "" {
		usable := make([]*gf.Tier, 0, len(tiers))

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

		return []*gf.Tier{tier}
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
