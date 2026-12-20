package cpu

import (
	"slices"
	"testing"

	xcpu "golang.org/x/sys/cpu" //nolint:depguard // depguard has no allowlist without a config
)

func TestAVX2(t *testing.T) {
	t.Parallel()

	set := AVX2()

	if got, want := set.ISAs(), []string{"AVX", "AVX2"}; !slices.Equal(got, want) {
		t.Errorf("AVX2().ISAs() = %v, want %v", got, want)
	}

	if got, want := set.Usable(), xcpu.X86.HasAVX2; got != want {
		t.Errorf("AVX2().Usable() = %t, want %t", got, want)
	}
}

func TestGFNI(t *testing.T) {
	t.Parallel()

	set := GFNI()

	if got, want := set.ISAs(), []string{"AVX", "AVX2", "GFNI"}; !slices.Equal(got, want) {
		t.Errorf("GFNI().ISAs() = %v, want %v", got, want)
	}

	if got, want := set.Usable(), xcpu.X86.HasAVX2 && hasGFNI; got != want {
		t.Errorf("GFNI().Usable() = %t, want %t", got, want)
	}
}

func TestAVX512(t *testing.T) {
	t.Parallel()

	set := AVX512()

	if got, want := set.ISAs(), []string{"AVX", "AVX2", "AVX512BW", "AVX512F", "GFNI"}; !slices.Equal(got, want) {
		t.Errorf("AVX512().ISAs() = %v, want %v", got, want)
	}

	want := xcpu.X86.HasAVX2 && hasGFNI && xcpu.X86.HasAVX512F && xcpu.X86.HasAVX512BW
	if got := set.Usable(); got != want {
		t.Errorf("AVX512().Usable() = %t, want %t", got, want)
	}

	// The predicate reads exactly these flags, and not AVX512VL or AVX512DQ,
	// which the kernels don't use. A CPU without AVX-512 gives the same value
	// for a predicate that leaves a feature out, so compare the flags that the
	// features read.
	flags := []*bool{&xcpu.X86.HasAVX2, &hasGFNI, &xcpu.X86.HasAVX512F, &xcpu.X86.HasAVX512BW}

	if len(set.features) != len(flags) {
		t.Fatalf("AVX512() has %d features, want %d", len(set.features), len(flags))
	}

	for i, f := range set.features {
		if f.has != flags[i] {
			t.Errorf("feature %s reads another flag than the one that the tier needs", f.isa)
		}
	}
}

// TestISAsCopy checks that ISAs returns a new slice on every call, and sorts
// and de-duplicates the names.
func TestISAsCopy(t *testing.T) {
	t.Parallel()

	var flag bool

	set := Set{
		features: []feature{{isa: "B", has: &flag}, {isa: "A", has: &flag}, {isa: "B", has: &flag}},
		baseline: []string{"C", "A"},
	}

	first := set.ISAs()
	if want := []string{"A", "B", "C"}; !slices.Equal(first, want) {
		t.Fatalf("ISAs() = %v, want %v", first, want)
	}

	first[0] = "changed"

	if got := set.ISAs()[0]; got != "A" {
		t.Errorf("ISAs()[0] = %q after a caller changed a copy, want A", got)
	}

	if set.Usable() {
		t.Error("Usable() = true with a feature that is off")
	}

	flag = true

	if !set.Usable() {
		t.Error("Usable() = false with every feature on")
	}
}
