package gf

import (
	"slices"
	"sync"
)

// Tier is one implementation of the field arithmetic: the kernels of both
// fields for one kind of CPU. Every tier gives the same results, byte for
// byte.
type Tier struct {
	// Name identifies the tier: "generic", or the instruction set that it
	// needs, such as "avx2".
	Name string

	// GF16 and GF256 are the tier's kernels for each field.
	GF16, GF256 *Field

	usable func() bool
}

// Usable reports whether this CPU runs the tier.
func (t *Tier) Usable() bool { return t.usable == nil || t.usable() }

// Field returns the tier's kernels for elements of the given size in bits.
func (t *Tier) Field(bits int) *Field {
	if bits == bits16 {
		return t.GF16
	}

	return t.GF256
}

// generic runs everywhere. archTiers, in the tier file of each GOARCH, lists
// the accelerated tiers of the build, fastest first.
//
//nolint:gochecknoglobals // the tier table is read-only after init
var generic = &Tier{Name: "generic", GF16: Generic16, GF256: Generic256, usable: nil}

// Tiers returns every tier of this build, fastest first, whether or not this
// CPU runs it. The last one is generic, which runs everywhere.
func Tiers() []*Tier {
	return append(slices.Clip(archTiers), generic)
}

// Default returns the fastest tier that this CPU runs.
//
//nolint:gochecknoglobals // memoized once, like the CPU features it reads
var Default = sync.OnceValue(func() *Tier {
	for _, t := range archTiers {
		if t.Usable() {
			return t
		}
	}

	return generic
})
