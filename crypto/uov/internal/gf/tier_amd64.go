//go:build !purego

package gf

import "go.dw1.io/x/crypto/uov/internal/cpu" //nolint:depguard // depguard has no allowlist without a config

// archTiers are the accelerated tiers of amd64, fastest first. The avx512 tier
// goes first wherever it is usable, as faest's does, and is measured only on a
// Zen 5 core. A Zen 4 core runs 512-bit operations as two halves, and an Intel
// core that has AVX-512 and GFNI may clock down under zmm, so the tier is
// unmeasured on both. GODEBUG=cpu.avx512f=off leaves the gfni tier.
//
//nolint:gochecknoglobals // the tier table is read-only after init
var archTiers = []*Tier{
	{Name: "avx512", GF16: avx512GF16, GF256: avx512GF256, usable: cpu.AVX512().Usable},
	{Name: "gfni", GF16: gfniGF16, GF256: gfniGF256, usable: cpu.GFNI().Usable},
	{Name: "avx2", GF16: avx2GF16, GF256: avx2GF256, usable: cpu.AVX2().Usable},
}
