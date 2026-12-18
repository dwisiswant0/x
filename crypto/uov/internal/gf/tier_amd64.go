//go:build !purego

package gf

import "go.dw1.io/x/crypto/uov/internal/cpu" //nolint:depguard // depguard has no allowlist without a config

// archTiers are the accelerated tiers of amd64, fastest first.
//
//nolint:gochecknoglobals // the tier table is read-only after init
var archTiers = []*Tier{
	{Name: "gfni", GF16: gfniGF16, GF256: gfniGF256, usable: cpu.GFNI().Usable},
	{Name: "avx2", GF16: avx2GF16, GF256: avx2GF256, usable: cpu.AVX2().Usable},
}
