//go:build !purego

package gf

// archTiers are the accelerated tiers of arm64, fastest first.
//
// neon needs no check of the CPU: it uses only Advanced SIMD, which is part of
// the base of arm64, and the 8-bit form of PMULL, which is part of Advanced
// SIMD. Only the 64-bit form of PMULL needs the cryptographic extension, and
// the kernels have none.
//
//nolint:gochecknoglobals // the tier table is read-only after init
var archTiers = []*Tier{{Name: "neon", GF16: neon16, GF256: neon256, usable: nil}}
