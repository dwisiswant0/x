//go:build !purego

package gf

// archTiers are the accelerated tiers of arm64, fastest first.
//
//nolint:gochecknoglobals // the tier table is read-only after init
var archTiers []*Tier
