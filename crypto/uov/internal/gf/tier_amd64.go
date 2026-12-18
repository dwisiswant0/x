//go:build !purego

package gf

// archTiers are the accelerated tiers of amd64, fastest first.
//
//nolint:gochecknoglobals // the tier table is read-only after init
var archTiers []*Tier
