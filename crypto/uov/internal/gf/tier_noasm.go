//go:build purego || !(amd64 || arm64)

package gf

// archTiers is empty: the purego build and the architectures without
// assembly have only the generic tier.
//
//nolint:gochecknoglobals // the tier table is read-only after init
var archTiers []*Tier
