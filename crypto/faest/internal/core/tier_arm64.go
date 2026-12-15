//go:build !purego

package core

// archTiers lists the arm64 tiers in the order libfaest picks them
// (faest.c:8-55). It is empty until a tier registers.
//
//nolint:gochecknoglobals // read-only, as the tier tables are
var archTiers []*Tier
