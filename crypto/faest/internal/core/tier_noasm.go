//go:build purego || !(amd64 || arm64)

package core

// archTiers is empty: this build has no accelerated tier, because it is built
// with purego or for an architecture that has none.
//
//nolint:gochecknoglobals // read-only, as the tier tables are
var archTiers []*Tier
