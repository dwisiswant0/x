package core

import (
	"slices"
	"testing"

	"go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config
)

//nolint:varnamelen // test code uses short names and literals
func TestTiers(t *testing.T) {
	t.Parallel()

	tiers := Tiers()
	if len(tiers) == 0 || !slices.Contains(tiers, generic) {
		t.Fatalf("Tiers() = %v, want it to hold the generic tier", tiers)
	}

	if !generic.Usable() {
		t.Error("the generic tier isn't usable")
	}

	if !Default().Usable() {
		t.Error("the default tier isn't usable")
	}

	if !slices.Contains(tiers, Default()) {
		t.Error("the default tier isn't one of Tiers()")
	}

	// Every slot of every table is set, so that no tier panics on a nil func.
	for _, tier := range tiers {
		for name, k := range map[string]*kernels{"sign": tier.sign, "verify": tier.verify} {
			for slot, set := range map[string]bool{
				"prgMany": k.prgMany != nil, "expandLevel": k.expandLevel != nil,
				"voleRows": k.voleRows != nil, "voleFinish": k.voleFinish != nil,
				"absorb": k.absorb != nil, "permute": k.permute != nil,
				"leafHash": k.leafHash != nil, "voleHash": k.voleHash != nil,
				"lift": k.lift != nil, "gateLabels": k.gateLabels != nil,
				"qsSetup": k.qsSetup != nil, "qsHorner": k.qsHorner != nil,
				"qsKeySchedule": k.qsKeySchedule != nil, "qsRound": k.qsRound != nil,
			} {
				if !set {
					t.Errorf("%s.%s.%s is nil", tier.Name, name, slot)
				}
			}
		}
	}
}

// TestSizePanics checks that Sign and Verify refuse buffers of the wrong size,
// and Sign an invalid key, instead of reading or writing out of bounds.
//
//nolint:varnamelen // test code uses short names and literals
func TestSizePanics(t *testing.T) {
	t.Parallel()

	p := params.All[1]
	sk, pk := make([]byte, p.SKLength), make([]byte, p.PKLength)
	seed := [32]byte{1}

	NewKey(p, sk, pk, &seed)

	bad := make([]byte, p.SKLength)
	copy(bad, sk)
	bad[p.OWFInputLength] |= 3

	for name, f := range map[string]func(){
		"short sig":  func() { Sign(generic, p, make([]byte, p.SigLength-1), NewHash(p), sk, pk, nil) },
		"short sk":   func() { Sign(generic, p, make([]byte, p.SigLength), NewHash(p), sk[1:], pk, nil) },
		"short pk":   func() { Sign(generic, p, make([]byte, p.SigLength), NewHash(p), sk, pk[1:], nil) },
		"invalid sk": func() { Sign(generic, p, make([]byte, p.SigLength), NewHash(p), bad, pk, nil) },
		"verify sig": func() { Verify(generic, p, make([]byte, p.SigLength+1), NewHash(p), pk) },
		"verify pk":  func() { Verify(generic, p, make([]byte, p.SigLength), NewHash(p), pk[1:]) },
		"newkey sk":  func() { NewKey(p, sk[1:], pk, &seed) },
		"publickey":  func() { PublicKey(p, pk[1:], sk) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: no panic", name)
				}
			}()

			f()
		}()
	}
}
