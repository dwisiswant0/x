package main

import (
	"slices"
	"strings"
	"testing"

	"go.dw1.io/x/crypto/faest/internal/cpu" //nolint:depguard // depguard has no allowlist without a config
)

func TestKeccakOrder(t *testing.T) {
	t.Parallel()

	// B(q) writes kcPlace(q), so it follows the B that reads the lane that is
	// there. This is the order that rule gives, lowest q first.
	want := []int{21, 8, 14, 16, 1, 4, 20, 2, 12, 13, 15, 0, 24, 19, 23, 11, 7, 6, 5, 3, 18, 17, 9, 22, 10}

	if got := kcOrder(); !slices.Equal(got, want) {
		t.Errorf("kcOrder() = %v, want %v", got, want)
	}
}

// TestKeccakRound checks the instruction mix of one round: the lanes stay in
// V0-V24, so a round has no register move.
func TestKeccakRound(t *testing.T) {
	t.Parallel()

	e := newEmitter(cpu.NEONSHA3().ISAs())
	(&keccakGen{e: e}).round()

	src, err := e.source(false)
	if err != nil {
		t.Fatal(err)
	}

	counts := map[string]int{}

	for line := range strings.SplitSeq(src, "\n") {
		if fields := strings.Fields(line); len(fields) > 0 && strings.HasPrefix(fields[0], "V") {
			mnemonic, _, _ := strings.Cut(fields[0], ".")
			counts[mnemonic]++
		}
	}

	want := map[string]int{"VEOR3": 10, "VRAX1": 5, "VXAR": 24, "VBCAX": 25, "VEOR": 2, "VLD1R": 1}
	if len(counts) != len(want) {
		t.Errorf("round instructions %v, want %v", counts, want)
	}

	for mnemonic, n := range want {
		if counts[mnemonic] != n {
			t.Errorf("%s: %d per round, want %d (round instructions %v)", mnemonic, counts[mnemonic], n, counts)
		}
	}
}
