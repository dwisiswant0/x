package main

import (
	"slices"
	"strings"
	"testing"

	"go.dw1.io/x/crypto/faest/internal/cpu" //nolint:depguard // depguard has no allowlist without a config
)

const (
	wantReason   = "needs a reason"
	wantReserved = "reserved"
)

func TestEmitterRules(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		emit func(*emitter)
		want string // a substring of the error, empty for none
	}{
		{"clean", func(emit *emitter) {
			emit.opf("AESE V1.B16, V2.B16")
			emit.opf("VPMULL V1.D1, V2.D1, V3.Q1")
			emit.opf("VEOR V1.B16, V2.B16, V3.B16")
			emit.b("NE", "loop", "the count is public")
			emit.cbz("R3", "loop", "the length is public")
			emit.tbz("R3", 3, "loop", "bit 3 of the length is public")
			emit.label("loop")
		}, ""},
		{"branch without a reason", func(emit *emitter) { emit.b("NE", "loop", "") }, wantReason},
		{"branch with a blank reason", func(emit *emitter) { emit.cbz("R1", "loop", "  ") }, wantReason},
		{"test branch without a reason", func(emit *emitter) { emit.tbnz("R1", 0, "loop", "") }, wantReason},
		{"branch through the instruction", func(emit *emitter) { emit.opf("BNE loop") }, "need a reason"},
		{"branch in raw text", func(emit *emitter) { emit.rawf("\tCBNZ R1, loop") }, "without a public comment"},
		{"empty public comment", func(emit *emitter) { emit.rawf("\tBEQ loop // public:") }, "without a public comment"},
		{"VEOR3", func(emit *emitter) { emit.opf("VEOR3 V1.B16, V2.B16, V3.B16, V4.B16") }, isaSHA3},
		{"VBCAX", func(emit *emitter) { emit.opf("VBCAX V1.B16, V2.B16, V3.B16, V4.B16") }, isaSHA3},
		{"VRAX1", func(emit *emitter) { emit.opf("VRAX1 V1.D2, V2.D2, V3.D2") }, isaSHA3},
		{"VXAR", func(emit *emitter) { emit.opf("VXAR $1, V1.D2, V2.D2, V3.D2") }, isaSHA3},
		{"unknown instruction", func(emit *emitter) { emit.opf("FOO R1") }, "unknown instruction"},
		{"R18", func(emit *emitter) { emit.opf("MOVD R18, R1") }, wantReserved},
		{"R27", func(emit *emitter) { emit.opf("MOVD $1, R27") }, wantReserved},
		{"R28", func(emit *emitter) { emit.opf("MOVD 8(R28), R1") }, wantReserved},
		{"R29", func(emit *emitter) { emit.opf("ADD $1, R29, R1") }, wantReserved},
		{"R1 and R18x are different registers", func(emit *emitter) { emit.opf("MOVD R1, R2") }, ""},
	}

	for _, tcase := range tests {
		t.Run(tcase.name, func(t *testing.T) {
			t.Parallel()

			e := newEmitter(cpu.NEONAES().ISAs())
			tcase.emit(e)

			_, err := e.source(false)

			switch {
			case tcase.want == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tcase.want != "" && err == nil:
				t.Fatalf("no error, want one with %q", tcase.want)
			case tcase.want != "" && !strings.Contains(err.Error(), tcase.want):
				t.Fatalf("error %q lacks %q", err, tcase.want)
			}
		})
	}
}

// TestBranchComment checks that the generator writes the reason on the branch
// line, where ctcheck reads it.
func TestBranchComment(t *testing.T) {
	t.Parallel()

	e := newEmitter(cpu.NEONAES().ISAs())
	e.b("LT", "done", "the stride is public")

	src, err := e.source(false)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(src, "\tBLT done // public: the stride is public\n") {
		t.Fatalf("the branch has no public comment:\n%s", src)
	}
}

// TestSHA3UnderItsPredicate checks that an emitter built from the ISAs of the
// neon_sha3 predicate takes the SHA3 instructions that an emitter built from
// the neon_aes predicate refuses.
func TestSHA3UnderItsPredicate(t *testing.T) {
	t.Parallel()

	emit := newEmitter(cpu.NEONSHA3().ISAs())
	emit.opf("VEOR3 V1.B16, V2.B16, V3.B16, V4.B16")
	emit.opf("VBCAX V1.B16, V2.B16, V3.B16, V4.B16")
	emit.opf("VRAX1 V1.D2, V2.D2, V3.D2")
	emit.opf("VXAR $1, V1.D2, V2.D2, V3.D2")
	emit.opf("AESE V1.B16, V2.B16")

	_, err := emit.source(false)
	if err != nil {
		t.Fatalf("the neon_sha3 emitter refused a SHA3 instruction: %v", err)
	}

	// The SHA1, SHA2 and SHA512 instructions are not in the predicate.
	emit = newEmitter(cpu.NEONSHA3().ISAs())
	emit.opf("VSHA512H V1.D2, V2.D2, V3.D2")

	_, err = emit.source(false)
	if err == nil || !strings.Contains(err.Error(), "SHA512") {
		t.Fatalf("the neon_sha3 emitter took VSHA512H: %v", err)
	}
}

// TestAllowlistIsThePredicates checks that the emitter takes its allowlist from
// the CPU predicate of a tier, and that every instruction set of it that a
// kernel may use is a name the instruction table knows.
func TestAllowlistIsThePredicates(t *testing.T) {
	t.Parallel()

	sets := map[string]cpu.Set{"neon_aes": cpu.NEONAES(), "neon_sha3": cpu.NEONSHA3()}

	for name, set := range sets {
		want := set.ISAs()

		if got := newEmitter(want).allowed; strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%s: allowlist %v, want the ISAs of its predicate %v", name, got, want)
		}

		for _, isa := range want {
			if isa == isaASIMD {
				continue
			}

			found := false

			for _, need := range instructions {
				found = found || need == isa
			}

			if !found {
				t.Errorf("%s: no instruction needs %s, which the predicate checks", name, isa)
			}
		}
	}
}

// TestUnitsUseTheirTiersPredicate checks that each generated file takes the
// instruction sets of the predicate of the tier that owns it. A SHA3
// instruction in a neon_aes file would fault on a CPU that has AES and PMULL
// but not SHA3.
func TestUnitsUseTheirTiersPredicate(t *testing.T) {
	t.Parallel()

	owner := map[string]cpu.Set{
		"internal/aes/prg_arm64.s":       cpu.NEONAES(),
		"internal/gf/gf_arm64.s":         cpu.NEONAES(),
		"internal/linalg/linalg_arm64.s": cpu.NEONAES(),
		"internal/core/qs_arm64.s":       cpu.NEONAES(),
		"internal/keccak/keccak_arm64.s": cpu.NEONSHA3(),
	}

	for _, file := range units {
		set, ok := owner[file.path]
		if !ok {
			t.Errorf("%s: no expected tier; add it to this test", file.path)

			continue
		}

		if !slices.Equal(file.isas, set.ISAs()) {
			t.Errorf("%s: the ISAs are %v, want %v", file.path, file.isas, set.ISAs())
		}
	}

	if len(units) != len(owner) {
		t.Errorf("%d generated files, but the test expects %d", len(units), len(owner))
	}
}
