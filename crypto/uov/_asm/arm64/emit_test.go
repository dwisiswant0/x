package main

import (
	"strings"
	"testing"
)

const (
	wantReason   = "needs a reason"
	wantUnknown  = "unknown instruction"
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
			emit.opf("VPMULL V1.B8, V2.B8, V3.H8")
			emit.opf("VPMULL2 V1.B16, V2.B16, V3.H8")
			emit.opf("VTBL V1.B16, [V2.B16], V3.B16")
			emit.opf("VEOR V1.B16, V2.B16, V3.B16")
			emit.opf("VADD V1.B16, V2.B16, V3.B16")
			emit.opf("VMOV R1, V2.D[0]")
			emit.b("NE", "loop", "the count is public")
			emit.cbz("R3", "loop", "the length is public")
			emit.label("loop")
		}, ""},
		{"branch without a reason", func(emit *emitter) { emit.b("NE", "loop", "") }, wantReason},
		{"branch with a blank reason", func(emit *emitter) { emit.cbz("R1", "loop", "  ") }, wantReason},
		{"branch through the instruction", func(emit *emitter) { emit.opf("BNE loop") }, "need a reason"},
		{"test branch through the instruction", func(emit *emitter) { emit.opf("TBNZ $1, R1, loop") }, "need a reason"},
		{"branch in raw text", func(emit *emitter) { emit.rawf("\tCBNZ R1, loop") }, "without a public comment"},
		{"empty public comment", func(emit *emitter) { emit.rawf("\tBEQ loop // public:") }, "without a public comment"},
		{"64-bit PMULL", func(emit *emitter) { emit.opf("VPMULL V1.D1, V2.D1, V3.Q1") }, "cryptographic extension"},
		{"64-bit PMULL2", func(emit *emitter) { emit.opf("VPMULL2 V1.D2, V2.D2, V3.Q1") }, "cryptographic extension"},
		{"AES", func(emit *emitter) { emit.opf("AESE V1.B16, V2.B16") }, wantUnknown},
		{"SHA3", func(emit *emitter) { emit.opf("VEOR3 V1.B16, V2.B16, V3.B16, V4.B16") }, wantUnknown},
		{"unknown instruction", func(emit *emitter) { emit.opf("FOO R1") }, wantUnknown},
		{"R18", func(emit *emitter) { emit.opf("MOVD R18, R1") }, wantReserved},
		{"R27", func(emit *emitter) { emit.opf("MOVD $1, R27") }, wantReserved},
		{"R28", func(emit *emitter) { emit.opf("MOVD 8(R28), R1") }, wantReserved},
		{"R29", func(emit *emitter) { emit.opf("ADD $1, R29, R1") }, wantReserved},
		{"R1 and R18x are different registers", func(emit *emitter) { emit.opf("MOVD R1, R2") }, ""},
	}

	for _, tcase := range tests {
		t.Run(tcase.name, func(t *testing.T) {
			t.Parallel()

			e := newEmitter()
			tcase.emit(e)

			_, err := e.source()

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

	e := newEmitter()
	e.b("LT", "done", "the stride is public")

	src, err := e.source()
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(src, "\tBLT done // public: the stride is public\n") {
		t.Fatalf("the branch has no public comment:\n%s", src)
	}
}

// TestKernelsFit checks that the generator writes every kernel without
// breaking a rule of the emitter, which includes the number of registers.
func TestKernelsFit(t *testing.T) {
	t.Parallel()

	e := newEmitter()
	genGF(e)

	_, err := e.source()
	if err != nil {
		t.Fatal(err)
	}
}
