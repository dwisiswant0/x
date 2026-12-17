// Command amd64 generates the assembly of the amd64 tiers of crypto/faest.
//
// Each unit is one leaf package and one .s file: go generate runs the command
// once per unit, with -out naming the file. avo prints the assembly. The
// generator then post-processes the file (see postProcess), which puts the
// "// public:" reason of every conditional branch on its line and refuses the
// instructions that the CPU predicate of the narrowest tier that uses the file
// doesn't allow.
//
// The Go declarations of the kernels are hand-written next to the .s files,
// because avo would print the ctcheck marker as "// faest:ct", which ctcheck
// reports as a typo. avo reads their signatures with Implement.
//
//nolint:ireturn,mnd,varnamelen // avo hands out registers as interface values, and the numbers are offsets and widths
package main

//go:generate go run . -unit aes -out ../../internal/aes/prg_amd64.s
//go:generate go run . -unit aes-vaes-avx2 -out ../../internal/aes/prg_vaes_avx2_amd64.s
//go:generate go run . -unit aes-avx512 -out ../../internal/aes/prg_avx512_amd64.s
//go:generate go run . -unit keccak -out ../../internal/keccak/keccak_amd64.s
//go:generate go run . -unit keccak-avx512 -out ../../internal/keccak/keccak_avx512_amd64.s
//go:generate go run . -unit linalg -out ../../internal/linalg/linalg_amd64.s
//go:generate go run . -unit linalg-avx512 -out ../../internal/linalg/linalg_avx512_amd64.s
//go:generate go run . -unit gf -out ../../internal/gf/gf_amd64.s
//go:generate go run . -unit gf-avx512 -out ../../internal/gf/gf_avx512_amd64.s
//go:generate go run . -unit core -out ../../internal/core/qs_amd64.s
//go:generate go run . -unit core-avx512 -out ../../internal/core/qs_avx512_amd64.s

import (
	"flag"
	"fmt"
	"log"
	"os"

	. "github.com/mmcloughlin/avo/build"   //nolint:depguard,revive // avo programs dot-import its packages
	"github.com/mmcloughlin/avo/gotypes"   //nolint:depguard // depguard has no allowlist without a config
	. "github.com/mmcloughlin/avo/operand" //nolint:depguard,revive // as above
	. "github.com/mmcloughlin/avo/reg"     //nolint:depguard,revive // as above

	"go.dw1.io/x/crypto/faest/internal/cpu" //nolint:depguard // depguard has no allowlist without a config
)

const (
	internalPath = "go.dw1.io/x/crypto/faest/internal/"
	keccakPkg    = "keccak"
)

// unit is one generated file and the generator of its kernels.
type unit struct {
	pkg  string   // the leaf package that holds the stubs
	path string   // the file, relative to the module root
	isas []string // the instruction sets of the CPU predicate of the narrowest tier that uses the file
	gen  func()
}

// units maps the -unit flag to its generated file. The isas of a unit come
// from the same feature list as the usable predicate of its tier, so a kernel
// can't use an instruction that the predicate doesn't check for. A file that
// two tiers use takes the predicate of the narrower one, as the keccak-avx512
// unit does: the aesni_avx512 and avx512 tiers both use it.
//
//nolint:gochecknoglobals // a read-only registry, as the tier tables are
var units = map[string]unit{
	"aes": {pkg: "aes", path: "internal/aes/prg_amd64.s", isas: cpu.AESNI().ISAs(), gen: genAES},
	"aes-vaes-avx2": {
		pkg: "aes", path: "internal/aes/prg_vaes_avx2_amd64.s", isas: cpu.VAESAVX2().ISAs(), gen: genAESVAESAVX2,
	},
	"aes-avx512": {
		pkg: a512Pkg, path: "internal/aes/prg_avx512_amd64.s", isas: cpu.AVX512().ISAs(), gen: genAES512,
	},
	"keccak": {pkg: keccakPkg, path: "internal/keccak/keccak_amd64.s", isas: cpu.AESNI().ISAs(), gen: genKeccak},
	"keccak-avx512": {
		pkg: keccakPkg, path: "internal/keccak/keccak_avx512_amd64.s",
		isas: cpu.AESNIAVX512().ISAs(), gen: genKeccakAVX512,
	},
	"linalg": {pkg: "linalg", path: "internal/linalg/linalg_amd64.s", isas: cpu.AESNI().ISAs(), gen: genLinalg},
	"gf":     {pkg: "gf", path: "internal/gf/gf_amd64.s", isas: cpu.AESNI().ISAs(), gen: genGF},
	"core":   {pkg: "core", path: "internal/core/qs_amd64.s", isas: cpu.AESNI().ISAs(), gen: genQS},

	"gf-avx512": {pkg: "gf", path: "internal/gf/gf_avx512_amd64.s", isas: cpu.AVX512().ISAs(), gen: genGFAVX512},
	"core-avx512": {
		pkg: "core", path: "internal/core/qs_avx512_amd64.s", isas: cpu.AVX512().ISAs(), gen: genQSAVX512,
	},
	"linalg-avx512": {
		pkg: l512Pkg, path: "internal/linalg/linalg_avx512_amd64.s", isas: cpu.AVX512().ISAs(), gen: genLiftAVX512,
	},
}

func main() {
	name := flag.String("unit", "", "the unit to generate, as in the go:generate lines")

	flag.Parse()

	log.SetFlags(0)

	u, ok := units[*name]
	if !ok {
		log.Fatalf("unknown -unit %q", *name)
	}

	// avo reads the package that the stubs live in with go/packages, which
	// honours GOARCH. The stubs are in *_amd64.go files, so ask for amd64
	// even when the generator runs on another architecture.
	err := os.Setenv("GOARCH", "amd64")
	if err != nil {
		log.Fatal(err)
	}

	Package(internalPath + u.pkg)
	ConstraintExpr("!purego")
	u.gen()
	Generate()

	err = postProcessFile(flag.Lookup("out").Value.String(), u.isas)
	if err != nil {
		log.Fatal(err)
	}
}

// postProcessFile post-processes the file that avo wrote. On failure it
// removes the file, so that no unchecked assembly stays in the tree.
func postProcessFile(path string, isas []string) error {
	if path == "" || path == "-" {
		return nil
	}

	src, err := os.ReadFile(path) //nolint:gosec // the path is the -out flag of the generator
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}

	out, err := postProcess(string(src), isas)
	if err != nil {
		_ = os.Remove(path)

		return fmt.Errorf("%s: %w", path, err)
	}

	err = os.WriteFile(path, []byte(out), 0o644) //nolint:gosec // generated source, read by the build
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}

	return nil
}

// jump is the type of avo's jump constructors.
type jump func(Op)

// jcc emits a conditional jump with the reason why its condition is public.
// postProcess moves the reason onto the jump's line.
func jcc(j jump, label, reason string) {
	if reason == "" {
		log.Fatalf("jump to %s: a conditional jump needs a reason", label)
	}

	Comment("public: " + reason)
	j(LabelRef(label))
}

// addrOf returns the address of a parameter or of a part of one.
func addrOf(c gotypes.Component) Mem {
	b, err := c.Resolve()
	if err != nil {
		log.Fatal(err)
	}

	return b.Addr
}

// loadGP loads a 64-bit parameter into a new register.
func loadGP(c gotypes.Component) GPVirtual {
	r := GP64()
	Load(c, r)

	return r
}

// loadGP32 loads a 32-bit parameter into a new register.
func loadGP32(c gotypes.Component) GPVirtual {
	r := GP32()
	Load(c, r)

	return r
}

// at is the memory operand base+disp.
func at(base Register, disp int) Mem {
	return Mem{Symbol: Symbol{Name: "", Static: false}, Disp: disp, Base: base, Index: nil, Scale: 0}
}

// atIdx is the memory operand base+index+disp.
func atIdx(base, index Register, disp int) Mem {
	return Mem{Symbol: Symbol{Name: "", Static: false}, Disp: disp, Base: base, Index: index, Scale: 1}
}

// imm is an immediate that the generator computed from a small count.
func imm(n int) Op {
	return Imm(uint64(n)) //nolint:gosec // the counts are small and non-negative
}

// imm32 is a sign-extended 32-bit immediate, which MOV, TEST and IMUL take.
func imm32(n int) Op {
	return I32(int32(n)) //nolint:gosec // the constants are small
}
