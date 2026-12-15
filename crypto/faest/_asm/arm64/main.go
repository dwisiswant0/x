// Command arm64 generates the assembly of the arm64 tiers: the kernels of
// internal/aes, gf, linalg and core for neon_aes, and internal/keccak for
// neon_sha3. The text of every kernel comes from plain Go functions that
// write instructions through an emitter, which refuses a conditional branch
// without a reason, an instruction outside the instruction sets of the tier's
// CPU predicate, and a reserved register.
//
// Run it from this directory:
//
//	go generate
//
//go:generate go run . -root ../..
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"go.dw1.io/x/crypto/faest/internal/cpu" //nolint:depguard // depguard has no allowlist without a config
)

// sourceMode is the permission of a generated file.
const sourceMode = 0o644

// unit is one generated file.
type unit struct {
	path   string   // relative to the module root
	goAsm  bool     // whether the file includes go_asm.h
	isas   []string // the instruction sets of the CPU predicate of the tier that owns the file
	create func(*emitter)
}

//nolint:gochecknoglobals // the list of generated files
var units = []unit{
	{"internal/aes/prg_arm64.s", false, cpu.NEONAES().ISAs(), genAES},
	{"internal/gf/gf_arm64.s", false, cpu.NEONAES().ISAs(), genGF},
	{"internal/linalg/linalg_arm64.s", false, cpu.NEONAES().ISAs(), genLinalg},
	{"internal/core/qs_arm64.s", true, cpu.NEONAES().ISAs(), genQS},
	{"internal/keccak/keccak_arm64.s", false, cpu.NEONSHA3().ISAs(), genKeccak},
}

func main() {
	root := flag.String("root", "../..", "the module's directory")

	flag.Parse()

	for _, file := range units {
		e := newEmitter(file.isas)
		file.create(e)

		src, err := e.source(file.goAsm)
		if err != nil {
			fmt.Fprintf(os.Stderr, "arm64: %s: %v\n", file.path, err)
			os.Exit(1)
		}

		path := filepath.Join(*root, file.path)

		err = os.WriteFile(path, []byte(src), sourceMode)
		if err != nil {
			fmt.Fprintf(os.Stderr, "arm64: %v\n", err)
			os.Exit(1)
		}
	}
}

// genAES writes the kernels of internal/aes.
func genAES(e *emitter) {
	for _, lambda := range []int{128, 192, 256} {
		g := newAESGen(e, lambda)
		g.prgMany()
		g.expandLevel()
		g.voleRows()
	}
}

// genGF writes the kernels of internal/gf.
func genGF(e *emitter) {
	for _, lambda := range []int{128, 192, 256} {
		g := newGFGen(e, lambda)
		g.leafHash()
		g.voleHash(false)
		g.voleHash(true)
	}
}
