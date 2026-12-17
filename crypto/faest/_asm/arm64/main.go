// Command arm64 generates the assembly of the neon_aes tier: the kernels of
// internal/aes, gf, linalg and core for arm64. The text of every kernel
// comes from plain Go functions that write instructions through an emitter,
// which refuses a conditional branch without a reason, an instruction outside
// the instruction sets of the tier's CPU predicate, and a reserved register.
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
)

// sourceMode is the permission of a generated file.
const sourceMode = 0o644

// unit is one generated file.
type unit struct {
	path   string // relative to the module root
	goAsm  bool   // whether the file includes go_asm.h
	create func(*emitter)
}

//nolint:gochecknoglobals // the list of generated files
var units = []unit{
	{"internal/aes/prg_arm64.s", false, genAES},
	{"internal/gf/gf_arm64.s", false, genGF},
	{"internal/linalg/linalg_arm64.s", false, genLinalg},
	{"internal/core/qs_arm64.s", true, genQS},
}

func main() {
	root := flag.String("root", "../..", "the module's directory")

	flag.Parse()

	for _, file := range units {
		e := newEmitter()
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
