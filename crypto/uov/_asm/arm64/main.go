// Command arm64 generates the assembly of the neon tier: the kernels of
// internal/gf. The text of every kernel comes from plain Go functions that
// write instructions through an emitter, which refuses a conditional branch
// without a reason, an instruction that not every arm64 CPU has, and a
// reserved register.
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
	create func(*emitter)
}

//nolint:gochecknoglobals // the list of generated files
var units = []unit{
	{"internal/gf/gf_arm64.s", genGF},
}

func main() {
	root := flag.String("root", "../..", "the module's directory")

	flag.Parse()

	for _, file := range units {
		e := newEmitter()
		file.create(e)

		src, err := e.source()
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
