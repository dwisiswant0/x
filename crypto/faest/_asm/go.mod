module go.dw1.io/x/crypto/faest/_asm

go 1.26.0

require (
	github.com/mmcloughlin/avo v0.6.0
	go.dw1.io/x/crypto/faest v0.0.0-00010101000000-000000000000
)

require (
	golang.org/x/mod v0.44.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/tools v0.54.0 // indirect
)

// The generators load the stubs of, and import internal/cpu from, the module
// that holds them.
replace go.dw1.io/x/crypto/faest => ../
