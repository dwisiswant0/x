// Package faest provides FAEST post-quantum digital signatures in pure Go.
//
// FAEST is a signature scheme that builds its one-way function from AES. This
// package ports libfaest's FAEST 3.0, with all 12 parameter sets, to Go without
// cgo.
//
// This package is experimental. Its API may change, and it is tagged v0 only.
// It doesn't export the signing API yet.
package faest

// The constant-time annotation: a function whose doc comment ends with the line
// "//faest:ct" handles secret data. _asm/ctcheck will enforce that its compiled
// code has
//   - no conditional branch, except a loop back-edge whose bound is a
//     compile-time constant or a public parameter such as lambda, and the stack
//     check of the function prologue;
//   - no call, except a direct static call to another //faest:ct function and
//     the prologue's call to runtime.morestack*.
