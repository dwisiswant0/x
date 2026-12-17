// Package deps imports a package from another module, which the checker
// must resolve from this module and not from the one it runs in.
package deps

import "example.com/dep"

// Answer calls into the other module.
func Answer() int {
	return dep.Answer()
}

// Select returns a if mask is all ones and b if it is zero.
//
//faest:ct
func Select(mask, a, b uint32) uint32 {
	return b ^ (mask & (a ^ b))
}
