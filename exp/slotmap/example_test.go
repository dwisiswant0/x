package slotmap_test

import (
	"fmt"

	"go.dw1.io/x/exp/slotmap" //nolint:depguard // depguard has no allowlist without a config
)

func ExampleMap() {
	var players slotmap.Map[string]

	alice := players.Insert("alice")
	bob := players.Insert("bob")

	players.Remove(alice)

	// carol takes alice's slot, but alice's handle doesn't match her.
	carol := players.Insert("carol")
	fmt.Println(carol.Index() == alice.Index(), players.Get(alice) == nil)

	*players.Get(bob) = "robert"

	for h, name := range players.All() {
		fmt.Println(h.Index(), *name)
	}

	// Output:
	// true true
	// 0 carol
	// 1 robert
}
