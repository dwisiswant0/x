package uov_test

import (
	"fmt"

	"go.dw1.io/x/crypto/uov" //nolint:depguard // an example imports the package it documents
)

func Example() {
	priv, err := uov.GenerateKey(uov.IS(), nil)
	if err != nil {
		panic(err)
	}

	msg := []byte("hello, world")

	sig, err := priv.Sign(nil, msg, nil)
	if err != nil {
		panic(err)
	}

	// Send the public key in compressed form, and load it once.
	pub, err := uov.NewPublicKey(uov.IS(), priv.CompressedPublicKey())
	if err != nil {
		panic(err)
	}

	fmt.Println(len(sig), uov.Verify(pub, msg, sig))
	// Output: 96 true
}

func ExampleNewKeyFromSeed() {
	priv, err := uov.GenerateKey(uov.IP(), nil)
	if err != nil {
		panic(err)
	}

	// Store the seed, and derive the key from it again later.
	seed := priv.Seed()

	again, err := uov.NewKeyFromSeed(uov.IP(), seed)
	if err != nil {
		panic(err)
	}

	fmt.Println(len(seed), again.Equal(priv))
	// Output: 32 true
}
