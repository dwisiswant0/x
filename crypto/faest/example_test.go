package faest_test

import (
	"encoding/hex"
	"fmt"
	"io"
	"log"

	"go.dw1.io/x/crypto/faest" //nolint:depguard // an example imports the package it documents
)

// Generate a key, sign a message and verify the signature.
func Example() {
	params := faest.FAEST128f()

	key, err := params.GenerateKey()
	if err != nil {
		log.Fatal(err)
	}

	msg := []byte("hello, post-quantum world")

	// A nil reader gives a deterministic signature. Pass crypto/rand.Reader
	// to hedge it with fresh noise.
	sig, err := key.Sign(nil, msg, nil)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println(faest.Verify(key.PublicKey(), msg, sig))
	fmt.Println(faest.Verify(key.PublicKey(), []byte("another message"), sig))
	// Output:
	// true
	// false
}

// Sign and verify a message that arrives in pieces.
func ExamplePrivateKey_NewSigner() {
	key, err := faest.FAESTEM128f().GenerateKey()
	if err != nil {
		log.Fatal(err)
	}

	// A Signer is an io.Writer, so io.Copy works with it too.
	signer := key.NewSigner()

	for _, piece := range []string{"a message, ", "in several pieces"} {
		_, err = io.WriteString(signer, piece)
		if err != nil {
			log.Fatal(err)
		}
	}

	sig, err := signer.Sign(nil)
	if err != nil {
		log.Fatal(err)
	}

	verifier := key.PublicKey().NewVerifier()

	_, err = io.WriteString(verifier, "a message, in several pieces")
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println(verifier.Verify(sig))
	// Output: true
}

// Derive a key from a seed. The same seed always gives the same key, which
// matches libfaest's faest128f_keypair.
func ExampleParams_NewKeyFromSeed() {
	seed := make([]byte, faest.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}

	key, err := faest.FAEST128f().NewKeyFromSeed(seed)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println(hex.EncodeToString(key.PublicKey().Bytes()))
	// Output: 4fef60b847d4cce6dc2be892f7fcf673dda45c7ce755d0a7ec8abb1c3c6bb391
}

// Store a key as bytes and load it again. Only the private key is needed: the
// public key is derived from it.
func ExampleParams_NewPrivateKey() {
	params := faest.FAEST128f()

	key, err := params.GenerateKey()
	if err != nil {
		log.Fatal(err)
	}

	loaded, err := params.NewPrivateKey(key.Bytes())
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println(loaded.Equal(key), loaded.PublicKey().Equal(key.PublicKey()))
	// Output: true true
}
