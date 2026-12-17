// Package faest provides FAEST post-quantum digital signatures in pure Go.
//
// FAEST is a signature scheme that builds its one-way function from AES. This
// package ports libfaest's FAEST 3.0, with all 12 parameter sets, to Go without
// cgo.
//
// This package is experimental. Its API may change, and it is tagged v0 only.
//
// # Choosing a parameter set
//
// A parameter set is a security level (128, 192 or 256 bits), a size trade-off
// and a one-way function. The "s" sets give the smaller signatures and are
// slower to sign. The "f" sets sign faster and give larger signatures. The
// "EM" sets build the one-way function from Even-Mansour and the others from
// AES. Get a set from [FAEST128s] or one of its siblings. [Params.PublicKeySize],
// [Params.PrivateKeySize] and [Params.SignatureSize] report the sizes.
//
// # Keys
//
// [Params.GenerateKey] makes a key from crypto/rand. [Params.NewKeyFromSeed]
// makes the same key from the same seed. [PrivateKey.Bytes] and
// [Params.NewPrivateKey] move a private key to and from bytes, and the
// public-key pair does the same for a public key.
//
// # Signing and verifying
//
// [PrivateKey.Sign] and [Verify] work on a whole message. For a message that
// arrives in pieces, [PrivateKey.NewSigner] and [PublicKey.NewVerifier] return
// an [io.Writer] that takes the pieces, then sign or verify the whole.
//
// Sign is deterministic when it gets a nil [io.Reader]: the same key and
// message give the same signature, and no random source is needed. Given a
// reader of random bytes it is hedged: the noise goes into the hash with the
// secret key, so each call gives a new signature, and a bad reader can't leak
// the key. Both kinds verify the same way.
//
// FAEST signs the message itself, not a digest of it, so pass the message to
// Sign, and no hash in its opts.
//
// # Memory
//
// Signing and verifying use a work buffer of 0.5 to 1.2 MB, and the package
// keeps freed buffers in pools for the next call. The garbage collector frees a
// pooled buffer that stays unused through two collections. Sign wipes its
// buffer before it pools it, even when it panics. Verify doesn't wipe its
// buffer, because it holds only the public key, the message, the signature and
// values derived from them. The wipe can't reach copies of
// secret values that the compiler leaves in stack frames or registers.
package faest

// The constant-time annotation: a function whose doc comment ends with the line
// "//faest:ct" handles secret data. _asm/ctcheck enforces that its compiled code
// has
//   - no conditional branch, except a loop back-edge whose bound is a
//     compile-time constant or a public parameter such as lambda, and the stack
//     check of the function prologue;
//   - no call, except a direct static call to another //faest:ct function and
//     the prologue's call to runtime.morestack*.
