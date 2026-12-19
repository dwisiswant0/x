// Package uov provides UOV post-quantum digital signatures in pure Go.
//
// UOV (Unbalanced Oil and Vinegar) is a multivariate signature scheme, and a
// third-round candidate in NIST's search for additional post-quantum
// signatures. This package ports the rust-uov crate, which follows the Round 3
// specification, with its four parameter sets, to Go without cgo. Keys and
// signatures are byte for byte the same as the crate's and as those of pqov,
// the reference implementation.
//
// This package is experimental. Its API may change, and it is tagged v0 only.
//
// # Choosing a parameter set
//
// [IS] is NIST level 1 with the smallest signatures, 96 bytes, and is the one
// to use when unsure. [IP] is also level 1, with a smaller public key and
// faster operations, but 135-byte signatures. [III] and [V] are levels 3 and 5,
// with much larger keys. [Params.PublicKeySize],
// [Params.CompressedPublicKeySize], [Params.PrivateKeySize] and
// [Params.SignatureSize] report the sizes.
//
// # Keys
//
// [GenerateKey] makes a key, and [NewKeyFromSeed] makes the same key from the
// same 32-byte seed. [PrivateKey.Seed] returns that seed, which is all there is
// to store: [PrivateKey.Bytes] returns the expanded key, which begins with it.
//
// Public keys are large: 47 KB to 447 KB compressed, 321 KB to 3.2 MB
// expanded. [PrivateKey.CompressedPublicKey] returns the compressed form, and
// [NewPublicKey] loads either form. Loading a compressed key expands it with
// AES-128, so load a key once and keep it.
//
// # Signing and verifying
//
// [PrivateKey.Sign] and [Verify] work on the message itself, not a digest of
// it, so pass the message to Sign and no hash in its opts. Sign reads a
// 16-byte salt from its [io.Reader], so the same message signed twice gives
// two different signatures, and both verify. The salt needs to be unique, not
// secret: a reader that repeats itself only makes Sign repeat its signature of
// the same message, and can't leak the key.
//
// [Options.NewXOF] replaces SHAKE256 in signing and verifying, which is faster
// for long messages with a faster XOF. Such signatures verify only with the
// same XOF, and no other UOV implementation accepts them.
//
// # Differences from pqov
//
// This package follows rust-uov where it differs from pqov. Sign gives up
// after 255 vinegar attempts, where pqov makes 256. Its Gaussian elimination
// looks for a pivot among the 64 bits of candidates from the diagonal on, where
// pqov searches all of them, so about once in 2^64 pivots it moves on to the
// next vinegar where pqov would have found a pivot. Signatures differ from pqov's only in
// those cases, and they verify the same way.
package uov
