package aes

import (
	"bytes"
	stdaes "crypto/aes"
	"fmt"
	"math/rand/v2"
	"testing"

	"go.dw1.io/x/crypto/faest/internal/faesttest" //nolint:depguard // depguard has no allowlist without a config
)

// newRand returns a deterministic generator so that failures reproduce.
func newRand(seed int) *rand.Rand {
	var s [32]byte

	s[0], s[1] = byte(seed), byte(seed>>8) //nolint:gosec // fixed-seed test data

	return rand.New(rand.NewChaCha8(s)) //nolint:gosec // fixed-seed test data
}

func randBytes(r *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32()) //nolint:gosec // fixed-seed test data
	}

	return b
}

// cipher is one block-cipher implementation under test.
type cipher struct {
	name    string
	expand  func(w []uint32, key []byte, keyWords, cols int)
	encrypt func(w []uint32, keyWords, cols int, state []byte)
	vartime bool
}

//nolint:gochecknoglobals // A fixed table shared by the tests.
var ciphers = []cipher{
	{"constant-time", ExpandKey, Encrypt, false},
	{"vartime", ExpandKeyVartime, encryptVartimeAES, true},
}

// encryptVartimeAES adapts EncryptVartime, which is AES only, to cipher.encrypt.
func encryptVartimeAES(sched []uint32, keyWords, _ int, state []byte) {
	EncryptVartime(sched, keyWords, state)
}

func (c cipher) run(key, plain []byte, keyWords, cols int) []byte {
	w := make([]uint32, cols*(Rounds(keyWords, cols)+1))
	c.expand(w, key, keyWords, cols)

	out := bytes.Clone(plain)
	c.encrypt(w, keyWords, cols, out)

	return out
}

func TestRijndaelGolden(t *testing.T) {
	t.Parallel()

	vectors := faesttest.Load(t, "../..").Rijndael
	if len(vectors) != 16 {
		t.Fatalf("got %d rijndael vectors, want 16", len(vectors))
	}

	for idx, vec := range vectors {
		impl := ciphers[0]
		if vec.Vartime {
			impl = ciphers[1]
		}

		t.Run(fmt.Sprintf("%d/nk%d_nb%d_%s", idx, vec.NK, vec.NB, impl.name), func(t *testing.T) {
			t.Parallel()

			if got := impl.run(vec.Key, vec.In, vec.NK, vec.NB); !bytes.Equal(got, vec.Out) {
				t.Errorf("got %x, want %x", got, vec.Out)
			}
		})
	}
}

func TestAgainstStdlib(t *testing.T) {
	t.Parallel()

	for _, impl := range ciphers {
		for _, keyWords := range []int{4, 6, 8} {
			t.Run(fmt.Sprintf("%s/AES-%d", impl.name, 32*keyWords), func(t *testing.T) {
				t.Parallel()

				r := newRand(keyWords)
				for range 64 {
					key, plain := randBytes(r, 4*keyWords), randBytes(r, 16)

					std, err := stdaes.NewCipher(key)
					if err != nil {
						t.Fatal(err)
					}

					want := make([]byte, 16)
					std.Encrypt(want, plain)

					if got := impl.run(key, plain, keyWords, 4); !bytes.Equal(got, want) {
						t.Fatalf("key %x plain %x: got %x, want %x", key, plain, got, want)
					}
				}
			})
		}
	}
}

// TestVartimeMatchesConstantTime compares the two block-cipher paths on random
// inputs, including the key schedule for the block sizes that the vartime
// cipher doesn't support.
func TestVartimeMatchesConstantTime(t *testing.T) {
	t.Parallel()

	for _, keyWords := range []int{4, 6, 8} {
		for _, cols := range []int{4, 6, 8} {
			t.Run(fmt.Sprintf("nk%d_nb%d", keyWords, cols), func(t *testing.T) {
				t.Parallel()

				r := newRand(16*keyWords + cols)
				for range 32 {
					key, plain := randBytes(r, 4*keyWords), randBytes(r, 4*cols)
					size := cols * (Rounds(keyWords, cols) + 1)
					ctKeys, vtKeys := make([]uint32, size), make([]uint32, size)
					ExpandKey(ctKeys, key, keyWords, cols)
					ExpandKeyVartime(vtKeys, key, keyWords, cols)

					if fmt.Sprint(ctKeys) != fmt.Sprint(vtKeys) {
						t.Fatalf("key %x: round keys differ", key)
					}

					if cols != 4 {
						continue
					}

					a, b := bytes.Clone(plain), bytes.Clone(plain)
					Encrypt(ctKeys, keyWords, cols, a)
					EncryptVartime(vtKeys, keyWords, b)

					if !bytes.Equal(a, b) {
						t.Fatalf("key %x plain %x: %x != %x", key, plain, a, b)
					}
				}
			})
		}
	}
}

func TestSubBytesLengths(t *testing.T) {
	t.Parallel()

	// Lengths on both sides of the 16, 32 and 64-byte group sizes, against the
	// S-box that the golden vectors pin down through the full cipher.
	var sbox [256]byte
	for i := range sbox {
		sbox[i] = byte(i)
	}

	SubBytes(sbox[:])

	if sbox[0] != 0x63 || sbox[1] != 0x7c || sbox[0x53] != 0xed || sbox[255] != 0x16 {
		t.Fatalf("S-box: got %#x %#x %#x %#x", sbox[0], sbox[1], sbox[0x53], sbox[255])
	}

	for _, size := range []int{0, 1, 16, 24, 32, 33, 63, 64, 65, 130} {
		plain := make([]byte, size)
		for i := range plain {
			plain[i] = byte(7 * i)
		}

		got := bytes.Clone(plain)
		SubBytes(got)

		for i, b := range plain {
			if got[i] != sbox[b] {
				t.Fatalf("len %d, byte %d: got %#x, want %#x", size, i, got[i], sbox[b])
			}
		}
	}
}
