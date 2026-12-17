package aes

import (
	"bytes"
	stdaes "crypto/aes"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"go.dw1.io/x/crypto/faest/internal/faesttest" //nolint:depguard // depguard has no allowlist without a config
)

type (
	prgManyFunc func(
		lambda int, ivec *[16]byte, keys []byte, keyStride int, tweaks []uint32,
		out []byte, outStride, outLen int,
	)
	expandLevelFunc func(lambda int, ivec *[16]byte, nodes []byte, first uint32, count int)
	voleRowsFunc    func(
		lambda int, ivec *[16]byte, tweak uint32, seeds []byte, seedStride, nblocks int,
		acc []byte, stride int, total []byte,
	)
)

// kernels is one implementation of the batch kernels.
type kernels struct {
	name        string
	prgMany     prgManyFunc
	expandLevel expandLevelFunc
	voleRows    voleRowsFunc
}

//nolint:gochecknoglobals // A fixed table shared by the tests.
var impls = []kernels{
	{"constant-time", PRGMany, ExpandLevel, VoleRows},
	{"vartime", PRGManyVartime, ExpandLevelVartime, VoleRowsVartime},
}

//nolint:gochecknoglobals // A fixed table shared by the tests.
var lambdas = []int{128, 192, 256}

// refStream is the keystream written from the C semantics with the standard
// library's AES: block b is the IV with b added to word 0 and the tweak to
// word 3, both modulo 2^32, encrypted under the key.
func refStream(tb testing.TB, key []byte, ivec *[16]byte, tweak uint32, length int) []byte {
	tb.Helper()

	blockCipher, err := stdaes.NewCipher(key)
	if err != nil {
		tb.Fatal(err)
	}

	out := make([]byte, 0, length+16)
	for b := uint32(0); len(out) < length; b++ {
		var blk [16]byte

		copy(blk[:], ivec[:])
		binary.LittleEndian.PutUint32(blk[0:], binary.LittleEndian.Uint32(ivec[0:])+b)
		binary.LittleEndian.PutUint32(blk[12:], binary.LittleEndian.Uint32(ivec[12:])+tweak)
		blockCipher.Encrypt(blk[:], blk[:])
		out = append(out, blk[:]...)
	}

	return out[:length]
}

func randIV(rng *rand.Rand) *[16]byte {
	return (*[16]byte)(randBytes(rng, 16))
}

func TestPRGGolden(t *testing.T) {
	t.Parallel()

	vectors := faesttest.Load(t, "../..").PRG
	if len(vectors) != 55 {
		t.Fatalf("got %d prg vectors, want 55", len(vectors))
	}

	for i, vec := range vectors {
		for _, impl := range impls {
			t.Run(fmt.Sprintf("%d/l%d_tweak%#x_len%d/%s", i, vec.Lambda, vec.Tweak, vec.Len, impl.name), func(t *testing.T) {
				t.Parallel()

				got := make([]byte, vec.Len)
				impl.prgMany(vec.Lambda, (*[16]byte)(vec.IV), vec.Key, 0, []uint32{vec.Tweak}, got, vec.Len, vec.Len)

				if !bytes.Equal(got, vec.Out) {
					t.Errorf("got %x, want %x", got, vec.Out)
				}
			})
		}
	}
}

// TestPRGMany covers the strides, the truncated last block, and several keys
// in one call, against the reference stream.
func TestPRGMany(t *testing.T) {
	t.Parallel()

	for _, impl := range impls {
		for _, lambda := range lambdas {
			t.Run(fmt.Sprintf("%s/l%d", impl.name, lambda), func(t *testing.T) {
				t.Parallel()

				rng := newRand(lambda)
				keyLen := lambda / 8

				for _, nkeys := range []int{0, 1, 3, 4, 5, 9} {
					for _, outLen := range []int{0, 1, 15, 16, 17, 48, 63, 64, 65, 100, 128} {
						keyStride, outStride := keyLen+3, outLen+5
						keys := randBytes(rng, nkeys*keyStride+1)
						ivec := randIV(rng)

						tweaks := make([]uint32, nkeys)
						for i := range tweaks {
							tweaks[i] = rng.Uint32()
						}

						out := randBytes(rng, nkeys*outStride+1)
						orig := bytes.Clone(out)

						impl.prgMany(lambda, ivec, keys, keyStride, tweaks, out, outStride, outLen)

						want := bytes.Clone(orig)

						for q := range nkeys {
							ks := refStream(t, keys[q*keyStride:q*keyStride+keyLen], ivec, tweaks[q], outLen)
							copy(want[q*outStride:], ks)
						}

						if !bytes.Equal(out, want) {
							t.Fatalf("nkeys=%d outLen=%d: got %x, want %x", nkeys, outLen, out, want)
						}
					}
				}
			})
		}
	}
}

func TestExpandLevel(t *testing.T) {
	t.Parallel()

	counts := []int{1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 33, 100}
	firsts := []uint32{0, 1, 5, 1023, 0xfffffffd}

	for _, impl := range impls {
		for _, lambda := range lambdas {
			t.Run(fmt.Sprintf("%s/l%d", impl.name, lambda), func(t *testing.T) {
				t.Parallel()

				rng := newRand(lambda + 1)
				keyLen := lambda / 8

				for _, count := range counts {
					for _, first := range firsts {
						ivec := randIV(rng)
						// Everything past 2*count*keyLen is a canary.
						buf := randBytes(rng, 2*count*keyLen+64)
						parents := bytes.Clone(buf[:count*keyLen])
						canary := bytes.Clone(buf[2*count*keyLen:])

						impl.expandLevel(lambda, ivec, buf, first, count)

						// The reference, out of place: PRGMany with the node
						// numbers as tweaks.
						tweaks := make([]uint32, count)
						for q := range tweaks {
							tweaks[q] = first + uint32(q)
						}

						want := make([]byte, 2*count*keyLen)
						PRGMany(lambda, ivec, parents, keyLen, tweaks, want, 2*keyLen, 2*keyLen)

						if !bytes.Equal(buf[:2*count*keyLen], want) {
							t.Fatalf("count=%d first=%#x: children differ", count, first)
						}

						if !bytes.Equal(buf[2*count*keyLen:], canary) {
							t.Fatalf("count=%d first=%#x: wrote past 2*count*keyLen", count, first)
						}
					}
				}
			})
		}
	}
}

// naiveVole is the specification of VoleRows and VoleFinish: one PRGMany row
// per seed, folded plainly. It returns the totals of each batch and the
// columns of the levels 0 to 3 over all batches.
func naiveVole(
	tb testing.TB, lambda int, ivec *[16]byte, tweak uint32, seeds []byte, nblocks, stride, batches int,
) ([][]byte, []byte) {
	tb.Helper()

	keyLen := lambda / 8
	totals, columns := make([][]byte, 0, batches), make([]byte, 4*stride)

	for b := range batches {
		total := make([]byte, stride)

		for seedIdx := range VoleBatch {
			seed := seeds[(b*VoleBatch+seedIdx)*keyLen:][:keyLen]
			row := make([]byte, 16*nblocks)
			PRGMany(lambda, ivec, seed, keyLen, []uint32{tweak}, row, len(row), len(row))

			for i, v := range row {
				total[i] ^= v

				for level := range 4 {
					if seedIdx>>level&1 != 0 {
						columns[level*stride+i] ^= v
					}
				}
			}
		}

		totals = append(totals, total)
	}

	return totals, columns
}

func TestVoleRows(t *testing.T) {
	t.Parallel()

	for _, impl := range impls {
		for _, lambda := range lambdas {
			t.Run(fmt.Sprintf("%s/l%d", impl.name, lambda), func(t *testing.T) {
				t.Parallel()

				rng := newRand(lambda + 2)
				// nblocks of 1 and 5 leave the last pass of 4 blocks short; 4 and
				// 8 fill it. The stride adds padding beyond the rows.
				for _, nblocks := range []int{1, 2, 3, 4, 5, 8, 9, 19} {
					for _, pad := range []int{0, 16, 48} {
						runVoleRows(t, impl, lambda, nblocks, pad, rng)
					}
				}
			})
		}
	}
}

// runVoleRows runs three batches of one vector through impl.voleRows and
// VoleFinish, and compares them with naiveVole.
func runVoleRows(t *testing.T, impl kernels, lambda, nblocks, pad int, rng *rand.Rand) {
	t.Helper()

	const batches = 3

	tweaks := []uint32{0x80000000, 0x80000005, 0xffffffff, 0}
	keyLen := lambda / 8
	stride := 16*nblocks + pad
	tweak := tweaks[(nblocks+pad)%len(tweaks)]
	ivec := randIV(rng)
	seedStride := keyLen + 7
	seeds := randBytes(rng, batches*VoleBatch*seedStride)

	// The kernel reads seeds at seedStride; the reference reads them packed.
	packed := make([]byte, 0, batches*VoleBatch*keyLen)
	for s := range batches * VoleBatch {
		packed = append(packed, seeds[s*seedStride:s*seedStride+keyLen]...)
	}

	totals, columns := naiveVole(t, lambda, ivec, tweak, packed, nblocks, stride, batches)
	acc := make([]byte, VoleAccRows*stride)

	for batch := range batches {
		total := randBytes(rng, stride+8) // stale content must go
		tail := bytes.Clone(total[stride:])
		impl.voleRows(lambda, ivec, tweak, seeds[batch*VoleBatch*seedStride:], seedStride, nblocks, acc, stride, total)

		if !bytes.Equal(total[:stride], totals[batch]) {
			t.Fatalf("nblocks=%d pad=%d batch %d: total differs", nblocks, pad, batch)
		}

		if !bytes.Equal(total[stride:], tail) {
			t.Fatalf("nblocks=%d pad=%d batch %d: wrote past stride", nblocks, pad, batch)
		}
	}

	// The tail of acc is not the generic layout's.
	if !bytes.Equal(acc[4*stride:], make([]byte, (VoleAccRows-4)*stride)) {
		t.Fatalf("nblocks=%d pad=%d: touched acc rows 4 and up", nblocks, pad)
	}

	got := randBytes(rng, 4*stride+8) // VoleFinish stores
	tail := bytes.Clone(got[4*stride:])
	VoleFinish(acc, stride, got)

	if !bytes.Equal(got[:4*stride], columns) {
		t.Fatalf("nblocks=%d pad=%d: columns differ", nblocks, pad)
	}

	if !bytes.Equal(got[4*stride:], tail) {
		t.Fatalf("nblocks=%d pad=%d: VoleFinish wrote past 4 columns", nblocks, pad)
	}
}

func TestVoleRowsShortStride(t *testing.T) {
	t.Parallel()

	defer func() {
		if recover() == nil {
			t.Error("VoleRows accepted a stride shorter than a row")
		}
	}()

	VoleRows(128, new([16]byte), 0, make([]byte, 16*16), 16, 2, make([]byte, 12*16), 16, make([]byte, 16))
}

// TestVartimeMatchesConstantTimeKernels compares the two paths of every kernel
// on the same random inputs.
func TestVartimeMatchesConstantTimeKernels(t *testing.T) {
	t.Parallel()

	for _, lambda := range lambdas {
		t.Run(fmt.Sprintf("l%d", lambda), func(t *testing.T) {
			t.Parallel()

			rng := newRand(lambda + 3)
			keyLen := lambda / 8
			ivec := randIV(rng)

			keys := randBytes(rng, 20*keyLen)

			tweaks := make([]uint32, 20)
			for i := range tweaks {
				tweaks[i] = rng.Uint32()
			}

			ctOut, vtOut := make([]byte, 20*100), make([]byte, 20*100)
			PRGMany(lambda, ivec, keys, keyLen, tweaks, ctOut, 100, 97)
			PRGManyVartime(lambda, ivec, keys, keyLen, tweaks, vtOut, 100, 97)

			if !bytes.Equal(ctOut, vtOut) {
				t.Error("PRGMany differs")
			}

			nodes := randBytes(rng, 2*37*keyLen)
			ctOut, vtOut = bytes.Clone(nodes), bytes.Clone(nodes)
			ExpandLevel(lambda, ivec, ctOut, 0xfffffff0, 37)
			ExpandLevelVartime(lambda, ivec, vtOut, 0xfffffff0, 37)

			if !bytes.Equal(ctOut, vtOut) {
				t.Error("ExpandLevel differs")
			}

			const nblocks, stride = 11, 192

			seeds := randBytes(rng, VoleBatch*keyLen)
			accA, accB := make([]byte, VoleAccRows*stride), make([]byte, VoleAccRows*stride)
			totA, totB := make([]byte, stride), make([]byte, stride)
			VoleRows(lambda, ivec, 0x80000003, seeds, keyLen, nblocks, accA, stride, totA)
			VoleRowsVartime(lambda, ivec, 0x80000003, seeds, keyLen, nblocks, accB, stride, totB)

			if !bytes.Equal(accA, accB) || !bytes.Equal(totA, totB) {
				t.Error("VoleRows differs")
			}
		})
	}
}

// wrapCase is an IV word 0 and word 3 and a tweak that make a counter wrap.
type wrapCase struct {
	name  string
	word0 uint32
	word3 uint32
	tweak uint32
}

// TestCounterWrap checks the 32-bit wrap of the block counter and of the
// tweak, which the golden vectors reach only for the tweak.
func TestCounterWrap(t *testing.T) {
	t.Parallel()

	for _, tcase := range []wrapCase{
		{"counter wraps after four blocks", 0xfffffffc, 5, 0xffffffff},
		{"tweak wraps word 3", 0, 0xfffffff0, 0x20},
		{"both at the top", 0xffffffff, 0xffffffff, 0xffffffff},
		{"no wrap", 1, 2, 3},
	} {
		for _, impl := range impls {
			for _, lambda := range lambdas {
				t.Run(fmt.Sprintf("%s/%s/l%d", tcase.name, impl.name, lambda), func(t *testing.T) {
					t.Parallel()

					rng := newRand(lambda + 4)
					ivec := randIV(rng)
					binary.LittleEndian.PutUint32(ivec[0:], tcase.word0)
					binary.LittleEndian.PutUint32(ivec[12:], tcase.word3)

					checkWrapPRG(t, impl, lambda, ivec, tcase.tweak, rng)
					checkWrapExpandLevel(t, impl, lambda, ivec, tcase.tweak, rng)
					checkWrapVoleRows(t, impl, lambda, ivec, tcase.tweak, rng)
				})
			}
		}
	}
}

func checkWrapPRG(t *testing.T, impl kernels, lambda int, ivec *[16]byte, tweak uint32, rng *rand.Rand) {
	t.Helper()

	keyLen := lambda / 8
	key := randBytes(rng, keyLen)
	got := make([]byte, 128)
	impl.prgMany(lambda, ivec, key, keyLen, []uint32{tweak}, got, 128, 128)

	if want := refStream(t, key, ivec, tweak, 128); !bytes.Equal(got, want) {
		t.Errorf("PRGMany: got %x, want %x", got, want)
	}
}

// checkWrapExpandLevel wraps the tweak through the node numbers.
func checkWrapExpandLevel(t *testing.T, impl kernels, lambda int, ivec *[16]byte, first uint32, rng *rand.Rand) {
	t.Helper()

	keyLen := lambda / 8
	parents := randBytes(rng, 4*keyLen)
	nodes := make([]byte, 8*keyLen)
	copy(nodes, parents)
	impl.expandLevel(lambda, ivec, nodes, first, 4)

	for q := range 4 {
		want := refStream(t, parents[q*keyLen:(q+1)*keyLen], ivec, first+uint32(q), 2*keyLen)
		if !bytes.Equal(nodes[2*q*keyLen:(2*q+2)*keyLen], want) {
			t.Errorf("ExpandLevel node %d differs", q)
		}
	}
}

// checkWrapVoleRows wraps the counter through a row of 9 blocks.
func checkWrapVoleRows(t *testing.T, impl kernels, lambda int, ivec *[16]byte, tweak uint32, rng *rand.Rand) {
	t.Helper()

	const nblocks, stride = 9, 192

	keyLen := lambda / 8
	seeds := randBytes(rng, VoleBatch*keyLen)
	acc, total := make([]byte, VoleAccRows*stride), make([]byte, stride)
	impl.voleRows(lambda, ivec, tweak, seeds, keyLen, nblocks, acc, stride, total)

	wantTotal := make([]byte, stride)

	for seed := range VoleBatch {
		for i, v := range refStream(t, seeds[seed*keyLen:(seed+1)*keyLen], ivec, tweak, 16*nblocks) {
			wantTotal[i] ^= v
		}
	}

	if !bytes.Equal(total, wantTotal) {
		t.Errorf("VoleRows total differs")
	}
}

// FuzzPRGMany checks that the constant-time and vartime kernels agree with
// each other and with the reference stream.
func FuzzPRGMany(f *testing.F) {
	f.Add(bytes.Repeat([]byte{1}, 16), make([]byte, 16), uint32(0), uint16(0))
	f.Add(bytes.Repeat([]byte{2}, 24), bytes.Repeat([]byte{0xff}, 16), uint32(0xffffffff), uint16(129))
	f.Add(bytes.Repeat([]byte{3}, 32), []byte{0xfc, 0xff, 0xff, 0xff, 1}, uint32(0x80000000), uint16(64))
	f.Add([]byte{}, []byte{}, uint32(7), uint16(17))

	f.Fuzz(func(t *testing.T, seed, ivSeed []byte, tweak uint32, size uint16) {
		// A key of 16, 24 or 32 bytes made of the seed, cycled; the IV the
		// same, to 16 bytes.
		keyLen := 16 + 8*(len(seed)%3)

		key, ivb := make([]byte, keyLen), make([]byte, 16)
		for i := range key {
			if len(seed) > 0 {
				key[i] = seed[i%len(seed)]
			}
		}

		for i := range ivb {
			if len(ivSeed) > 0 {
				ivb[i] = ivSeed[i%len(ivSeed)]
			}
		}

		ivec := (*[16]byte)(ivb)
		outLen := int(size) % 300

		gotCT, gotVT := make([]byte, outLen), make([]byte, outLen)
		PRGMany(8*keyLen, ivec, key, keyLen, []uint32{tweak}, gotCT, outLen, outLen)
		PRGManyVartime(8*keyLen, ivec, key, keyLen, []uint32{tweak}, gotVT, outLen, outLen)

		if !bytes.Equal(gotCT, gotVT) {
			t.Fatalf("constant-time %x != vartime %x", gotCT, gotVT)
		}

		if want := refStream(t, key, ivec, tweak, outLen); !bytes.Equal(gotCT, want) {
			t.Fatalf("got %x, want %x", gotCT, want)
		}
	})
}

// TestKernelNegativeSizes checks that the kernels reject a negative count,
// length or stride by name. A negative size passes every comparison against a
// buffer length, and an assembly kernel has no slice bound to stop it.
func TestKernelNegativeSizes(t *testing.T) {
	t.Parallel()

	const lambda, keyLen = 128, 16

	ivec := new([16]byte)
	big := make([]byte, 4096)

	cases := []struct {
		name string
		want string // a substring of the kernel's own panic message
		call func(impl kernels)
	}{
		{"PRGMany outLen", "PRGMany negative size", func(impl kernels) {
			impl.prgMany(lambda, ivec, big, keyLen, []uint32{0}, big[2048:], 64, -5)
		}},
		{"ExpandLevel count", "ExpandLevel negative count", func(impl kernels) {
			impl.expandLevel(lambda, ivec, big, 0, -1)
		}},
		{"VoleRows nblocks and stride", "VoleRows negative size", func(impl kernels) {
			impl.voleRows(lambda, ivec, 0, big, keyLen, -1, big[1024:], -5, big[3072:3072])
		}},
		{"VoleRows nblocks", "VoleRows negative size", func(impl kernels) {
			impl.voleRows(lambda, ivec, 0, big, keyLen, -1, big[1024:], 32, big[3072:])
		}},
		{"VoleFinish stride", "VoleFinish negative stride", func(kernels) {
			VoleFinish(big, -1, big[1024:])
		}},
	}

	for _, impl := range impls {
		for _, tc := range cases {
			t.Run(impl.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()

				mustPanic(t, tc.want, func() { tc.call(impl) })
			})
		}
	}
}

// mustPanic fails the test unless call panics with a message that contains
// want. Checking the message proves that the kernel's own check fired, and not
// an index error further in.
func mustPanic(t *testing.T, want string, call func()) {
	t.Helper()

	defer func() {
		got := recover()
		if got == nil {
			t.Errorf("did not panic, want %q", want)

			return
		}

		if msg := fmt.Sprint(got); !strings.Contains(msg, want) {
			t.Errorf("panic = %q, want it to contain %q", msg, want)
		}
	}()

	call()
}

const errLambda = "aes: unsupported lambda"

// TestPRGManyOverlappingOutput checks that PRGMany rejects an output stride
// shorter than the output length: key 1's keystream would overwrite the tail of
// key 0's.
func TestPRGManyOverlappingOutput(t *testing.T) {
	t.Parallel()

	for _, impl := range impls {
		t.Run(impl.name, func(t *testing.T) {
			t.Parallel()

			keys := make([]byte, 32)
			out := make([]byte, 64)

			mustPanic(t, "PRGMany stride is shorter", func() {
				impl.prgMany(128, new([16]byte), keys, 16, []uint32{0, 1}, out, 16, 32)
			})
		})
	}
}

// TestPRGManyStrides checks the strides that PRGMany accepts: equal to the
// lengths, and any outStride for a single key.
func TestPRGManyStrides(t *testing.T) {
	t.Parallel()

	for _, impl := range impls {
		t.Run(impl.name, func(t *testing.T) {
			t.Parallel()

			rng := newRand(1)
			ivec := randIV(rng)
			keys := randBytes(rng, 32)

			got := make([]byte, 64)
			impl.prgMany(128, ivec, keys, 16, []uint32{3, 4}, got, 32, 32)

			for q := range 2 {
				if want := refStream(t, keys[16*q:16*q+16], ivec, uint32(3+q), 32); !bytes.Equal(got[32*q:32*q+32], want) {
					t.Errorf("key %d differs", q)
				}
			}

			// One key never overlaps another, so outStride is unused.
			single := make([]byte, 32)
			impl.prgMany(128, ivec, keys, 16, []uint32{3}, single, 0, 32)

			if want := refStream(t, keys[:16], ivec, 3, 32); !bytes.Equal(single, want) {
				t.Error("single key differs")
			}
		})
	}
}

// TestUnsupportedLambda checks that every kernel rejects a lambda other than
// 128, 192 and 256, which would otherwise run a nonstandard Rijndael.
func TestUnsupportedLambda(t *testing.T) {
	t.Parallel()

	for _, impl := range impls {
		for _, lambda := range []int{0, 64, 160, 224, 512} {
			t.Run(fmt.Sprintf("%s/l%d", impl.name, lambda), func(t *testing.T) {
				t.Parallel()

				ivec := new([16]byte)
				buf := make([]byte, 64*16)

				t.Run("PRGMany", func(t *testing.T) {
					t.Parallel()

					mustPanic(t, errLambda, func() {
						impl.prgMany(lambda, ivec, buf, 32, []uint32{0}, buf[512:], 64, 64)
					})
				})
				t.Run("ExpandLevel", func(t *testing.T) {
					t.Parallel()

					mustPanic(t, errLambda, func() { impl.expandLevel(lambda, ivec, buf, 0, 1) })
				})
				t.Run("VoleRows", func(t *testing.T) {
					t.Parallel()

					mustPanic(t, errLambda, func() {
						impl.voleRows(lambda, ivec, 0, buf, 32, 1, buf, 64, buf)
					})
				})
			})
		}
	}
}

// TestKernelLengthChecks checks that the kernels reject buffers that are too
// short or strides that make the buffers of different keys overlap, including
// slices whose capacity would let a bare reslice succeed.
func TestKernelLengthChecks(t *testing.T) {
	t.Parallel()

	const lambda, keyLen = 128, 16

	ivec := new([16]byte)
	big := make([]byte, 4096)

	cases := []struct {
		name string
		want string // a substring of the kernel's own panic message
		call func(impl kernels)
	}{
		{"PRGMany keyStride below key length", "PRGMany stride is shorter", func(impl kernels) {
			impl.prgMany(lambda, ivec, big, keyLen-1, []uint32{0, 1}, big[2048:], 64, 64)
		}},
		{"PRGMany keys short", "PRGMany buffer is too short", func(impl kernels) {
			impl.prgMany(lambda, ivec, big[:31], keyLen, []uint32{0, 1}, big[2048:], 64, 64)
		}},
		{"PRGMany out short", "PRGMany buffer is too short", func(impl kernels) {
			impl.prgMany(lambda, ivec, big, keyLen, []uint32{0, 1}, big[2048:2048+127], 64, 64)
		}},
		{"ExpandLevel nodes short", "ExpandLevel nodes is too short", func(impl kernels) {
			impl.expandLevel(lambda, ivec, big[:2*4*keyLen-1], 0, 4)
		}},
		{"VoleRows seedStride below key length", "VoleRows seeds are too short", func(impl kernels) {
			impl.voleRows(lambda, ivec, 0, big, keyLen-1, 2, big[1024:], 32, big[3072:])
		}},
		{"VoleRows seeds short", "VoleRows seeds are too short", func(impl kernels) {
			impl.voleRows(lambda, ivec, 0, big[:VoleBatch*keyLen-1], keyLen, 2, big[1024:], 32, big[3072:])
		}},
		{"VoleRows acc short", "VoleRows acc is too short", func(impl kernels) {
			impl.voleRows(lambda, ivec, 0, big, keyLen, 2, big[1024:1024+VoleAccRows*32-1], 32, big[3072:])
		}},
		{"VoleRows acc sized for 4 rows", "VoleRows acc is too short", func(impl kernels) {
			impl.voleRows(lambda, ivec, 0, big, keyLen, 2, big[1024:1024+4*32], 32, big[3072:])
		}},
		{"VoleRows total short", "VoleRows total is too short", func(impl kernels) {
			impl.voleRows(lambda, ivec, 0, big, keyLen, 2, big[1024:], 32, big[3072:3072+31])
		}},
		{"VoleFinish acc short", "VoleFinish acc is too short", func(kernels) {
			VoleFinish(big[:VoleAccRows*32-1], 32, big[1024:])
		}},
		{"VoleFinish acc sized for 4 rows", "VoleFinish acc is too short", func(kernels) {
			VoleFinish(big[:4*32], 32, big[1024:])
		}},
		{"VoleFinish columns short", "VoleFinish columns is too short", func(kernels) {
			VoleFinish(big, 32, big[1024:1024+4*32-1])
		}},
	}

	for _, impl := range impls {
		for _, tc := range cases {
			t.Run(impl.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()

				mustPanic(t, tc.want, func() { tc.call(impl) })
			})
		}
	}
}
