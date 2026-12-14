package core

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"strconv"
	"testing"

	"go.dw1.io/x/crypto/faest/internal/aes"       //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/faesttest" //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/linalg"    //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/params"    //nolint:depguard // depguard has no allowlist without a config
)

// The differential test runs every slot of the generic tier's two tables, the
// constant-time sign table and the verify table with its variable-time AES
// twins, on the same seeded inputs. Their outputs must be byte-equal. Each case
// builds its inputs from the generator it gets, so both tables see the same.
// Later tiers extend the table of tiers to compare against generic.sign.

// newRNG returns the generator for seed.
func newRNG(seed uint64) *rand.Rand {
	var key [32]byte

	binary.LittleEndian.PutUint64(key[:], seed)

	return rand.New(rand.NewChaCha8(key)) //nolint:gosec // seeded test data
}

// randBytes returns n bytes from rng.
//
//nolint:varnamelen // test code uses short names and literals
func randBytes(rng *rand.Rand, n int) []byte {
	b := make([]byte, n)

	for i := range b {
		b[i] = byte(rng.Uint32()) //nolint:gosec // the low byte
	}

	return b
}

// statesBytes serializes Keccak states.
//
//nolint:nolintlint // test code uses short names and literals
func statesBytes(states [][25]uint64) []byte {
	out := make([]byte, 0, len(states)*200)

	for i := range states {
		for _, lane := range states[i] {
			out = binary.LittleEndian.AppendUint64(out, lane)
		}
	}

	return out
}

var lambdas = [...]int{128, 192, 256} //nolint:gochecknoglobals // test data

// edgeIV is an IV whose first word is close to wrapping, as are the tweaks
// below.
func edgeIV(rng *rand.Rand) [16]byte {
	iv := [16]byte(randBytes(rng, 16))

	binary.LittleEndian.PutUint32(iv[0:], 0xfffffffc)
	binary.LittleEndian.PutUint32(iv[12:], 0xfffffff0)

	return iv
}

// kernelCase runs one slot on inputs from rng and returns its outputs.
type kernelCase struct {
	name string
	run  func(t *testing.T, k *kernels, rng *rand.Rand) []byte
}

//nolint:gochecknoglobals,varnamelen // test data; one entry per slot, with short names
var kernelCases = []kernelCase{
	{"prgMany", func(_ *testing.T, k *kernels, rng *rand.Rand) []byte {
		var all []byte

		for _, lambda := range lambdas {
			lb := lambda / 8
			iv := edgeIV(rng)

			// Counts that are not a multiple of any lane count, and the
			// tweaks at both ends of the range.
			for _, count := range []int{1, 3, 5, 16, 17} {
				tweaks := make([]uint32, count)
				for i := range tweaks {
					tweaks[i] = rng.Uint32()
				}

				tweaks[0] = 0xffffffff
				tweaks[count-1] = 0x80000000

				const keyStride, outStride = 40, 200

				keys := randBytes(rng, count*keyStride)
				out := make([]byte, count*outStride)

				k.prgMany(lambda, &iv, keys, keyStride, tweaks, out, outStride, 4*lb+3)
				all = append(all, out...)
			}
		}

		return all
	}},
	{"expandLevel", func(_ *testing.T, k *kernels, rng *rand.Rand) []byte {
		var all []byte

		for _, lambda := range lambdas {
			lb := lambda / 8
			iv := edgeIV(rng)

			for _, count := range []int{1, 5, 16, 17, 33} {
				nodes := randBytes(rng, 2*count*lb)

				k.expandLevel(lambda, &iv, nodes, 0xfffffff0, count)
				all = append(all, nodes...)
			}
		}

		return all
	}},
	{"voleRows+voleFinish", func(_ *testing.T, k *kernels, rng *rand.Rand) []byte {
		var all []byte

		for _, lambda := range lambdas {
			iv := edgeIV(rng)

			// acc is opaque, so a batch's rows and the finished columns are
			// compared, for two batches into one accumulator.
			for _, nb := range []int{1, 5, 9, 19} {
				stride := (nb + 3) / 4 * 64
				acc := make([]byte, aes.VoleAccRows*stride)
				total := make([]byte, stride)
				columns := make([]byte, 4*stride)

				const seedStride = 48

				for _, tweak := range []uint32{0x80000000, 0xffffffff} {
					seeds := randBytes(rng, aes.VoleBatch*seedStride)
					k.voleRows(lambda, &iv, tweak, seeds, seedStride, nb, acc, stride, total)
					all = append(all, total...)
				}

				k.voleFinish(acc, stride, columns)
				all = append(all, columns...)
			}
		}

		return all
	}},
	{"absorb", func(_ *testing.T, k *kernels, rng *rand.Rand) []byte {
		all := make([]byte, 0, 1<<16)

		for _, rate := range []int{168, 136} {
			for _, n := range []int{1, 5, 33} {
				for _, nblocks := range []int{1, 3} {
					states := make([][25]uint64, n)
					for i := range states {
						for j := range states[i] {
							states[i][j] = rng.Uint64()
						}
					}

					const stride = 600

					data := randBytes(rng, n*stride)
					k.absorb(rate, states, data, stride, nblocks)
					all = append(all, statesBytes(states)...)
				}
			}
		}

		return all
	}},
	{"permute", func(_ *testing.T, k *kernels, rng *rand.Rand) []byte {
		all := make([]byte, 0, 1<<16)

		for _, n := range []int{1, 3, 16, 17, 64} {
			states := make([][25]uint64, n)
			for i := range states {
				for j := range states[i] {
					states[i][j] = rng.Uint64()
				}
			}

			k.permute(states)
			all = append(all, statesBytes(states)...)
		}

		return all
	}},
	{"leafHash", func(_ *testing.T, k *kernels, rng *rand.Rand) []byte {
		var all []byte

		for _, lambda := range lambdas {
			lb := lambda / 8
			uhash := [96]byte(randBytes(rng, 96))

			for _, n := range []int{1, 3, 16, 17} {
				x := randBytes(rng, n*4*lb)
				out := make([]byte, n*3*lb)

				k.leafHash(lambda, &uhash, x, out)
				all = append(all, out...)
			}
		}

		return all
	}},
	{"voleHash", func(_ *testing.T, k *kernels, rng *rand.Rand) []byte {
		var all []byte

		for _, lambda := range lambdas {
			lb := lambda / 8

			for _, ell := range []int{1, 7, 64, 100} {
				chall1 := randBytes(rng, 8*lb+8)

				var masks [10][32]byte
				for i := range masks {
					copy(masks[i][:], randBytes(rng, lb))
				}

				out := make([]byte, 4*lb)

				k.voleHash(lambda, ell, chall1, randBytes(rng, (ell+7)/8), nil, &masks, out)
				all = append(all, out...)

				k.voleHash(lambda, ell, chall1, nil, randBytes(rng, ell*lb), &masks, out)
				all = append(all, out...)
			}
		}

		return all
	}},
	{"lift", func(_ *testing.T, k *kernels, rng *rand.Rand) []byte {
		var all []byte

		for _, p := range params.All {
			stride := 8 * words(p.Ell)
			columns := randBytes(rng, p.DeltaBits*stride)
			rows := make([]byte, p.Ell*p.LambdaBytes)

			k.lift(p, columns, stride, rows, make([]byte, linalg.ScratchSize(p)))
			all = append(all, rows...)
		}

		return all
	}},
	{"gateLabels", func(_ *testing.T, k *kernels, rng *rand.Rand) []byte {
		var all []byte

		for _, p := range params.All {
			stride := 64
			columns := randBytes(rng, p.DeltaBits*stride)
			labels := make([]byte, p.NMult*32)

			k.gateLabels(p, columns, stride, labels, make([]byte, linalg.ScratchSize(p)))
			all = append(all, labels...)
		}

		return all
	}},
}

func TestKernelsDifferential(t *testing.T) {
	t.Parallel()

	for _, c := range kernelCases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			want := c.run(t, generic.sign, newRNG(1))
			got := c.run(t, generic.verify, newRNG(1))

			if len(want) == 0 {
				t.Fatal("the case produced no output")
			}

			if !bytes.Equal(got, want) {
				t.Errorf("verify table differs from the sign table (%d bytes)", len(want))
			}
		})
	}
}

// TestKernelsQSDifferential compares the whole proof state of the two tables
// after every call of the four QS kernels, on random rows and witnesses, for
// both the prover and the verifier.
//
//nolint:cyclop,funlen,gocognit,varnamelen // test code uses short names and literals
func TestKernelsQSDifferential(t *testing.T) {
	t.Parallel()

	for _, p := range params.All {
		if faesttest.Quick() && p.Tau != 17 {
			continue
		}

		for _, prove := range []bool{true, false} {
			t.Run(p.KeygenName+"/prove="+strconv.FormatBool(prove), func(t *testing.T) {
				t.Parallel()

				sign, verify := new(qsState), new(qsState)
				check := func(call string) {
					t.Helper()

					if *sign != *verify {
						t.Fatalf("state differs after %s", call)
					}
				}

				rng := newRNG(2)
				lb := p.LambdaBytes
				rows := randBytes(rng, p.Ell*lb)
				rows2 := bytes.Clone(rows)
				wit := randBytes(rng, p.EllBytes)
				owfIn := randBytes(rng, p.PKLength)
				owfOut := owfIn[p.OWFInputLength:]
				chall2 := randBytes(rng, 3*lb+8)
				delta := randBytes(rng, lb)
				d := randBytes(rng, p.EllBytes)

				if !prove {
					wit = nil

					copy(sign.delta[:], delta)
					copy(verify.delta[:], delta)
				}

				generic.sign.qsSetup(p, sign, chall2, prove)
				generic.verify.qsSetup(p, verify, chall2, prove)
				check("qsSetup")

				generic.sign.qsHorner(p, sign, rows, wit, d, prove)
				generic.verify.qsHorner(p, verify, rows2, wit, d, prove)
				check("qsHorner")

				if !bytes.Equal(rows, rows2) {
					t.Fatal("rows differ after qsHorner")
				}

				if !p.EM {
					generic.sign.qsKeySchedule(p, sign, rows, wit, prove)
					generic.verify.qsKeySchedule(p, verify, rows, wit, prove)
					check("qsKeySchedule")
				}

				for b := range p.Beta {
					for r := range p.Rounds / 2 {
						generic.sign.qsRound(p, sign, rows, wit, owfIn, owfOut, b, r, prove)
						generic.verify.qsRound(p, verify, rows, wit, owfIn, owfOut, b, r, prove)
						check("qsRound " + strconv.Itoa(b) + "," + strconv.Itoa(r))
					}
				}
			})
		}
	}
}
