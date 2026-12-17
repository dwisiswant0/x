package core

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"unsafe"

	"go.dw1.io/x/crypto/faest/internal/aes"       //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/faesttest" //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/linalg"    //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/params"    //nolint:depguard // depguard has no allowlist without a config
)

// The differential test runs the ten kernel slots that take plain buffers on
// every table of every usable tier, and compares the outputs with those of the
// constant-time table of the generic tier. The four QS slots keep their state
// in qsState and have their own test (kernels_qs_internal_test.go). The inputs
// come from faesttest.Guarded, so that a kernel that reads past one faults, and
// the outputs sit between canaries, so that a kernel that writes past one is
// caught. Each case builds its inputs from the generator it gets, so every
// table sees the same ones, and fills its scratch with garbage of its own, so
// that the result can't depend on what the scratch held. A slot's shapes are
// its edge cases. They are also the seeds of its fuzz target and, in part, the
// shapes of its benchmark.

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

// setsOf returns the parameter sets of a security level, or all of them for 0.
func setsOf(lambda int) []*params.Params {
	if lambda == 0 {
		return params.All[:]
	}

	return slices.DeleteFunc(slices.Clone(params.All[:]), func(p *params.Params) bool { return p.Lambda != lambda })
}

// A table is one kernels value of a tier, named for the subtests.
type table struct {
	name string
	k    *kernels
}

// usableTiers returns the tiers that this CPU can run.
func usableTiers() []*Tier {
	return slices.DeleteFunc(Tiers(), func(tier *Tier) bool { return !tier.Usable() })
}

// candidateTables returns the tables to test against the reference, which is
// genericSign: both tables of every usable tier, or the one table of a tier that
// uses it for both.
func candidateTables() []table {
	var out []table

	for _, tier := range usableTiers() {
		out = append(out, table{tier.Name + "/sign", tier.sign})

		if tier.verify != tier.sign {
			out = append(out, table{tier.Name + "/verify", tier.verify})
		}
	}

	return slices.DeleteFunc(out, func(tbl table) bool { return tbl.k == genericSign })
}

// kenv is what a case builds its calls from: the table under test, a generator
// for the inputs and another for the scratch content, and the canaries of the
// outputs.
type kenv struct {
	tb     testing.TB
	k      *kernels
	rng    *rand.Rand
	junk   *rand.Rand
	checks []func() error
}

// newKenv returns the environment of one run. seed fixes the inputs and junk
// the scratch.
func newKenv(tb testing.TB, k *kernels, seed, junk uint64) *kenv {
	tb.Helper()

	return &kenv{tb: tb, k: k, rng: newRNG(seed), junk: newRNG(junk), checks: nil}
}

// input returns a copy of b that ends at a guard page.
func (e *kenv) input(b []byte) []byte {
	e.tb.Helper()

	guarded := faesttest.Guarded(e.tb, len(b))
	copy(guarded, b)

	return guarded
}

// random returns n random bytes that end at a guard page.
func (e *kenv) random(n int) []byte {
	e.tb.Helper()

	return e.input(randBytes(e.rng, n))
}

// output returns n zero bytes between canaries, which err checks.
func (e *kenv) output(n int) []byte {
	out, check := faesttest.Canaried(n)
	e.checks = append(e.checks, check)

	return out
}

// dirty is output with every byte set to 0xcc, so that a kernel that doesn't
// write a byte it should leaves the mark.
func (e *kenv) dirty(n int) []byte {
	out := e.output(n)

	for i := range out {
		out[i] = 0xcc
	}

	return out
}

// states returns n random Keccak states that end at a guard page.
//
//nolint:varnamelen // test code uses short names and literals
func (e *kenv) states(n int) [][25]uint64 {
	e.tb.Helper()

	if n == 0 {
		return nil
	}

	// The end of a guarded slice is page-aligned, and 200 is a multiple of 8, so
	// the start is aligned for a uint64.
	raw := e.random(n * 200)

	return unsafe.Slice((*[25]uint64)(unsafe.Pointer(unsafe.SliceData(raw))), n) //nolint:gosec // see above
}

// scratch returns the scratch of a run of one of sets, or of any set if there
// are none, with the size that newWork gives the smallest of them, filled with
// garbage, and ending at a guard page.
func (e *kenv) scratch(sets []*params.Params) []byte {
	e.tb.Helper()

	if len(sets) == 0 {
		sets = params.All[:]
	}

	size := 0

	for i, p := range sets {
		need := max(e.k.scratchNeed(p), linalg.ScratchSize(p))
		if i == 0 || need < size {
			size = need
		}
	}

	return e.input(randBytes(e.junk, size))
}

// err reports the first canary that a kernel overwrote.
func (e *kenv) err() error {
	for _, check := range e.checks {
		err := check()
		if err != nil {
			return err
		}
	}

	return nil
}

// kshape is the shape of one call of a slot. A slot reads the fields it needs.
type kshape struct {
	name string

	set     *params.Params // lift and gateLabels
	lambda  int
	count   int // keys, nodes, batches, states or leaves
	nb      int // AES blocks of a VOLE row
	nblocks int // Keccak blocks
	rate    int
	ell     int
	outLen  int
	first   uint32 // the tweak of the first node
	pad     int    // bytes of stride beyond the minimum; for the VOLE slots, blocks of 64
	rows    bool   // the VOLE hash of rows rather than of bits
}

// kslot is a kernel slot and the cases that exercise it.
type kslot struct {
	name   string
	shapes []kshape // the edge cases
	bench  []kshape
	// vary returns a valid shape near s, moved by x and y.
	vary func(s kshape, x, y uint16) kshape
	// prepare builds the inputs of s in e, and returns the call of the kernels
	// and a function that returns every output after it.
	prepare func(e *kenv, s kshape) (call func(), out func() []byte)
}

// cycle returns lo + (v-lo+x) mod n: v moved by x within [lo, lo+n).
func cycle(v, lo, n int, x uint16) int {
	return lo + (v-lo+int(x))%n
}

//nolint:gochecknoglobals,exhaustruct,exhaustruct_v5 // test data; a slot sets the shape fields it reads
var kernelSlots = []kslot{
	{
		name: "prgMany",
		shapes: func() []kshape {
			// Counts that are not a multiple of any lane count, and those
			// around the 8 keys of a batch of the vaes_avx2 kernels.
			out := make([]kshape, 0, 14*len(lambdas))

			for _, lambda := range lambdas {
				for _, count := range []int{1, 3, 5, 7, 8, 9, 15, 16, 17, 31} {
					out = append(out, kshape{
						name: fmt.Sprintf("l%d/n%d", lambda, count), lambda: lambda, count: count,
						outLen: 4*lambda/8 + 3, pad: 8,
					})
				}

				out = append(out,
					kshape{name: fmt.Sprintf("l%d/n4/short", lambda), lambda: lambda, count: 4, outLen: 1},
					kshape{name: fmt.Sprintf("l%d/n8/tight", lambda), lambda: lambda, count: 8, outLen: 64},
					// Lengths that end 17 to 31 bytes into a pair of blocks, in
					// the first pair and in a later one, so that the slow path
					// copies part of the second block, with 9 keys so that the
					// vaes_avx2 kernels take them rather than aesni's.
					kshape{name: fmt.Sprintf("l%d/n9/len20", lambda), lambda: lambda, count: 9, outLen: 20, pad: 8},
					kshape{
						name: fmt.Sprintf("l%d/n9/tail19", lambda), lambda: lambda, count: 9,
						outLen: 4*lambda/8 + 19, pad: 8,
					},
				)
			}

			return out
		}(),
		bench: []kshape{
			{name: "l128/n16", lambda: 128, count: 16, outLen: 64},
			{name: "l256/n16", lambda: 256, count: 16, outLen: 128},
			// Counts below the 8 keys of a vaes_avx2 batch.
			{name: "l128/n3", lambda: 128, count: 3, outLen: 64},
			{name: "l128/n5", lambda: 128, count: 5, outLen: 64},
			{name: "l256/n3", lambda: 256, count: 3, outLen: 128},
			{name: "l256/n5", lambda: 256, count: 5, outLen: 128},
		},
		vary: func(s kshape, x, y uint16) kshape {
			s.count, s.outLen = cycle(s.count, 1, 40, x), cycle(s.outLen, 1, 200, y)

			return s
		},
		prepare: preparePRGMany,
	},
	{
		name: "expandLevel",
		shapes: func() []kshape {
			out := make([]kshape, 0, 9*len(lambdas))

			for _, lambda := range lambdas {
				for _, count := range []int{1, 5, 7, 8, 9, 15, 16, 17, 33} {
					out = append(out, kshape{
						name: fmt.Sprintf("l%d/n%d", lambda, count), lambda: lambda, count: count, first: 0xfffffff0,
					})
				}
			}

			return out
		}(),
		bench: []kshape{
			{name: "l128/n256", lambda: 128, count: 256},
			{name: "l256/n256", lambda: 256, count: 256},
		},
		vary: func(s kshape, x, y uint16) kshape {
			s.count = cycle(s.count, 1, 70, x)
			s.first += uint32(y) * 0x10001

			return s
		},
		prepare: prepareExpandLevel,
	},
	{
		name:   "voleRows",
		shapes: voleShapes([]int{1, 2, 4, 5, 6, 9, 16, 19}, []int{2}, []int{0}),
		bench: []kshape{
			{name: "l128/nb20", lambda: 128, nb: 20, count: 1},
			{name: "l256/nb20", lambda: 256, nb: 20, count: 1},
		},
		vary: func(s kshape, x, y uint16) kshape {
			s.nb, s.count = cycle(s.nb, 1, 24, x), cycle(s.count, 1, 3, y)

			return s
		},
		prepare: prepareVole,
	},
	{
		name:   "voleFinish",
		shapes: voleShapes([]int{1, 9}, []int{1, 3}, []int{0, 1}),
		// No batches: the call is the finish alone.
		bench: []kshape{{name: "l128/nb20", lambda: 128, nb: 20}},
		vary: func(s kshape, x, y uint16) kshape {
			s.count, s.pad = cycle(s.count, 1, 4, x), cycle(s.pad, 0, 3, y)

			return s
		},
		prepare: prepareVole,
	},
	{
		name: "absorb",
		shapes: func() []kshape {
			out := make([]kshape, 0, 36)

			for _, rate := range []int{168, 136} {
				// 7, 8, 9 and 15 are the remainders of the 8-state groups of the
				// avx512 kernel, and 4, 5 and 9 blocks are its chunk boundaries.
				for _, count := range []int{1, 5, 7, 8, 9, 15, 33} {
					for _, nblocks := range []int{1, 3} {
						out = append(out, kshape{
							name: fmt.Sprintf("r%d/n%d/b%d", rate, count, nblocks), rate: rate, count: count,
							nblocks: nblocks, pad: 96,
						})
					}
				}

				for _, nblocks := range []int{4, 5, 9} {
					out = append(out, kshape{
						name: fmt.Sprintf("r%d/n9/b%d", rate, nblocks), rate: rate, count: 9,
						nblocks: nblocks, pad: 96,
					})
				}
			}

			// The smallest and the largest rate: the first and the last exit
			// of the 24-lane chain of the neon_sha3 kernel, with an odd count.
			for _, rate := range []int{8, 192} {
				out = append(out, kshape{
					name: fmt.Sprintf("r%d/n3/b2", rate), rate: rate, count: 3, nblocks: 2, pad: 96,
				})
			}

			return out
		}(),
		bench: []kshape{
			{name: "r168/n17/b3", rate: 168, count: 17, nblocks: 3},
			{name: "r136/n17/b3", rate: 136, count: 17, nblocks: 3},
		},
		vary: func(s kshape, x, y uint16) kshape {
			// Any multiple of 8 below 200 is a valid rate.
			s.count, s.nblocks = cycle(s.count, 1, 40, x), cycle(s.nblocks, 1, 9, y)
			s.rate = 8 * cycle(s.rate/8, 1, 24, y>>8)

			return s
		},
		prepare: prepareAbsorb,
	},
	{
		name: "permute",
		shapes: func() []kshape {
			out := make([]kshape, 0, 9)

			for _, count := range []int{1, 3, 7, 8, 9, 15, 16, 17, 64} {
				out = append(out, kshape{name: fmt.Sprintf("n%d", count), count: count})
			}

			return out
		}(),
		bench: []kshape{{name: "n64", count: 64}},
		vary: func(s kshape, x, _ uint16) kshape {
			s.count = cycle(s.count, 1, 80, x)

			return s
		},
		prepare: preparePermute,
	},
	{
		name: "leafHash",
		shapes: func() []kshape {
			out := make([]kshape, 0, 6*len(lambdas))

			for _, lambda := range lambdas {
				for _, count := range []int{1, 2, 3, 7, 16, 17} {
					out = append(out, kshape{name: fmt.Sprintf("l%d/n%d", lambda, count), lambda: lambda, count: count})
				}
			}

			return out
		}(),
		bench: []kshape{
			{name: "l128/n16", lambda: 128, count: 16},
			{name: "l256/n16", lambda: 256, count: 16},
		},
		vary: func(s kshape, x, _ uint16) kshape {
			s.count = cycle(s.count, 1, 40, x)

			return s
		},
		prepare: prepareLeafHash,
	},
	{
		name: "voleHash",
		shapes: func() []kshape {
			out := make([]kshape, 0, 12*len(lambdas))

			for _, lambda := range lambdas {
				for _, ell := range []int{1, 7, 8, 15, 64, 100} {
					for _, rows := range []bool{false, true} {
						src := map[bool]string{false: "bits", true: "rows"}[rows]
						out = append(out, kshape{
							name: fmt.Sprintf("l%d/ell%d/%s", lambda, ell, src), lambda: lambda, ell: ell, rows: rows,
						})
					}
				}
			}

			return out
		}(),
		bench: []kshape{
			{name: "l128/ell1000/bits", lambda: 128, ell: 1000},
			{name: "l128/ell1000/rows", lambda: 128, ell: 1000, rows: true},
			{name: "l256/ell1000/rows", lambda: 256, ell: 1000, rows: true},
		},
		vary: func(s kshape, x, y uint16) kshape {
			s.ell, s.rows = cycle(s.ell, 1, 300, x), s.rows != (y&1 == 1)

			return s
		},
		prepare: prepareVoleHash,
	},
	{
		name:   "lift",
		shapes: setShapes(),
		bench:  benchSetShapes(),
		vary: func(s kshape, x, _ uint16) kshape {
			s.pad = int(x) % 200

			return s
		},
		prepare: prepareLift,
	},
	{
		name:   "gateLabels",
		shapes: setShapes(),
		bench:  []kshape{{name: "FAEST-128f", set: params.FAEST128f}, {name: "FAEST-256s", set: params.FAEST256s}},
		vary: func(s kshape, x, _ uint16) kshape {
			s.pad = int(x) % 200

			return s
		},
		prepare: prepareGateLabels,
	},
}

// voleShapes returns the shapes of the VOLE slots for every lambda, with each
// of the numbers of AES blocks per row, of batches, and of blocks of padding in
// the stride.
//
//nolint:exhaustruct,exhaustruct_v5 // a shape sets the fields its slot reads
func voleShapes(blocks, batches, pads []int) []kshape {
	out := make([]kshape, 0, len(lambdas)*len(blocks)*len(batches)*len(pads))

	for _, lambda := range lambdas {
		for _, nb := range blocks {
			for _, count := range batches {
				for _, pad := range pads {
					out = append(out, kshape{
						name: fmt.Sprintf("l%d/nb%d/batches%d/pad%d", lambda, nb, count, pad), lambda: lambda, nb: nb,
						count: count, pad: pad,
					})
				}
			}
		}
	}

	return out
}

// setShapes returns one shape for each parameter set, at the smallest stride,
// and one at a stride with padding.
//
//nolint:exhaustruct,exhaustruct_v5 // a shape sets the fields its slot reads
func setShapes() []kshape {
	out := make([]kshape, 0, 2*len(params.All))

	for _, p := range params.All {
		out = append(out, kshape{name: p.KeygenName, set: p}, kshape{name: p.KeygenName + "/pad", set: p, pad: 64})
	}

	return out
}

// benchSetShapes returns one shape for each parameter set, without padding
// between the columns.
//
//nolint:exhaustruct,exhaustruct_v5 // a shape sets the fields its slot reads
func benchSetShapes() []kshape {
	out := make([]kshape, 0, len(params.All))

	for _, p := range params.All {
		out = append(out, kshape{name: p.KeygenName, set: p})
	}

	return out
}

//nolint:varnamelen // test code uses short names and literals
func preparePRGMany(e *kenv, s kshape) (func(), func() []byte) {
	lb := s.lambda / 8
	iv := edgeIV(e.rng)

	// The tweaks at both ends of the range.
	tweaks := make([]uint32, s.count)
	for i := range tweaks {
		tweaks[i] = e.rng.Uint32()
	}

	tweaks[0] = 0xffffffff
	tweaks[s.count-1] = 0x80000000

	keyStride, outStride := lb+s.pad, s.outLen+s.pad
	keys := e.random((s.count-1)*keyStride + lb)
	out := e.output((s.count-1)*outStride + s.outLen)
	scratch := e.scratch(setsOf(s.lambda))

	return func() { e.k.prgMany(s.lambda, &iv, keys, keyStride, tweaks, out, outStride, s.outLen, scratch) },
		func() []byte { return slices.Clone(out) }
}

//nolint:varnamelen // test code uses short names and literals
func prepareExpandLevel(e *kenv, s kshape) (func(), func() []byte) {
	lb := s.lambda / 8
	iv := edgeIV(e.rng)
	nodes := e.random(2 * s.count * lb)
	scratch := e.scratch(setsOf(s.lambda))

	return func() { e.k.expandLevel(s.lambda, &iv, nodes, s.first, s.count, scratch) },
		func() []byte { return slices.Clone(nodes) }
}

// prepareVole runs s.count batches of one vector into one accumulator and then
// finishes it. acc is opaque, so the sums of the batches and the finished
// columns are what is compared.
//
//nolint:varnamelen // test code uses short names and literals
func prepareVole(e *kenv, s kshape) (func(), func() []byte) {
	lb := s.lambda / 8
	iv := edgeIV(e.rng)
	stride := (s.nb+3)/4*64 + 64*s.pad

	const seedStride = 48

	acc := e.input(make([]byte, aes.VoleAccRows*stride))
	seeds := make([][]byte, s.count)
	totals := make([][]byte, s.count)
	tweaks := make([]uint32, s.count)

	for i := range seeds {
		seeds[i] = e.random((aes.VoleBatch-1)*seedStride + lb)
		totals[i] = e.dirty(stride)
		tweaks[i] = [...]uint32{0x80000000, 0xffffffff, e.rng.Uint32()}[i%3]
	}

	columns := e.output(4 * stride)
	scratch := e.scratch(setsOf(s.lambda))

	call := func() {
		for i := range seeds {
			e.k.voleRows(s.lambda, &iv, tweaks[i], seeds[i], seedStride, s.nb, acc, stride, totals[i], scratch)
		}

		e.k.voleFinish(acc, stride, columns, scratch)
	}

	return call, func() []byte { return slices.Concat(slices.Concat(totals...), columns) }
}

//nolint:varnamelen // test code uses short names and literals
func prepareAbsorb(e *kenv, s kshape) (func(), func() []byte) {
	stride := s.nblocks*s.rate + s.pad
	data := e.random((s.count-1)*stride + s.nblocks*s.rate)
	states := e.states(s.count)
	scratch := e.scratch(nil)

	return func() { e.k.absorb(s.rate, states, data, stride, s.nblocks, scratch) },
		func() []byte { return statesBytes(states) }
}

func preparePermute(e *kenv, s kshape) (func(), func() []byte) {
	states := e.states(s.count)
	scratch := e.scratch(nil)

	return func() { e.k.permute(states, scratch) }, func() []byte { return statesBytes(states) }
}

//nolint:varnamelen // test code uses short names and literals
func prepareLeafHash(e *kenv, s kshape) (func(), func() []byte) {
	lb := s.lambda / 8
	uhash := [96]byte(randBytes(e.rng, 96))
	x := e.random(s.count * 4 * lb)
	out := e.output(s.count * 3 * lb)
	scratch := e.scratch(setsOf(s.lambda))

	return func() { e.k.leafHash(s.lambda, &uhash, x, out, scratch) }, func() []byte { return slices.Clone(out) }
}

//nolint:varnamelen // test code uses short names and literals
func prepareVoleHash(e *kenv, s kshape) (func(), func() []byte) {
	lb := s.lambda / 8
	chall1 := e.random(8*lb + 8)

	var masks [10][32]byte
	for i := range masks {
		copy(masks[i][:], randBytes(e.rng, lb))
	}

	var bits, rows []byte
	if s.rows {
		rows = e.random(s.ell * lb)
	} else {
		bits = e.random((s.ell + 7) / 8)
	}

	out := e.output(4 * lb)
	scratch := e.scratch(setsOf(s.lambda))

	return func() { e.k.voleHash(s.lambda, s.ell, chall1, bits, rows, &masks, out, scratch) },
		func() []byte { return slices.Clone(out) }
}

// liftColumnBytes is the number of bytes of a column that linalg.Lift may read.
func liftColumnBytes(p *params.Params) int {
	return (p.Ell + 255) / 256 * 32
}

//nolint:varnamelen // test code uses short names and literals
func prepareLift(e *kenv, s kshape) (func(), func() []byte) {
	p := s.set
	stride := liftColumnBytes(p) + s.pad
	columns := e.random((p.DeltaBits-1)*stride + liftColumnBytes(p))
	rows := e.dirty(p.Ell * p.LambdaBytes)
	scratch := e.scratch([]*params.Params{p})

	return func() { e.k.lift(p, columns, stride, rows, scratch) }, func() []byte { return slices.Clone(rows) }
}

//nolint:varnamelen // test code uses short names and literals
func prepareGateLabels(e *kenv, s kshape) (func(), func() []byte) {
	p := s.set
	stride := 32 + s.pad
	columns := e.random((p.DeltaBits-1)*stride + 32)
	labels := e.dirty(p.NMult * 32)
	scratch := e.scratch([]*params.Params{p})

	return func() { e.k.gateLabels(p, columns, stride, labels, scratch) }, func() []byte { return slices.Clone(labels) }
}

// slotByName returns the slot called name.
func slotByName(tb testing.TB, name string) kslot {
	tb.Helper()

	for _, sl := range kernelSlots {
		if sl.name == name {
			return sl
		}
	}

	tb.Fatalf("no slot %q", name)

	return kslot{} //nolint:exhaustruct,exhaustruct_v5 // unreachable: Fatalf stops the test
}

var (
	errOutput = errors.New("output differs")
	errEmpty  = errors.New("the case produced no output")
)

// runSlot runs s of sl on k with inputs from seed and scratch from junk. It
// returns the outputs, or the first canary that a kernel overwrote.
func runSlot(tb testing.TB, sl kslot, s kshape, k *kernels, seed, junk uint64) ([]byte, error) {
	tb.Helper()

	e := newKenv(tb, k, seed, junk)
	call, out := sl.prepare(e, s)

	call()

	return out(), e.err()
}

// diffSlot runs s on the reference table and on k, and reports a difference
// between their outputs.
//
//nolint:varnamelen // test code uses short names and literals
func diffSlot(tb testing.TB, sl kslot, s kshape, k *kernels, seed uint64) error {
	tb.Helper()

	want, err := runSlot(tb, sl, s, genericSign, seed, seed+1)
	if err != nil {
		return fmt.Errorf("reference: %w", err)
	}

	if len(want) == 0 {
		return errEmpty
	}

	got, err := runSlot(tb, sl, s, k, seed, seed+2)
	if err != nil {
		return err
	}

	if !bytes.Equal(got, want) {
		return fmt.Errorf("%w from byte %d of %d", errOutput, firstDiff(got, want), len(want))
	}

	return nil
}

//nolint:varnamelen // test code uses short names and literals
func TestKernelsDifferential(t *testing.T) {
	t.Parallel()

	for _, sl := range kernelSlots {
		t.Run(sl.name, func(t *testing.T) {
			t.Parallel()

			for _, s := range sl.shapes {
				for _, tbl := range candidateTables() {
					t.Run(s.name+"/"+tbl.name, func(t *testing.T) {
						t.Parallel()

						err := diffSlot(t, sl, s, tbl.k, 1)
						if err != nil {
							t.Error(err)
						}
					})
				}
			}
		})
	}
}

// bytePast returns a pointer to the byte after buf.
func bytePast(buf []byte) *byte {
	return (*byte)(unsafe.Add(unsafe.Pointer(unsafe.SliceData(buf)), len(buf))) //nolint:gosec // the point of the test
}

// TestKernelsDifferentialDetects shows that the differential isn't vacuous: a
// kernel that is wrong in one byte, one that writes past its output and one
// that reads past its input each fail it.
func TestKernelsDifferentialDetects(t *testing.T) {
	t.Parallel()

	leaf := slotByName(t, "leafHash")
	shape := leaf.shapes[0]

	t.Run("wrong output", func(t *testing.T) {
		t.Parallel()

		bad := *genericSign
		bad.leafHash = func(lambda int, uhash *[96]byte, x, out, scratch []byte) {
			genericSign.leafHash(lambda, uhash, x, out, scratch)
			out[len(out)-1] ^= 1
		}

		err := diffSlot(t, leaf, shape, &bad, 1)
		if !errors.Is(err, errOutput) {
			t.Errorf("error = %v, want %v", err, errOutput)
		}
	})

	t.Run("write past the output", func(t *testing.T) {
		t.Parallel()

		bad := *genericSign
		bad.leafHash = func(lambda int, uhash *[96]byte, x, out, scratch []byte) {
			genericSign.leafHash(lambda, uhash, x, out, scratch)

			*bytePast(out) ^= 0xff
		}

		err := diffSlot(t, leaf, shape, &bad, 1)
		if err == nil || errors.Is(err, errOutput) {
			t.Errorf("error = %v, want a canary error", err)
		}
	})

	t.Run("read past the input", func(t *testing.T) {
		t.Parallel()

		if !faesttest.HasGuardPage {
			t.Skip("this system has no guard page")
		}

		var end uintptr

		bad := *genericSign
		bad.leafHash = func(lambda int, uhash *[96]byte, x, out, scratch []byte) {
			genericSign.leafHash(lambda, uhash, x, out, scratch)

			end = uintptr(unsafe.Pointer(bytePast(x))) //nolint:gosec // the point of the test
			out[0] ^= *bytePast(x)
		}

		addr, faulted := faesttest.Faulted(func() { _ = diffSlot(t, leaf, shape, &bad, 1) })
		if !faulted || addr != end {
			t.Errorf("faulted = %v at %#x, want a fault at %#x, the byte after the input", faulted, addr, end)
		}
	})
}

// TestKernelsScratchIgnored runs every slot twice on one table with scratch
// of different garbage, which must not change any output.
//
//nolint:varnamelen // test code uses short names and literals
func TestKernelsScratchIgnored(t *testing.T) {
	t.Parallel()

	tables := slices.Concat(candidateTables(), []table{{"generic/sign", genericSign}})

	for _, sl := range kernelSlots {
		t.Run(sl.name, func(t *testing.T) {
			t.Parallel()

			s := sl.shapes[0]

			for _, tbl := range tables {
				first, err := runSlot(t, sl, s, tbl.k, 3, 4)
				if err != nil {
					t.Fatal(err)
				}

				second, err := runSlot(t, sl, s, tbl.k, 3, 5)
				if err != nil {
					t.Fatal(err)
				}

				if !bytes.Equal(first, second) {
					t.Errorf("%s: the output depends on the scratch content (byte %d)", tbl.name, firstDiff(first, second))
				}
			}
		})
	}
}

// TestKeccakSlotsWithNothingToDo calls absorb with no states and with no
// blocks, and permute with no states, on every table. None of them may touch a
// state. The empty slice has capacity behind it, with states that hold a
// pattern, so a kernel that runs one group or one block anyway changes
// one of them, where a guard in the wrapper would have returned.
func TestKeccakSlotsWithNothingToDo(t *testing.T) {
	t.Parallel()

	const (
		rate    = 168
		states  = 4
		scratch = 1 << 14
	)

	for _, tbl := range slices.Concat(candidateTables(), []table{{"generic/sign", genericSign}}) {
		t.Run(tbl.name, func(t *testing.T) {
			t.Parallel()

			backing := make([][25]uint64, states)
			for i := range backing {
				for w := range backing[i] {
					backing[i][w] = uint64(25*i+w+1) * 0x0101010101010101
				}
			}

			want := slices.Clone(backing)
			data := make([]byte, 2*states*rate)
			scr := make([]byte, scratch)

			unchanged := func(what string) {
				t.Helper()

				if !slices.Equal(backing, want) {
					t.Errorf("%s changed a state", what)
				}
			}

			tbl.k.absorb(rate, backing[:0], data, rate, 1, scr)
			unchanged("absorb with no states")

			tbl.k.absorb(rate, backing[:2], data, rate, 0, scr)
			unchanged("absorb with no blocks")

			tbl.k.absorb(rate, backing[:2], data, rate, -1, scr)
			unchanged("absorb with a negative number of blocks")

			tbl.k.permute(backing[:0], scr)
			unchanged("permute with no states")
		})
	}
}
