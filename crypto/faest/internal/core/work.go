package core

import (
	"bytes"
	"runtime"

	"go.dw1.io/x/crypto/faest/internal/aes"    //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/linalg" //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config
)

const (
	// chunkLevels and chunkGroup size the expansion of the seed tree below the
	// middle level: a chunk of up to chunkGroup middle nodes expands
	// chunkLevels levels at a time (tree.h:1-2).
	chunkLevels = 5
	chunkGroup  = 16

	// voleTweak is added to the vector number to make the tweak of the PRG that
	// expands a leaf seed into its VOLE row (vole_common.h:12). Its predecessor
	// is the tweak of the mask bits.
	voleTweak = 0x80000000

	// comWindow is the room each vector has for commitments that haven't
	// been absorbed yet (vole.h:2).
	comWindow = 128*96 + 168

	// maxStride is the largest row stride of a set (MAX_ROW, vole_common.h:10).
	maxStride = 320

	// voleBatch is the number of leaves of one vector that one pass step
	// handles, and voleLevels the tree levels they cover.
	voleBatch  = aes.VoleBatch
	voleLevels = 4

	// nMask is the number of masks of the consistency check, and nMaskWords the
	// words of a gate vector over n_mult bits (FAEST_N_MASK, WORDS(FAEST_MAX_N_MULT)).
	nMask      = params.NMask
	nMaskWords = (params.MaxNMult + wordBits - 1) / wordBits

	// numStates is how many Keccak states one permute call handles.
	numStates = 64
)

// tracer receives the intermediate values of a signing or verifying run, for
// the golden-vector tests. name is the key of the value in libfaest-vectors.json.
// A key that ends in _sha256 stands for a value that the file lists as a digest.
type tracer func(name string, b []byte)

// work holds every buffer of one signing or verifying run, which the kernels
// read and write. Two allocations make it: the value itself and one slab of
// bytes for the buffers whose size depends on the parameter set. Runs take it
// from a pool and give it back (see getWork), so its content on taking is
// undefined: a run clears what it accumulates into and writes the rest before
// it reads it.
//
// The signer wipes it before it gives it back. The verifier doesn't, because
// all of its data is public.
type work struct {
	// runState is everything a run keeps in the value itself. wipe clears all
	// of it in one assignment, so a field added there is wiped without a change
	// to wipe. A field that must survive a wipe goes below.
	runState

	p *params.Params
	k *kernels

	// stride is the row stride of the VOLE buffers and nb the number of AES
	// blocks of a row. The stride is a multiple of 64 bytes, so that a tier
	// can process a row in whole groups of four blocks. The bytes past nb*16
	// are padding.
	stride, nb int

	// buf is the slab. The slices below are views of it.
	buf []byte

	// columns and pending hold DeltaBits rows of stride bytes, and u one row for
	// each of the Tau vectors. acc is VoleAccRows rows of stride bytes for each
	// vector.
	columns, pending, u, acc []byte
	// mid holds the seeds of one level of the tree. stream holds the leaf
	// seeds waiting for their window. com holds the commitments a vector has
	// not yet absorbed, comWindow bytes for each vector.
	mid, stream, com []byte
	// prgOut holds the expansion of voleBatch leaf seeds. rows holds Ell rows
	// of lambda/8 bytes, the lifted v or q. labels holds the label of each
	// gate. scratch is the kernels' scratch (see kernels). witness holds the
	// witness.
	prgOut, rows, labels, scratch, witness []byte

	trace tracer
}

// runState holds the fixed-size buffers and the counters of a run.
type runState struct {
	// hash state of the commitments of the vectors, and the Keccak states of
	// gate hashes and grinding.
	sponge [params.MaxTau][25]uint64
	states [numStates][25]uint64
	blk    [168]byte

	// Per-pass state of the VOLE tree walk.
	comFill [params.MaxTau]int
	batches [params.MaxTau]int
	cur     [maxStride]byte
	hbuf    [params.MaxTau * 2 * params.MaxLambdaBytes]byte
	tweaks  [params.MaxTau]uint32
	iv      [16]byte
	uhash   [96]byte
	hidden  [params.MaxTau]uint16
	paths   paths
	rv      revealed

	// The opening: the seeds of the marked nodes, and the leaf seeds and their
	// expansion.
	keys     [maxMarked * params.MaxLambdaBytes]byte
	leafKeys [params.MaxTau * params.MaxLambdaBytes]byte
	children [params.MaxTau * 128]byte

	// Commitment: the masks, and what they are made of.
	uBar, vBar [nMask][32]byte
	residues   [nMask][4]uint64
	gateBits   [nMask][nMaskWords]uint64
	gateTags   [nMask][nMaskWords]uint64
	h0, h1     [params.MaxNMult]uint16

	// The hashes of a run that go through the kernel table, so that they live
	// in the work value and not in a stack frame that every call through a func
	// field would move to the heap.
	chall1 [8*params.MaxLambdaBytes + 8]byte
	chall2 [3*params.MaxLambdaBytes + 8]byte
	tilde  [4 * params.MaxLambdaBytes]byte
	prefix [3*params.MaxLambdaBytes + 8 + params.DZK*params.MaxLambdaBytes]byte

	root [32]byte

	qs qsState
}

// newWork allocates the buffers of a run of the set p with the kernels k. A run
// calls getWork, which falls back on it.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func newWork(p *params.Params, k *kernels) *work {
	w := new(work)
	w.p, w.k = p, k

	lb := p.LambdaBytes
	w.nb = (p.EllHatBytes + blockBytes - 1) / blockBytes
	w.stride = (w.nb + 3) / 4 * 64 //nolint:mnd // four blocks of 16 bytes make 64

	midNodes := 1 << (p.DeepLevel - 1 - chunkLevels)
	sizes := [...]int{
		p.DeltaBits * w.stride,
		p.DeltaBits * w.stride,
		p.Tau * w.stride,
		p.Tau * aes.VoleAccRows * w.stride,
		midNodes * lb,
		(voleBatch*p.Tau + chunkGroup<<(chunkLevels+1)) * lb,
		p.Tau * comWindow,
		voleBatch * 4 * lb,
		p.Ell*lb + 1024,
		p.NMult * 32,
		max(k.scratchNeed(p), linalg.ScratchSize(p)),
		p.EllBytes,
	}

	total := 0
	for _, n := range sizes {
		total += round64(n)
	}

	w.buf = make([]byte, total)

	off := 0
	views := [...]*[]byte{
		&w.columns, &w.pending, &w.u, &w.acc, &w.mid, &w.stream, &w.com,
		&w.prgOut, &w.rows, &w.labels, &w.scratch, &w.witness,
	}

	for i, n := range sizes {
		*views[i] = w.buf[off : off+n : off+n]
		off += round64(n)
	}

	return w
}

// round64 rounds n up to a multiple of 64.
func round64(n int) int {
	return (n + 63) &^ 63 //nolint:mnd // a cache line
}

// wipe clears everything the run held, secret or not: the slab and the
// runState. It keeps what the next run needs: the set, the kernels, the sizes,
// the slab and its views. It can't reach copies of secrets that the compiler
// left on the stack.
func (w *work) wipe() {
	clear(w.buf)

	// A named zero value would be moved to the heap.
	w.runState = runState{} //nolint:exhaustruct,exhaustruct_v5 // the zero value is the point

	// Keep the compiler from dropping the clearing as a dead store.
	runtime.KeepAlive(w)
}

// emit hands a copy of a value to the tracer, if there is one. The copy keeps b
// off the heap: a value passed to a func field escapes, and then every buffer
// the signer traces would be allocated on every run.
func (w *work) emit(name string, b []byte) {
	if w.trace != nil {
		w.trace(name, bytes.Clone(b))
	}
}
