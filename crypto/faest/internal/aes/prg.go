package aes

import (
	"encoding/binary"

	"go.dw1.io/x/crypto/faest/internal/span" //nolint:depguard // depguard has no allowlist without a config
)

const (
	// VoleBatch is the number of seeds one VoleRows call folds: 4 times the
	// widest lane count of any libfaest tier, so no caller depends on a lane
	// width.
	VoleBatch = 16

	// VoleAccRows is the most rows of accumulator that VoleRows needs per
	// vector in any implementation: 3 for each of the 4 lanes of the AVX-512
	// tier (src/faest/fast/leaves.h:259-277). This implementation uses the
	// first 4.
	VoleAccRows = 12

	// voleLevels is log2(VoleBatch), the number of tree levels that one
	// batch of seeds covers.
	voleLevels = 4

	// childrenPerNode is the fan-out of the GGM tree that ExpandLevel walks.
	childrenPerNode = 2
)

// The key sizes, in bits, of the three FAEST security levels.
const (
	lambda128 = 128
	lambda192 = 192
	lambda256 = 256
)

// checkLambda panics unless lambda is a FAEST security level. Any other size
// would run a nonstandard Rijndael without complaint.
func checkLambda(lambda int) {
	switch lambda {
	case lambda128, lambda192, lambda256:
	default:
		panic("aes: unsupported lambda")
	}
}

// stream generates the AES-CTR keystream of one key. The CTR layout is
// libfaest's: block b of the stream is the AES encryption of the IV with b
// added to its first little-endian 32-bit word and the tweak added to its
// last, both modulo 2^32 (src/faest/soft.c:9-46). A stream holds secret key
// material and is not wiped; Go cannot promise to wipe stack copies anyway.
type stream struct {
	vartime bool
	rounds  int
	w       [60]uint32 // round-key words
	rk      roundKeys  // the same key in plane form, in constant-time mode only
}

// init sets up the stream for the lambda-bit key at the start of key.
func (s *stream) init(lambda int, key []byte, vartime bool) {
	nk := lambda / wordBits
	s.vartime = vartime
	s.rounds = Rounds(nk, blockWords)
	expandKey(s.w[:], key[:lambda/byteBits], nk, blockWords, vartime)

	if !vartime {
		s.rk.set(&s.w, s.rounds)
	}
}

// blocks writes blocks first..first+count-1 of the stream for the counter
// block ctr to out, for count up to 4. The constant-time path encrypts all
// four slots in one pass whatever count is, so callers should ask for 4
// whenever they can.
func (s *stream) blocks(ctr *[blockWords]uint32, first, count int, out *[slots][blockWords]uint32) {
	*out = [slots][blockWords]uint32{}
	for i := range count {
		out[i] = *ctr
		out[i][0] += uint32(first + i) //nolint:gosec // A block index is far below 2^32.
	}

	if s.vartime {
		table := ttable0()
		for i := range count {
			encryptVartime(table, s.w[:], s.rounds, &out[i])
		}

		return
	}

	s.rk.encrypt(s.rounds, out)
}

// keystream fills dst with the stream, truncating the last block.
func (s *stream) keystream(ctr *[blockWords]uint32, dst []byte) {
	var blocks [slots][blockWords]uint32

	for first := 0; blockBytes*first < len(dst); first += slots {
		remaining := (len(dst) - blockBytes*first + blockBytes - 1) / blockBytes
		count := min(slots, remaining)
		s.blocks(ctr, first, count, &blocks)

		for i := range count {
			putBlock(dst[blockBytes*(first+i):], &blocks[i])
		}
	}
}

// putBlock writes block to the start of dst, or as much of it as fits.
func putBlock(dst []byte, block *[blockWords]uint32) {
	if len(dst) < blockBytes {
		var tmp [blockBytes]byte

		putBlock(tmp[:], block)
		copy(dst, tmp[:])

		return
	}

	for i, v := range block {
		binary.LittleEndian.PutUint32(dst[wordBytes*i:], v)
	}
}

// xorBlock XORs block into the first 16 bytes of dst.
func xorBlock(dst []byte, block *[blockWords]uint32) {
	for i, v := range block {
		binary.LittleEndian.PutUint32(dst[wordBytes*i:], binary.LittleEndian.Uint32(dst[wordBytes*i:])^v)
	}
}

// counterBlock returns the IV as four little-endian words with the tweak added
// to the last, the template that the block counter is then added to.
func counterBlock(ivec *[blockBytes]byte, tweak uint32) [blockWords]uint32 {
	var ctr [blockWords]uint32
	for i := range ctr {
		ctr[i] = binary.LittleEndian.Uint32(ivec[wordBytes*i:])
	}

	ctr[3] += tweak

	return ctr
}

// PRGMany expands len(tweaks) keys of lambda/8 bytes into AES-CTR keystreams.
// Key q is at keys[q*keyStride:] and uses tweaks[q]. Its first outLen bytes of
// keystream go to out[q*outStride:]. out must not overlap keys.
//
// lambda is 128, 192 or 256. PRGMany panics for any other lambda; for a
// negative outLen; for more than one key with keyStride below lambda/8 or
// outStride below outLen, where the keys or the outputs would overlap; and for
// keys or out too short for the strides.
//
// It ports prg_many (src/faest/soft.c:155-164), prg_impl
// (src/faest/soft.c:9-46) and, for the layout, fast_prg_many_impl
// (src/faest/fast/leaves.h:279-333).
func PRGMany(
	lambda int,
	ivec *[16]byte,
	keys []byte, keyStride int,
	tweaks []uint32,
	out []byte, outStride, outLen int,
) {
	prgMany(false, lambda, ivec, keys, keyStride, tweaks, out, outStride, outLen)
}

// PRGManyVartime is PRGMany with T-tables, for public keys only.
func PRGManyVartime(
	lambda int,
	ivec *[16]byte,
	keys []byte, keyStride int,
	tweaks []uint32,
	out []byte, outStride, outLen int,
) {
	prgMany(true, lambda, ivec, keys, keyStride, tweaks, out, outStride, outLen)
}

func prgMany(
	vartime bool,
	lambda int,
	ivec *[16]byte,
	keys []byte, keyStride int,
	tweaks []uint32,
	out []byte, outStride, outLen int,
) {
	checkPRGMany(lambda, keys, keyStride, tweaks, out, outStride, outLen)

	if len(tweaks) == 0 {
		return
	}

	var s stream
	for q, tweak := range tweaks {
		s.init(lambda, keys[q*keyStride:], vartime)

		ctr := counterBlock(ivec, tweak)
		s.keystream(&ctr, out[q*outStride:q*outStride+outLen])
	}
}

// checkPRGMany panics if lambda is unsupported, if outLen is negative, or if
// the strides or buffers of PRGMany are too small for len(tweaks) keys. It does
// nothing more for no keys.
func checkPRGMany(lambda int, keys []byte, keyStride int, tweaks []uint32, out []byte, outStride, outLen int) {
	checkLambda(lambda)

	keyLen := lambda / byteBits
	count := len(tweaks)

	if count == 0 {
		return
	}

	// A negative size passes every comparison below, and an assembly kernel
	// has no slice bound to stop it.
	if outLen < 0 {
		panic("aes: PRGMany negative size")
	}

	// One key leaves no neighbor to overlap, so the strides only matter from
	// two on. The buffers are checked by length, because slicing to a length
	// only checks capacity.
	if count > 1 && (keyStride < keyLen || outStride < outLen) {
		panic("aes: PRGMany stride is shorter than a key or an output")
	}

	if !span.Strided(len(keys), count, keyStride, keyLen) || !span.Strided(len(out), count, outStride, outLen) {
		panic("aes: PRGMany buffer is too short")
	}
}

// ExpandLevel expands the count nodes at the start of nodes, which hold the
// keys of the tree nodes first..first+count-1, into their children in place.
// The children of the q-th node are the 2*lb bytes of keystream of its key
// with tweak first+q, where lb is lambda/8. They replace nodes[2*q*lb:(2*q+2)*lb].
// nodes must hold at least 2*count*lb bytes, and nothing beyond them is
// touched. ExpandLevel panics if it holds fewer, count is negative, or lambda
// is not 128, 192 or 256.
//
// Going from the last node to the first means that every parent is read before
// its children overwrite it: the children of node q start at 2q*lb, which is
// past the parent of every later node. expand_level goes in this order for the
// same reason (src/faest/fast/tree.h:84-99), in batches that exist there only
// for the SIMD lanes. The tweak is expand_batch's (src/faest/fast/tree.h:56-82).
func ExpandLevel(lambda int, ivec *[16]byte, nodes []byte, first uint32, count int) {
	expandLevel(false, lambda, ivec, nodes, first, count)
}

// ExpandLevelVartime is ExpandLevel with T-tables, for public nodes only.
func ExpandLevelVartime(lambda int, ivec *[16]byte, nodes []byte, first uint32, count int) {
	expandLevel(true, lambda, ivec, nodes, first, count)
}

func expandLevel(vartime bool, lambda int, ivec *[16]byte, nodes []byte, first uint32, count int) {
	checkExpandLevel(lambda, nodes, count)

	keyLen := lambda / byteBits
	childLen := childrenPerNode * keyLen

	var strm stream
	for q := count - 1; q >= 0; q-- {
		strm.init(lambda, nodes[q*keyLen:], vartime)
		ctr := counterBlock(ivec, first+uint32(q)) //nolint:gosec // A node count is far below 2^32.
		strm.keystream(&ctr, nodes[q*childLen:(q+1)*childLen])
	}
}

// checkExpandLevel panics if lambda is unsupported, count is negative, or nodes
// is too short for count nodes and their children.
func checkExpandLevel(lambda int, nodes []byte, count int) {
	checkLambda(lambda)

	if count < 0 {
		panic("aes: ExpandLevel negative count")
	}

	if !span.Packed(len(nodes), count, childrenPerNode*(lambda/byteBits)) {
		panic("aes: ExpandLevel nodes is too short")
	}
}

// VoleRows folds the VoleBatch seeds of one vector, seed j at
// seeds[j*seedStride:], each of lambda/8 bytes. Seed j expands into row j of
// 16*nblocks bytes: its keystream for tweak, which is never stored. VoleRows then
//
//   - stores the XOR of the rows in total[:stride], with zeros after the first
//     16*nblocks bytes, and
//   - XORs the rows into acc, grouped by tree level.
//
// The layout of acc belongs to the implementation. acc holds VoleAccRows*stride
// bytes, the most that any implementation needs, so a caller that sizes it
// that way works with all of them. This one uses 4 rows of stride bytes, where
// row k is the XOR of the rows whose index j has bit k set, and leaves the rest
// alone. The caller zeroes acc before the first batch of a vector, and
// VoleFinish reads it after the last. stride must be at least 16*nblocks,
// seedStride at least lambda/8. VoleRows panics unless lambda is 128, 192 or
// 256, and for a negative nblocks or stride, a stride below those, a seeds or
// total buffer too short for the strides, or an acc of fewer than
// VoleAccRows*stride bytes.
//
// It ports leaf_vole with fold_group of the one-lane tier
// (src/faest/fast/leaves.h:224-259, src/faest/fast/one_lane.h:29-41). That
// tier folds 4 rows at a time into 2 accumulator rows and this folds 16 into
// 4, but both add row j to accumulator row k exactly when bit k of j is set.
func VoleRows(
	lambda int,
	ivec *[16]byte,
	tweak uint32,
	seeds []byte, seedStride, nblocks int,
	acc []byte, stride int,
	total []byte,
) {
	voleRows(false, lambda, ivec, tweak, seeds, seedStride, nblocks, acc, stride, total)
}

// VoleRowsVartime is VoleRows with T-tables, for public seeds only.
func VoleRowsVartime(
	lambda int,
	ivec *[16]byte,
	tweak uint32,
	seeds []byte, seedStride, nblocks int,
	acc []byte, stride int,
	total []byte,
) {
	voleRows(true, lambda, ivec, tweak, seeds, seedStride, nblocks, acc, stride, total)
}

func voleRows(
	vartime bool,
	lambda int,
	ivec *[16]byte,
	tweak uint32,
	seeds []byte, seedStride, nblocks int,
	acc []byte, stride int,
	total []byte,
) {
	checkVoleRows(lambda, seeds, seedStride, nblocks, acc, stride, total)

	ctr := counterBlock(ivec, tweak)

	clear(total[:stride])

	var (
		strm   stream
		blocks [slots][blockWords]uint32
	)

	for seed := range VoleBatch {
		strm.init(lambda, seeds[seed*seedStride:], vartime)

		for first := 0; first < nblocks; first += slots {
			count := min(slots, nblocks-first)
			strm.blocks(&ctr, first, count, &blocks)

			for blk := range count {
				off := blockBytes * (first + blk)
				xorBlock(total[off:], &blocks[blk])
				// seed is the seed's position, which is public.
				for level := range voleLevels {
					if seed>>level&1 != 0 {
						xorBlock(acc[level*stride+off:], &blocks[blk])
					}
				}
			}
		}
	}
}

// checkVoleRows panics if lambda is unsupported, nblocks or stride is
// negative, or the strides or buffers of VoleRows are too small.
func checkVoleRows(lambda int, seeds []byte, seedStride, nblocks int, acc []byte, stride int, total []byte) {
	checkLambda(lambda)

	keyLen := lambda / byteBits

	if nblocks < 0 || stride < 0 {
		panic("aes: VoleRows negative size")
	}

	if !span.Packed(stride, nblocks, blockBytes) {
		panic("aes: VoleRows stride is shorter than a row")
	}

	if seedStride < keyLen || !span.Strided(len(seeds), VoleBatch, seedStride, keyLen) {
		panic("aes: VoleRows seeds are too short")
	}

	if !span.Packed(len(acc), VoleAccRows, stride) {
		panic("aes: VoleRows acc is too short")
	}

	if len(total) < stride {
		panic("aes: VoleRows total is too short")
	}
}

// VoleFinish stores the columns of levels 0 to 3 of a vector, each of stride
// bytes, to columns[k*stride:] for k = 0..3. It reads the acc that VoleRows of
// the same implementation built, and replaces what columns held. It panics if
// stride is negative, acc holds fewer than VoleAccRows*stride bytes, as
// VoleRows requires, or columns fewer than 4*stride.
//
// It ports leaf_finish with fold_finish (src/faest/fast/leaves.h:261-277,
// src/faest/fast/one_lane.h:43-47).
func VoleFinish(acc []byte, stride int, columns []byte) {
	checkVoleFinish(acc, stride, columns)

	copy(columns[:voleLevels*stride], acc[:voleLevels*stride])
}

// checkVoleFinish panics if stride is negative or acc or columns is too short
// for it.
func checkVoleFinish(acc []byte, stride int, columns []byte) {
	if stride < 0 {
		panic("aes: VoleFinish negative stride")
	}

	if !span.Packed(len(acc), VoleAccRows, stride) {
		panic("aes: VoleFinish acc is too short")
	}

	if !span.Packed(len(columns), voleLevels, stride) {
		panic("aes: VoleFinish columns is too short")
	}
}
