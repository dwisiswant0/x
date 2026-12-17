package core

import (
	"crypto/sha3"
	"crypto/subtle"
	"encoding/binary"

	"go.dw1.io/x/crypto/faest/internal/aes" //nolint:depguard // depguard has no allowlist without a config
)

// A pass over the seed tree commits to the vectors and computes the VOLE
// columns. It is vole_pass and consume_stream (vole.h:1-221), with two
// changes from the SIMD code:
//
//   - A step takes voleBatch leaves of one vector, where upstream takes 4 per
//     lane. Every set has depth at least 7, so a window of voleBatch*nv leaves
//     never crosses from the region where all tau vectors have leaves into the
//     one where only the first Tau1 have.
//   - Flushing the commitments at that border is explicit. The absorb kernel
//     takes one block count for all its states, so the states of the vectors
//     that have no leaves in the second region must be brought up to date
//     first. This changes no byte: where a block ends depends only on the
//     position in the stream of commitments.
//
// The signer passes the root; the verifier passes the hidden leaves and the
// opening.

// volePass walks the tree. It fills w.columns with the columns of levels
// below delta_bits, w.u with the sum of the rows of each vector, and hcom with
// the hash of all commitments. h is scratch.
//
// The caller has set w.iv.
//
//nolint:funlen,mnd,varnamelen // a port of the cited C, whose names and numbers are kept
func (w *work) volePass(h *sha3.SHAKE, root []byte, hidden []uint16, opening, hcom []byte) {
	p := w.p
	lb := p.LambdaBytes
	depth := p.DeepLevel
	midLevel := depth - 1 - chunkLevels
	levelUp := 1<<(depth-1) - 1
	upLo := p.FirstLeaf - levelUp

	var rv *revealed
	if hidden != nil {
		rv = &w.rv
	}

	clear(w.comFill[:])
	clear(w.batches[:])
	clear(w.acc)
	clear(w.columns)
	clear(w.sponge[:])

	if !p.EM {
		// The key of the leaf hash is public, and is hashed from the IV
		// alone (vole.h:171-179).
		clear(w.uhash[:])
		hashTo(h, domH0, w.uhash[:3*lb], w.iv[:])
	}

	if root != nil {
		copy(w.mid, root[:lb])
	} else {
		clear(w.mid[:lb])
	}

	for level := range midLevel {
		w.expand(w.mid, uint32(1)<<level-1, 1<<level, rv)
	}

	var have, pos int

	for m := upLo >> chunkLevels; m < 1<<midLevel; m += chunkGroup {
		count := min(1<<midLevel-m, chunkGroup)
		from := m << chunkLevels
		skip := max(upLo-from, 0)
		nodes := count << chunkLevels
		at := w.stream[have*lb:]

		w.expandChunk(midLevel, m, count, rv, at)

		if skip > 0 {
			copy(at, at[skip*lb:nodes*lb])
		}

		have += nodes - skip
		w.consume(&have, &pos, hidden, opening)
	}

	for m := 0; m<<chunkLevels < upLo; m += chunkGroup {
		count := min(1<<midLevel-m, chunkGroup)
		from := m << chunkLevels
		at := w.stream[have*lb:]
		parents := min(count<<chunkLevels, upLo-from)

		w.expandChunk(midLevel, m, (parents+1<<chunkLevels-1)>>chunkLevels, rv, at)
		w.expand(at, uint32(levelUp+from), parents, rv) //nolint:gosec // node numbers are far below 2^32

		have += 2 * parents
		w.consume(&have, &pos, hidden, opening)
	}

	w.finishCommitments(h, hcom)

	for i := range p.Tau {
		acc := w.acc[i*w.accStride():]
		w.k.voleFinish(acc, w.stride, w.columns[p.ColumnOffset(i)*w.stride:], w.scratch)
	}
}

// accStride returns the size of the accumulator of one vector.
func (w *work) accStride() int {
	return aes.VoleAccRows * w.stride
}

// expand expands the count nodes at the start of buf, which are the nodes
// from first on, into their children, and then replaces the children that the
// opening reveals (tree.h:84-99).
//
//nolint:mnd // a port of the cited C, whose names and numbers are kept
func (w *work) expand(buf []byte, first uint32, count int, rv *revealed) {
	w.k.expandLevel(w.p.Lambda, &w.iv, buf, first, count, w.scratch)

	if rv != nil {
		rv.patch(w.p.LambdaBytes, buf, 2*first+1, 2*count)
	}
}

// expandChunk expands count nodes of the middle level, from firstMid on, by
// chunkLevels levels into buf (vole.h:137-150).
//
//nolint:mnd,varnamelen // a port of the cited C, whose names and numbers are kept
func (w *work) expandChunk(midLevel, firstMid, count int, rv *revealed, buf []byte) {
	lb := w.p.LambdaBytes

	copy(buf, w.mid[firstMid*lb:(firstMid+count)*lb])

	first := uint32(1)<<midLevel - 1 + uint32(firstMid) //nolint:gosec // node numbers are far below 2^32
	n := count

	for range chunkLevels {
		w.expand(buf, first, n, rv)

		first = 2*first + 1
		n *= 2
	}
}

// consume commits to the leaf seeds in the stream, a window of voleBatch
// leaves of each vector at a time, and drops the seeds it used
// (vole.h:73-135).
//
//nolint:cyclop,varnamelen // a port of the cited C, whose names and numbers are kept
func (w *work) consume(have, pos *int, hidden []uint16, opening []byte) {
	p := w.p
	lb := p.LambdaBytes
	half := 1 << (p.K - 1)
	done := 0

	for {
		nv := p.Tau1
		if *pos < p.Tau*half {
			nv = p.Tau
		}

		window := voleBatch * nv
		if window == 0 || *have-done < window {
			break
		}

		// All tau vectors have the same number of commitments until the border.
		if *pos == p.Tau*half && p.Tau1 > 0 {
			w.flush(p.Tau)
		}

		if w.comFill[0]+voleBatch*p.ComLength > comWindow {
			w.flush(nv)
		}

		// j0 is the number of the first leaf of the window in every vector.
		j0 := *pos / p.Tau
		if *pos >= p.Tau*half {
			j0 = half + (*pos-p.Tau*half)/p.Tau1
		}

		for i := range nv {
			fill := w.comFill[i]
			seeds, seedStride := w.leafCommit(i, w.stream[(done+i)*lb:], nv*lb)

			if hidden != nil && int(hidden[i]) >= j0 && int(hidden[i]) < j0+voleBatch {
				// The seed of the hidden leaf is unknown, so its commitment
				// is the one in the opening.
				copy(w.com[i*comWindow+fill+(int(hidden[i])-j0)*p.ComLength:], opening[i*p.ComLength:][:p.ComLength])
			}

			w.leafVole(i, seeds, seedStride)
		}

		done += window
		*pos += window
	}

	copy(w.stream, w.stream[done*lb:*have*lb])
	*have -= done
}

// leafCommit appends the commitments of the voleBatch leaves of vector i,
// whose seeds are in keys, keyStride apart, to the vector's commitment window
// (leaves.h:164-221). It returns where the seeds that expand into the VOLE
// rows are: the first lambda bits of each leaf's expansion, or for EM the
// leaf seeds themselves.
//
//nolint:mnd,varnamelen // a port of the cited C, whose names and numbers are kept
func (w *work) leafCommit(i int, keys []byte, keyStride int) ([]byte, int) {
	p := w.p
	lb := p.LambdaBytes
	com := w.com[i*comWindow+w.comFill[i]:]
	tweaks := w.tweaks[:voleBatch]

	for l := range tweaks {
		tweaks[l] = leafTweak(p, i)
	}

	if p.EM {
		w.k.prgMany(p.Lambda, &w.iv, keys, keyStride, tweaks, com, p.ComLength, p.ComLength, w.scratch)
		w.comFill[i] += voleBatch * p.ComLength

		return keys, keyStride
	}

	w.k.prgMany(p.Lambda, &w.iv, keys, keyStride, tweaks, w.prgOut, 4*lb, 4*lb, w.scratch)
	w.k.leafHash(p.Lambda, &w.uhash, w.prgOut[:voleBatch*4*lb], com[:voleBatch*p.ComLength], w.scratch)
	w.comFill[i] += voleBatch * p.ComLength

	return w.prgOut, 4 * lb
}

// leafVole expands the voleBatch seeds of vector i into rows, folds the rows
// into the accumulator of the lowest levels, and the sum of the rows into the
// higher levels (leaves.h:223-258, 125-157).
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func (w *work) leafVole(i int, seeds []byte, seedStride int) {
	p := w.p
	acc := w.acc[i*w.accStride():]
	total := w.cur[:w.stride]

	tweak := voleTweak + uint32(i) //nolint:gosec // i is a vector number

	w.k.voleRows(p.Lambda, &w.iv, tweak, seeds, seedStride, w.nb, acc, w.stride, total, w.scratch)

	// The leaf number of the batch picks the levels the sum is added to.
	// Where a sum is held back until its sibling comes is public: it only
	// depends on how many batches have gone before.
	base := p.ColumnOffset(i)
	depth := p.Depth(i)
	j := w.batches[i]
	w.batches[i]++
	level := voleLevels

	for j&1 == 1 {
		column := w.columns[(base+level)*w.stride:][:w.stride]
		left := w.pending[(base+level)*w.stride:][:w.stride]

		subtle.XORBytes(column, column, total)
		subtle.XORBytes(total, total, left)

		j >>= 1
		level++
	}

	if level < depth {
		copy(w.pending[(base+level)*w.stride:][:w.stride], total)
	} else {
		copy(w.u[i*w.stride:][:w.stride], total)
	}
}

// flush absorbs the whole blocks of the commitments that the first n vectors
// hold (vole.h:22-39). They all hold the same number of bytes.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func (w *work) flush(n int) {
	rate := w.p.Rate()
	nblocks := w.comFill[0] / rate

	if nblocks == 0 {
		return
	}

	w.k.absorb(rate, w.sponge[:n], w.com, comWindow, nblocks, w.scratch)

	used := nblocks * rate

	for i := range n {
		buf := w.com[i*comWindow:]
		copy(buf, buf[used:w.comFill[i]])
		w.comFill[i] -= used
	}
}

// finishCommitments pads and absorbs what is left of the commitments of every
// vector, and hashes the tau results into hcom (vole.h:41-71). The padding is
// that of SHAKE with the domain byte H1.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func (w *work) finishCommitments(h *sha3.SHAKE, hcom []byte) {
	p := w.p
	lb := p.LambdaBytes
	rate := p.Rate()

	// Only the vectors that had leaves in the last region took part in the
	// latest flushes. The others were flushed at the border.
	if p.Tau1 > 0 {
		w.flush(p.Tau1)
	} else {
		w.flush(p.Tau)
	}

	for i := range p.Tau {
		buf := w.com[i*comWindow:]
		fill := w.comFill[i]

		clear(buf[fill:rate])

		buf[fill] ^= domH1
		buf[fill+1] ^= padSHAKE
		buf[rate-1] ^= padEnd
	}

	w.k.absorb(rate, w.sponge[:p.Tau], w.com, comWindow, 1, w.scratch)

	for i := range p.Tau {
		for j := range p.Lambda / 32 {
			binary.LittleEndian.PutUint64(w.hbuf[i*2*lb+8*j:], w.sponge[i][j])
		}
	}

	hashTo(h, domH1, hcom[:2*lb], w.hbuf[:p.Tau*2*lb])
}
