package core

import (
	"encoding/binary"

	"go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config
)

// maxMarked bounds the marked nodes of one opening: the tau paths, with their
// siblings, over at most 18 levels (bavc.h:9).
const maxMarked = params.MaxTau * 18

// posInTree returns the node of leaf j of vector i (bavc.h:17-26). The first
// half leaves of every vector come interleaved, and the extra leaves of the
// first Tau1 vectors after them.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func posInTree(p *params.Params, i, j int) uint32 {
	half := 1 << (p.K - 1)

	if j < half {
		return uint32(p.FirstLeaf + p.Tau*j + i) //nolint:gosec // tree sizes are far below 2^32
	}

	return uint32(p.FirstLeaf + p.Tau*half + p.Tau1*(j-half) + i) //nolint:gosec // as above
}

// vectorOf returns the vector that the leaf at position pos, counted from
// the first leaf, belongs to (bavc.h:28-37).
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func vectorOf(p *params.Params, pos int) int {
	half := 1 << (p.K - 1)

	if pos < p.Tau*half {
		return pos % p.Tau
	}

	return (pos - p.Tau*half) % p.Tau1
}

// leafTweak is the PRG tweak of every leaf of vector i (bavc.h:39-43).
func leafTweak(p *params.Params, i int) uint32 {
	return uint32(i + p.Leaves - 1) //nolint:gosec // as above
}

// decodeChallenge splits chall into the hidden leaf of each of the tau trees
// (bavc.c:7-14).
func decodeChallenge(p *params.Params, chall []byte, hidden []uint16) {
	for i := range p.Tau {
		hidden[i] = uint16(extractBits(chall, p.ColumnOffset(i), p.Depth(i))) //nolint:gosec // at most 16 bits
	}
}

// grindingBitsZero reports whether the w_grind top bits of the challenge are
// zero (bavc.c:16-19, bavc.h:50-54).
func grindingBitsZero(p *params.Params, chall []byte) bool {
	last := binary.LittleEndian.Uint64(chall[p.LambdaBytes-8:])

	return last>>(p.DeltaBits%wordBits) == 0
}

// sortU32 sorts a by insertion (bavc.c:21-32), for at most tau elements.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func sortU32(a []uint32) {
	for i := 1; i < len(a); i++ {
		x := a[i]

		j := i
		for ; j > 0 && a[j-1] > x; j-- {
			a[j] = a[j-1]
		}

		a[j] = x
	}
}

// openingSize returns the number of seeds an opening of the given hidden leaves
// reveals (bavc.c:34-51).
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func openingSize(p *params.Params, hidden []uint16) int {
	var keys [params.MaxTau]uint32

	total := 0

	for i := range p.Tau {
		node := posInTree(p, i, int(hidden[i]))
		level := log2u32(node + 1)

		keys[i] = (node + 1) << (p.DeepLevel - level)
		total += level + 1
	}

	sortU32(keys[:p.Tau])

	for i := 0; i+1 < p.Tau; i++ {
		total -= p.DeepLevel - log2u32(keys[i]^keys[i+1])
	}

	return total - 2*p.Tau + 1
}

// openingFits reports whether the challenge opens in at most TOpen seeds
// (bavc.c:136-142).
func openingFits(p *params.Params, chall []byte) bool {
	var hidden [params.MaxTau]uint16

	decodeChallenge(p, chall, hidden[:])

	return openingSize(p, hidden[:]) <= p.TOpen
}

// openingIsCanonical reports whether the opening is of the right size for the
// challenge and zero-padded after its seeds (bavc.c:144-157). The result is
// public: it depends on the signature only.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func openingIsCanonical(p *params.Params, hidden []uint16, opening []byte) bool {
	size := openingSize(p, hidden)
	if size > p.TOpen {
		return false
	}

	var acc byte

	for _, b := range opening[p.Tau*p.ComLength+size*p.LambdaBytes : p.OpeningLength] {
		acc |= b
	}

	return acc == 0
}

// paths is the shape of an opening: the nodes the signer reveals seeds for.
type paths struct {
	// marked holds the nodes on the paths from the root to the hidden leaves,
	// level by level, each level in increasing order.
	marked      [maxMarked]uint32
	markedCount int
	// parents holds the marked internal nodes with a child that is not marked,
	// in decreasing order. The opening holds one revealed seed for each, at the
	// same index.
	parents      [maxMarked]uint32
	parentsCount int
}

// init computes the paths of the hidden leaves (bavc.c:53-134). It reuses
// parents as scratch first, as upstream does.
//
//nolint:cyclop,funlen,gocognit,mnd,varnamelen // a line-for-line port of faest_paths_init
func (pt *paths) init(p *params.Params, hidden []uint16) {
	var (
		leaves      [params.MaxTau]uint32
		levelNodes  [2][params.MaxTau]uint32
		levelStarts [20]int
		levelCounts [20]int
	)

	count, cur, total := 0, 0, 0

	for i := range p.Tau {
		leaves[i] = posInTree(p, i, int(hidden[i]))
	}

	sortU32(leaves[:p.Tau])

	for level := p.DeepLevel; ; {
		lo, hi := uint32(1)<<level-1, uint32(2)<<level-1
		n, a := 0, 0

		for _, leaf := range leaves[:p.Tau] {
			if leaf < lo || leaf >= hi {
				continue
			}

			for a < count && levelNodes[cur][a] < leaf {
				levelNodes[cur^1][n] = levelNodes[cur][a]
				n++
				a++
			}

			if a < count && levelNodes[cur][a] == leaf {
				a++
			}

			levelNodes[cur^1][n] = leaf
			n++
		}

		for a < count {
			levelNodes[cur^1][n] = levelNodes[cur][a]
			n++
			a++
		}

		cur ^= 1
		count = n
		levelStarts[level] = total
		levelCounts[level] = count
		copy(pt.parents[total:], levelNodes[cur][:count])
		total += count

		if level == 0 {
			break
		}

		n = 0

		for _, node := range levelNodes[cur][:count] {
			parent := (node - 1) / 2

			if n == 0 || levelNodes[cur^1][n-1] != parent {
				levelNodes[cur^1][n] = parent
				n++
			}
		}

		cur ^= 1
		count = n
		level--
	}

	pt.markedCount = 0

	for level := 0; level <= p.DeepLevel; level++ {
		for j := range levelCounts[level] {
			pt.marked[pt.markedCount] = pt.parents[levelStarts[level]+j]
			pt.markedCount++
		}
	}

	pt.parentsCount = 0

	c := pt.markedCount

	for i := pt.markedCount; i > 0; {
		i--
		node := pt.marked[i]

		if int(node) >= p.FirstLeaf {
			continue
		}

		for c > 0 && pt.marked[c-1] > 2*node+2 {
			c--
		}

		if c < 2 || pt.marked[c-2] < 2*node+1 {
			pt.parents[pt.parentsCount] = node
			pt.parentsCount++
		}
	}
}

// revealed lists the seeds that an opening reveals, by the node they belong to.
type revealed struct {
	node    [maxMarked]uint32
	at      [maxMarked]uint16
	count   int
	opening []byte // the revealed seeds, after the commitments
}

// init builds the list for the paths and the opening (vole.h tree.h:11-30).
//
//nolint:mnd,varnamelen // a port of the cited C, whose names and numbers are kept
func (rv *revealed) init(p *params.Params, pt *paths, opening []byte) {
	n, m := 0, 0

	for i := pt.parentsCount; i > 0; {
		i--
		left := 2*pt.parents[i] + 1

		for m < pt.markedCount && pt.marked[m] < left {
			m++
		}

		rv.node[n] = left
		if m < pt.markedCount && pt.marked[m] == left {
			rv.node[n] = left + 1
		}

		rv.at[n] = uint16(i) //nolint:gosec // below maxMarked
		n++
	}

	rv.count = n
	rv.opening = opening[p.Tau*p.ComLength:]
}

// patch overwrites the count nodes from first, in nodes, with the seeds the
// opening reveals for them (tree.h:32-54).
//
//nolint:mnd,varnamelen // a port of the cited C, whose names and numbers are kept
func (rv *revealed) patch(lb int, nodes []byte, first uint32, count int) {
	if rv.count == 0 {
		return
	}

	lo, hi := 0, rv.count

	for lo < hi {
		mid := (lo + hi) / 2

		if rv.node[mid] < first {
			lo = mid + 1
		} else {
			hi = mid
		}
	}

	for ; lo < rv.count && rv.node[lo] < first+uint32(count); lo++ { //nolint:gosec // count is a node count
		copy(nodes[int(rv.node[lo]-first)*lb:], rv.opening[int(rv.at[lo])*lb:][:lb])
	}
}

// open writes the opening of the hidden leaves to out (sign.c:57-122): the
// commitment of each hidden leaf, then the seeds of the siblings along the
// paths, then zeros. The signer calls it with the root and, for the leaves'
// commitments, the leaf-hash key in w.uhash. w.iv must be set.
//
//nolint:cyclop,funlen,mnd,varnamelen // a port of the cited C, whose names and numbers are kept
func (w *work) open(root []byte, hidden []uint16, out []byte) {
	p, k := w.p, w.k
	lb := p.LambdaBytes
	pt := &w.paths
	revealed := out[p.Tau*p.ComLength:]

	pt.init(p, hidden)
	clear(out)
	copy(w.keys[:], root[:lb])

	revealAt := pt.parentsCount
	child := 1

	for level, first := 0, 0; first < pt.markedCount; level++ {
		endNode := uint32(2)<<level - 1
		last, n := first, 0

		for last < pt.markedCount && pt.marked[last] < endNode {
			if int(pt.marked[last]) < p.FirstLeaf {
				n++
			}

			last++
		}

		// The marked internal nodes of the level come before its leaves, and
		// their seeds are in w.keys at the same index.
		k.prgMany(p.Lambda, &w.iv, w.keys[first*params.MaxLambdaBytes:], params.MaxLambdaBytes,
			pt.marked[first:first+n], w.children[:], 128, 2*lb, w.scratch) //nolint:mnd // a child buffer is 128 bytes

		parent := 0

		for idx := first; idx < last; idx++ {
			node := pt.marked[idx]
			if int(node) >= p.FirstLeaf {
				continue
			}

			for side := range uint32(2) {
				seed := w.children[parent*128+int(side)*lb:][:lb]

				if child < pt.markedCount && pt.marked[child] == 2*node+1+side {
					copy(w.keys[child*params.MaxLambdaBytes:], seed)

					child++
				} else {
					revealAt--
					copy(revealed[revealAt*lb:], seed)
				}
			}

			parent++
		}

		first = last
	}

	// The last tau marked nodes are the hidden leaves, in the order of the
	// tree. Their commitments are what the opening starts with.
	for idx := pt.markedCount - p.Tau; idx < pt.markedCount; idx++ {
		i := vectorOf(p, int(pt.marked[idx])-p.FirstLeaf)

		copy(w.leafKeys[i*params.MaxLambdaBytes:], w.keys[idx*params.MaxLambdaBytes:][:lb])
		w.tweaks[i] = leafTweak(p, i)
	}

	if p.EM {
		k.prgMany(p.Lambda, &w.iv, w.leafKeys[:], params.MaxLambdaBytes, w.tweaks[:p.Tau],
			w.children[:], p.ComLength, p.ComLength, w.scratch)
		copy(out, w.children[:p.Tau*p.ComLength])

		return
	}

	k.prgMany(p.Lambda, &w.iv, w.leafKeys[:], params.MaxLambdaBytes, w.tweaks[:p.Tau],
		w.children[:], 4*lb, 4*lb, w.scratch)
	k.leafHash(p.Lambda, &w.uhash, w.children[:p.Tau*4*lb], out[:p.Tau*p.ComLength], w.scratch)
}
