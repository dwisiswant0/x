package core

import (
	"crypto/sha3"
	"crypto/subtle"
	"encoding/binary"
	"math/bits"

	"go.dw1.io/x/crypto/faest/internal/linalg" //nolint:depguard // depguard has no allowlist without a config
)

// commit runs the signer's commitment (commit.h:15-60): it walks the tree
// from root, and writes the correction rows c, the gate corrections cMult,
// and the commitment hash hcom. It leaves the VOLE rows u in w.u, the masks
// in w.uBar and w.vBar, the lifted rows v in w.rows and the leaf-hash key in
// w.uhash. w.iv must be set.
//
//nolint:mnd,varnamelen // a port of the cited C, whose names and numbers are kept
func (w *work) commit(h *sha3.SHAKE, root, c, cMult, hcom []byte) {
	p := w.p
	lb := p.LambdaBytes

	w.volePass(h, root, nil, nil, hcom)

	// The corrections of the vectors after the first, against the first.
	for i := 1; i < p.Tau; i++ {
		subtle.XORBytes(c[(i-1)*p.EllBytes:i*p.EllBytes], w.u[:p.EllBytes], w.u[i*w.stride:][:p.EllBytes])
	}

	// The high bits of the masks come from the root, with a tweak of their own.
	uHi := w.hbuf[:16]
	w.tweaks[0] = voleTweak - 1
	w.k.prgMany(p.Lambda, &w.iv, root[:lb], lb, w.tweaks[:1], uHi, len(uHi), (nMask*p.WGrind+7)/8, w.scratch)

	w.masksUBar(uHi)
	w.treeResidues()
	w.gateInputs()

	w.k.gateLabels(p, w.columns, w.stride, w.labels, w.scratch)
	w.gateHashes(true)
	w.gateTagsAndCorrections(cMult)
	w.masksTags(&w.gateTags)
	w.k.lift(p, w.columns, w.stride, w.rows, w.scratch)
}

// reconstruct runs the verifier's side of the commitment (commit.h:62-105):
// from the hidden leaves and the opening it rebuilds the tree, and writes the
// commitment hash hcom and the challenge point delta. It leaves the rows q in
// w.rows and the masks in w.vBar. The caller has checked the opening
// (openingIsCanonical). w.iv must be set.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func (w *work) reconstruct(h *sha3.SHAKE, chall3, opening, c, cMult, hcom, delta []byte) {
	p := w.p
	hidden := w.hidden[:p.Tau]

	decodeChallenge(p, chall3, hidden)
	w.paths.init(p, hidden)
	w.rv.init(p, &w.paths, opening)

	var deltaPrime, d [4]uint64

	bytesToWords(deltaPrime[:], p.DeltaBits, chall3)
	linalg.MulVec(d[:], p.Lambda, p.DeltaBits, p.Tables().Transposed().WCRT, deltaPrime[:])

	for j := range p.Lambda / wordBits {
		binary.LittleEndian.PutUint64(delta[8*j:], d[j])
	}

	w.volePass(h, nil, hidden, opening, hcom)

	// The hidden leaf's row is unknown, so the pass used a made-up one. Adding
	// the vector's sum u to each column on a bit the hidden leaf has set
	// cancels it (the soft code leaves the row out instead, soft.c:96-99).
	for i := range p.Tau {
		base := p.ColumnOffset(i)
		u := w.u[i*w.stride:][:w.stride]

		if i > 0 {
			subtle.XORBytes(u[:p.EllBytes], u[:p.EllBytes], c[(i-1)*p.EllBytes:i*p.EllBytes])
		}

		for d := range p.Depth(i) {
			if hidden[i]>>d&1 == 0 {
				continue
			}

			column := w.columns[(base+d)*w.stride:][:w.stride]
			subtle.XORBytes(column, column, u)
		}
	}

	w.treeResidues()

	w.k.gateLabels(p, w.columns, w.stride, w.labels, w.scratch)
	w.gateHashes(false)
	w.gateKeys(&deltaPrime, cMult)
	w.masksTags(&w.gateTags)
	w.k.lift(p, w.columns, w.stride, w.rows, w.scratch)
}

// masksUBar computes the masks u_bar from the last bits of the vectors u and
// from the bits uHi that the root expands to (vole_common.h:25-65). Each mask
// is the CRT image of the last bits of the vectors, with the grinding bits of
// uHi added on top.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func (w *work) masksUBar(uHi []byte) {
	p := w.p
	tab := p.Tables()

	for m := range nMask {
		var uLow, bar [4]uint64

		for t := range p.Tau {
			deg := p.Depth(t)
			bitsOfU := extractBits(w.u[t*w.stride:], p.Ell+m*p.MaxDepth, deg)

			insertWordBits(uLow[:], p.ColumnOffset(t), bitsOfU, deg)
		}

		linalg.MulVec(bar[:], p.Lambda, p.DeltaBits, tab.Transposed().WCRT, uLow[:])

		uHigh := extractBits(uHi, m*p.WGrind, p.WGrind)

		for b := range p.WGrind {
			mask := -(uint64(uHigh>>b) & 1)

			var carry uint64

			for j := range p.Lambda / wordBits {
				var word uint64
				if j < words(p.DeltaBits+1) {
					word = tab.MTree[j]
				}

				bar[j] ^= (word<<b | carry) & mask
				carry = word >> (wordBits - b)
			}
		}

		for j := range p.Lambda / wordBits {
			binary.LittleEndian.PutUint64(w.uBar[m][8*j:], bar[j])
		}
	}
}

// treeResidues computes, for every mask, the residue of the last bits of the
// columns of each tree modulo the tree's polynomial (vole_common.c:17-48).
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func (w *work) treeResidues() {
	p := w.p
	moduli := p.Tables().TreeModuli
	nbytes := (nMask*p.MaxDepth + 7) / 8 //nolint:mnd // at most 120 bits, in 15 bytes

	clear(w.residues[:])

	for t := range p.Tau {
		deg, base := p.Depth(t), p.ColumnOffset(t)

		var acc [nMask]uint32

		for e := range deg {
			var buf [16]byte

			copy(buf[:], w.columns[(base+e)*w.stride+p.Ell/8:][:nbytes])

			lo := binary.LittleEndian.Uint64(buf[:])
			hi := binary.LittleEndian.Uint64(buf[8:])

			for m := range nMask {
				off := m * p.MaxDepth

				var field uint64

				switch {
				case off == 0:
					field = lo
				case off < wordBits:
					field = lo>>off | hi<<(wordBits-off)
				default:
					field = hi >> (off - wordBits)
				}

				acc[m] ^= (uint32(field) & (1<<deg - 1)) << e //nolint:gosec // the mask keeps the low bits
			}
		}

		for m := range nMask {
			insertWordBits(w.residues[m][:], base, uint(reducePoly(acc[m], uint32(moduli[t]), uint(deg))), deg)
		}
	}
}

// gateInputs computes the input bits of every mask's gates from u_bar
// (vole_common.h:67-82).
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func (w *work) gateInputs() {
	p := w.p
	cols := p.Tables().Transposed()

	for m := range nMask {
		var ub [4]uint64

		for j := range p.Lambda / wordBits {
			ub[j] = binary.LittleEndian.Uint64(w.uBar[m][8*j:])
		}

		linalg.MulVec(w.gateBits[m][:], p.NMult, p.Lambda, cols.F, ub[:])
	}
}

// gateTagsAndCorrections splits the gate hashes into the tags and the
// corrections of the gate inputs, and writes the corrections to cMult
// (vole_common.h:84-103).
//
//nolint:mnd,varnamelen // a port of the cited C, whose names and numbers are kept
func (w *work) gateTagsAndCorrections(cMult []byte) {
	p := w.p

	clear(w.gateTags[:])

	for e := range p.NMult {
		for m := range nMask {
			w.gateTags[m][e/wordBits] |= uint64(w.h0[e]>>m&1) << (e % wordBits)
			w.gateBits[m][e/wordBits] ^= uint64((w.h0[e]^w.h1[e])>>m&1) << (e % wordBits)
		}
	}

	for m := range nMask {
		for b := range p.NMultBytes {
			cMult[m*p.NMultBytes+b] = byte(w.gateBits[m][b/8] >> (8 * (b % 8))) //nolint:gosec // the low byte
		}
	}
}

// gateKeys is the verifier's counterpart of the gate tags: the keys of the
// gates, corrected by cMult where delta' has the gate's row of g odd
// (vole_common.h:105-127).
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func (w *work) gateKeys(deltaPrime *[4]uint64, cMult []byte) {
	p := w.p
	tab := p.Tables()
	dw := words(p.DeltaBits)

	clear(w.gateTags[:])

	for e := range p.NMult {
		var gamma uint64

		for j, g := range tab.G[e*dw : (e+1)*dw] {
			gamma ^= g & deltaPrime[j]
		}

		he := uint(w.h0[e])

		if bits.OnesCount64(gamma)&1 == 1 {
			for m := range nMask {
				he ^= getBit(cMult[m*p.NMultBytes:], e) << m
			}
		}

		for m := range nMask {
			w.gateTags[m][e/wordBits] |= uint64(he>>m&1) << (e % wordBits)
		}
	}
}

// masksTags combines the tree residues and the gate vectors into the masks
// v_bar (vole_common.c:50-70). It writes them to w.vBar.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func (w *work) masksTags(gates *[nMask][nMaskWords]uint64) {
	p := w.p
	cols := p.Tables().Transposed()

	for m := range nMask {
		var fromTree, fromGates [4]uint64

		linalg.MulVec(fromTree[:], p.Lambda, p.DeltaBits, cols.WTree, w.residues[m][:])
		linalg.MulVec(fromGates[:], p.Lambda, p.NMult, cols.WGate, gates[m][:])

		for i := range p.Lambda / wordBits {
			binary.LittleEndian.PutUint64(w.vBar[m][8*i:], fromTree[i]^fromGates[i])
		}
	}
}
