package core

import (
	"crypto/sha3"
	"encoding/binary"

	"go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config
)

// The domain bytes that separate the hashes of the protocol (params.h:19-29).
// Each hash appends its byte to its input before padding.
const (
	domH0   = 0
	domH1   = 1
	domH3   = 3
	domH4   = 4
	domH5   = 5
	domH2_0 = 8
	domH2_1 = 9
	domH2_2 = 10
	domH2_3 = 11
)

// padSHAKE is the byte that SHAKE appends to a message before padding, and
// padEnd the last byte of a padded block.
const (
	padSHAKE = 0x1f
	padEnd   = 0x80
)

// NewHash returns an empty hash of the kind the set uses: SHAKE128 for
// lambda 128 and SHAKE256 for the others. Sign and Verify want a hash that
// has absorbed the public key and then the message, and they consume it.
func NewHash(p *params.Params) *sha3.SHAKE {
	if p.Lambda == 128 { //nolint:mnd // the one level that uses SHAKE128
		return sha3.NewSHAKE128()
	}

	return sha3.NewSHAKE256()
}

// hashTo is faest_hash (keccak.c:219-238): it hashes the parts and the domain
// byte, and fills out with the output. It resets h first and uses it as
// scratch, because a sponge of the right kind is not free to allocate. The
// parts may be secret.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func hashTo(h *sha3.SHAKE, domain byte, out []byte, parts ...[]byte) {
	h.Reset()

	for _, part := range parts {
		mustWrite(h, part)
	}

	dom := [1]byte{domain}
	mustWrite(h, dom[:])
	mustRead(h, out)
}

// gateHashes computes the hash of every gate label into h0, and for the
// signer into h1 as well, from the labels in w.labels (hash.h:191-247 and
// commit.h:1-13). Gate e hashes the IV, e, the label and the domain byte; the
// signer hashes it a second time with the first lambda bits of u, the row of
// the first vector, added to the label. A hash is the low N_MASK bits of the
// first output word. Each hash is one block, so it is one permutation.
//
//nolint:cyclop,funlen,mnd,varnamelen // a port of the cited C, whose names and numbers are kept
func (w *work) gateHashes(sign bool) {
	p, lb := w.p, w.p.LambdaBytes
	rate := p.Rate()
	total := p.NMult

	if sign {
		total *= 2
	}

	for first := 0; first < total; first += numStates {
		n := min(numStates, total-first)

		for l := range n {
			m := first + l
			e := m

			if sign {
				e = m / 2
			}

			blk := w.blk[:rate]
			clear(blk)
			copy(blk, w.iv[:])
			binary.LittleEndian.PutUint32(blk[16:], uint32(e))
			copy(blk[20:], w.labels[e*32:e*32+lb])

			if sign && m&1 == 1 {
				for i := range lb {
					blk[20+i] ^= w.u[i]
				}
			}

			blk[20+lb] = domH5
			blk[21+lb] = padSHAKE
			blk[rate-1] ^= padEnd

			state := &w.states[l]
			*state = [25]uint64{}

			for i := range rate / 8 {
				state[i] = binary.LittleEndian.Uint64(blk[8*i:])
			}
		}

		w.k.permute(w.states[:n], w.scratch)

		for l := range n {
			m := first + l
			h := uint16(w.states[l][0] & (1<<nMask - 1))

			switch {
			case !sign:
				w.h0[m] = h
			case m&1 == 1:
				w.h1[m/2] = h
			default:
				w.h0[m/2] = h
			}
		}
	}

	clear(w.blk[:])
	clear(w.states[:])
}

// grind returns the first counter for which the hash of prefix and the counter
// passes the grinding test and opens in few enough seeds, and writes the hash
// to chall3 (hash.h:251-284, soft.c:1066-1081). prefix is public and its length a
// multiple of 8.
//
//nolint:mnd,varnamelen // a port of the cited C, whose names and numbers are kept
func (w *work) grind(prefix, chall3 []byte) uint32 {
	p, lb := w.p, w.p.LambdaBytes
	rate := p.Rate()

	// Absorb the whole blocks of the prefix with the kernel, and the rest and
	// the padding by hand. The counter then goes in the word after the rest.
	nfull := len(prefix) / rate
	w.states[0] = [25]uint64{}
	w.k.absorb(rate, w.states[:1], prefix, 0, nfull, w.scratch)

	tail := prefix[nfull*rate:]
	base := w.states[0]

	for i := range len(tail) / 8 {
		base[i] ^= binary.LittleEndian.Uint64(tail[8*i:])
	}

	cw := len(tail) / 8
	base[cw] ^= uint64(domH2_3)<<32 | uint64(padSHAKE)<<40 //nolint:mnd // after the 4 bytes of the counter
	base[rate/8-1] ^= uint64(padEnd) << 56                 //nolint:mnd // the last byte of the block

	batch := w.states[:voleBatch]

	for first := uint64(0); ; first += voleBatch {
		for l := range batch {
			batch[l] = base
			batch[l][cw] ^= first + uint64(l)
		}

		w.k.permute(batch, w.scratch)

		for l := range batch {
			if batch[l][lb/8-1]>>(p.DeltaBits%wordBits) != 0 {
				continue
			}

			for i := range lb / 8 {
				binary.LittleEndian.PutUint64(chall3[8*i:], batch[l][i])
			}

			if openingFits(p, chall3) {
				return uint32(first) + uint32(l)
			}
		}
	}
}
