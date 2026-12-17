package core

import (
	"encoding/binary"

	"go.dw1.io/x/crypto/faest/internal/aes"    //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config
)

// extendWitness writes the witness of the OWF to wit, which holds p.EllBytes
// bytes (soft.c:84-131). The witness is the key, the words of the key schedule
// that go through the S-box, and then the state after every second round of
// each encryption, with the last round left out. For EM the key schedule
// is public and not in the witness. key is secret and the whole computation is
// constant-time.
//
//nolint:cyclop,varnamelen // a port of the cited C, whose names and numbers are kept
func extendWitness(p *params.Params, wit, key, input []byte) {
	var (
		sched [120]uint32
		state [32]byte
	)

	blockLen := 4 * p.NSt //nolint:mnd // a word is 4 bytes

	if p.EM {
		aes.ExpandKey(sched[:], input, p.NK, p.NSt)
	} else {
		aes.ExpandKey(sched[:], key, p.NK, p.NSt)
	}

	copy(wit, key[:p.LambdaBytes])
	off := p.LambdaBytes

	if !p.EM {
		for word := p.NK; off < p.LKE/8; word++ {
			if aes.KSSubWord(word%p.NK, p.NK) {
				binary.LittleEndian.PutUint32(wit[off:], sched[word])

				off += 4
			}
		}
	}

	for b := range p.Beta {
		if p.EM {
			copy(state[:blockLen], key)
		} else {
			copy(state[:blockLen], input)
		}

		if b == 1 {
			state[0] ^= 1
		}

		aes.AddRoundKey(state[:blockLen], sched[:], p.NSt, 0)

		for round := 1; round < p.Rounds-1; round++ {
			aes.SubBytes(state[:blockLen])
			aes.ShiftRows(state[:blockLen], p.NSt)

			if round%2 == 0 {
				copy(wit[off:], state[:blockLen])

				off += blockLen
			}

			if round == p.Rounds-2 {
				break
			}

			aes.MixColumns(state[:blockLen], p.NSt)
			aes.AddRoundKey(state[:blockLen], sched[:], p.NSt, round)
		}
	}

	// In EM the schedule is public, but the state still holds the key.
	clear(state[:])
	clear(sched[:])
}
