package aes

import "encoding/binary"

const (
	// roundsBeyondWords is what Rijndael adds to the larger of nk and nb to
	// get its round count.
	roundsBeyondWords = 6

	// longKeyWords is the key size in words above which the key schedule
	// applies SubWord in the middle of each key-length cycle as well.
	longKeyWords = 6

	// midCycleColumn is the column of that extra SubWord.
	midCycleColumn = 4

	// wideBlockWords is the block width in words whose rows shift by 0, 1, 3
	// and 4 columns.
	wideBlockWords = 8

	// msb is the shift that moves the top bit of a byte to the bottom.
	msb = 7
)

// Rounds returns the number of rounds of Rijndael with a key of nk words and
// a block of nb words. It ports rijndael_rounds (src/faest/soft_aes.h:11-15).
func Rounds(nk, nb int) int {
	return max(nk, nb) + roundsBeyondWords
}

// KSSubWord reports whether the key schedule applies SubWord to the word of
// key-schedule column col: always for column 0, and for 256-bit keys also for
// column 4. It ports rijndael_ks_sub_word (src/faest/soft_aes.h:17-21).
func KSSubWord(col, nk int) bool {
	return col == 0 || (nk > longKeyWords && col == midCycleColumn)
}

// xtime multiplies a by x in GF(2^8). It ports aes_xtime
// (src/faest/soft_aes.h:23-27), with the mask built by negation rather than
// behind a value barrier.
//
//faest:ct
func xtime(a byte) byte {
	return a<<1 ^ 0x1b&-(a>>msb)
}

// ExpandKey writes the nb*(Rounds(nk, nb)+1) round-key words of key to sched.
// The key must be 4*nk bytes. It ports soft_expand_key with vartime unset
// (src/faest/soft_aes.h:40-62).
func ExpandKey(sched []uint32, key []byte, nk, nb int) {
	expandKey(sched, key, nk, nb, false)
}

// expandKey is ExpandKey, or ExpandKeyVartime if vartime is set.
//
//nolint:varnamelen // nk and nb are the key and block widths in words, as in Rijndael and the cited C.
func expandKey(sched []uint32, key []byte, nk, nb int, vartime bool) {
	total := nb * (Rounds(nk, nb) + 1)

	for i := range nk {
		sched[i] = binary.LittleEndian.Uint32(key[wordBytes*i:])
	}
	// The round constants are the powers of x, which the C keeps in a table
	// (faest_rcon, src/faest/soft_aes.h:8-9).
	rcon, col := byte(1), 0

	for pos := nk; pos < total; pos++ {
		word := sched[pos-1]
		if col == 0 {
			word = sub(word>>byte1|word<<byte3, vartime) ^ uint32(rcon)
			rcon = xtime(rcon)
		} else if KSSubWord(col, nk) {
			word = sub(word, vartime)
		}

		sched[pos] = sched[pos-nk] ^ word

		if col++; col == nk {
			col = 0
		}
	}
}

// sub applies SubWord, in variable time if vartime is set.
func sub(word uint32, vartime bool) uint32 {
	if vartime {
		return subWordVartime(word)
	}

	return subWord(word)
}

// AddRoundKey XORs round key `round` of sched into the nb columns of state. It
// ports soft_add_round_key (src/faest/soft_aes.h:64-72).
func AddRoundKey(state []byte, sched []uint32, nb, round int) {
	for i := range nb {
		v := binary.LittleEndian.Uint32(state[wordBytes*i:]) ^ sched[nb*round+i]
		binary.LittleEndian.PutUint32(state[wordBytes*i:], v)
	}
}

// ShiftRows rotates row r of the state, which has cols columns, left by
// shifts[r] columns, where shifts is 0, 1, 2, 3 for 4 and 6 columns and
// 0, 1, 3, 4 for 8. It ports soft_shift_rows (src/faest/soft_aes.h:95-109).
func ShiftRows(state []byte, cols int) {
	shifts := [4]int{0, 1, 2, 3}
	if cols == wideBlockWords {
		shifts = [4]int{0, 1, 3, 4}
	}

	var orig [wideBlockWords * wordBytes]byte

	copy(orig[:], state[:wordBytes*cols])

	for c := range cols {
		for r := range wordBytes {
			state[wordBytes*c+r] = orig[wordBytes*((c+shifts[r])%cols)+r]
		}
	}
}

// MixColumns multiplies each of the nb columns of state by the AES MDS
// matrix. It ports soft_mix_columns (src/faest/soft_aes.h:111-127).
func MixColumns(state []byte, nb int) {
	for i := range nb {
		col := state[wordBytes*i : wordBytes*(i+1) : wordBytes*(i+1)]
		in := [wordBytes]byte(col)

		sum := in[0] ^ in[1] ^ in[2] ^ in[3]

		for r := range wordBytes {
			col[r] = in[r] ^ sum ^ xtime(in[r]^in[(r+1)%wordBytes])
		}
	}
}

// Encrypt encrypts state, of 4*nb bytes, in place with the round keys sched
// from ExpandKey. It ports soft_rijndael_encrypt
// (src/faest/soft_aes.h:129-144).
//
//nolint:varnamelen // nk and nb are the key and block widths in words, as in Rijndael and the cited C.
func Encrypt(sched []uint32, nk, nb int, state []byte) {
	rounds := Rounds(nk, nb)
	AddRoundKey(state, sched, nb, 0)

	for round := 1; round < rounds; round++ {
		SubBytes(state[:wordBytes*nb])
		ShiftRows(state, nb)
		MixColumns(state, nb)
		AddRoundKey(state, sched, nb, round)
	}

	SubBytes(state[:wordBytes*nb])
	ShiftRows(state, nb)
	AddRoundKey(state, sched, nb, rounds)
}
