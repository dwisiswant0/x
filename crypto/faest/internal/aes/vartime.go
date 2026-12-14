package aes

import (
	"encoding/binary"
	"math/bits"
	"sync"
)

// Bit offsets of bytes 1, 2 and 3 of a 32-bit word, and the mask of one byte.
const (
	byte1    = 8
	byte2    = 16
	byte3    = 24
	byteMask = 0xff
)

// ttable0 is the first AES T-table. The other three are its byte rotations, so
// one table serves all four lookups. libfaest spells out all four tables
// (src/common/softaes.c:266-404); building T0 from the constant-time S-box
// avoids carrying 4 KiB of literals and is checked against the golden
// vectors. Indexing it with data leaks through the cache: public data only.
//
//nolint:gochecknoglobals // A lazily built lookup table has to be package state.
var ttable0 = sync.OnceValue(func() *[256]uint32 {
	var sbox [256]byte
	for i := range sbox {
		sbox[i] = byte(i)
	}

	SubBytes(sbox[:])

	var table [256]uint32
	for i, s := range sbox {
		table[i] = uint32(xtime(s)) | uint32(s)<<byte1 | uint32(s)<<byte2 | uint32(xtime(s)^s)<<byte3
	}

	return &table
})

// sboxVartime looks up the S-box in T0, as softaes_sbox_vartime does
// (src/common/softaes.c:413-417).
func sboxVartime(table *[256]uint32, x uint32) uint32 {
	return table[x&byteMask] >> byte1 & byteMask
}

// subWordVartime applies the S-box to each byte of w by table lookup. It ports
// softaes_sub_word_vartime (src/common/softaes.c:426-430).
func subWordVartime(w uint32) uint32 {
	return columnLast(ttable0(), w, w, w, w)
}

// ExpandKeyVartime is ExpandKey with table-lookup SubWord. It must only see a
// public key. It ports soft_expand_key with vartime set
// (src/faest/soft_aes.h:40-62).
func ExpandKeyVartime(sched []uint32, key []byte, nk, nb int) {
	expandKey(sched, key, nk, nb, true)
}

// EncryptVartime is Encrypt for AES (nb = 4) with T-tables. It encrypts the
// 16-byte state in place with the round-key words from ExpandKeyVartime or
// ExpandKey, and must only see a public key and state. It ports
// softaes_encrypt_vartime (src/common/softaes.c:432-452).
//
//nolint:varnamelen // nk is the key width in words, as in Rijndael and the cited C.
func EncryptVartime(sched []uint32, nk int, state []byte) {
	var block [blockWords]uint32
	for i := range block {
		block[i] = binary.LittleEndian.Uint32(state[wordBytes*i:])
	}

	encryptVartime(ttable0(), sched, Rounds(nk, blockWords), &block)

	for i, v := range block {
		binary.LittleEndian.PutUint32(state[wordBytes*i:], v)
	}
}

// encryptVartime encrypts block in place with the round-key words sched.
func encryptVartime(table *[256]uint32, sched []uint32, rounds int, block *[blockWords]uint32) {
	col0, col1 := block[0]^sched[0], block[1]^sched[1]
	col2, col3 := block[2]^sched[2], block[3]^sched[3]

	for r := 1; r < rounds; r++ {
		key := sched[blockWords*r : blockWords*(r+1) : blockWords*(r+1)]
		col0, col1, col2, col3 =
			column(table, col0, col1, col2, col3)^key[0],
			column(table, col1, col2, col3, col0)^key[1],
			column(table, col2, col3, col0, col1)^key[2],
			column(table, col3, col0, col1, col2)^key[3]
	}

	key := sched[blockWords*rounds : blockWords*(rounds+1) : blockWords*(rounds+1)]
	block[0] = columnLast(table, col0, col1, col2, col3) ^ key[0]
	block[1] = columnLast(table, col1, col2, col3, col0) ^ key[1]
	block[2] = columnLast(table, col2, col3, col0, col1) ^ key[2]
	block[3] = columnLast(table, col3, col0, col1, col2) ^ key[3]
}

// column is softaes_column_vartime (src/common/softaes.c:406-411).
func column(table *[256]uint32, a, b, c, d uint32) uint32 {
	return table[a&byteMask] ^
		bits.RotateLeft32(table[b>>byte1&byteMask], byte1) ^
		bits.RotateLeft32(table[c>>byte2&byteMask], byte2) ^
		bits.RotateLeft32(table[d>>byte3], byte3)
}

// columnLast is softaes_column_last_vartime (src/common/softaes.c:419-424).
func columnLast(table *[256]uint32, a, b, c, d uint32) uint32 {
	return sboxVartime(table, a) | sboxVartime(table, b>>byte1)<<byte1 |
		sboxVartime(table, c>>byte2)<<byte2 | sboxVartime(table, d>>byte3)<<byte3
}
