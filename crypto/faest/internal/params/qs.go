package params

import (
	"encoding/binary"
	"sync"
)

// QS holds the arrays of libfaest's qs_constants.h (lines 4, 7, 83 and 115),
// in the layout of the C. Upstream indexes Const by lambda/64 - 2.
type QS struct {
	TowerRows  [8]uint8
	Const      [3][17][4]uint64
	Conjugates [3][8][8][4]uint64
	PairBits   [3][4][8][4]uint64
}

// QSConstants returns the QS constants, decoded once from tables/qs.bin.
// Callers must not modify them.
func QSConstants() *QS {
	return qsConstants()
}

//nolint:gochecknoglobals // a OnceValue, decoded on first use
var qsConstants = sync.OnceValue(func() *QS {
	b, err := blobs.ReadFile("tables/qs.bin")
	if err != nil {
		panic("params: " + err.Error())
	}

	return decodeQS(b)
})

// decodeQS reads tower_rows as bytes, then const, conjugates and pair_bits as
// little-endian uint64 words, flattened in C order.
func decodeQS(b []byte) *QS {
	rdr := reader{name: "qs", b: b}
	out := new(QS)

	copy(out.TowerRows[:], rdr.take("tower_rows", len(out.TowerRows)))

	for i := range out.Const {
		for j := range out.Const[i] {
			rdr.fill("const", out.Const[i][j][:])
		}
	}

	for i := range out.Conjugates {
		for j := range out.Conjugates[i] {
			for k := range out.Conjugates[i][j] {
				rdr.fill("conjugates", out.Conjugates[i][j][k][:])
			}
		}
	}

	for i := range out.PairBits {
		for j := range out.PairBits[i] {
			for k := range out.PairBits[i][j] {
				rdr.fill("pair_bits", out.PairBits[i][j][k][:])
			}
		}
	}

	rdr.done()

	return out
}

// fill reads len(dst) little-endian uint64 words into dst.
func (r *reader) fill(array string, dst []uint64) {
	raw := r.take(array, wordBytes*len(dst))

	for i := range dst {
		dst[i] = binary.LittleEndian.Uint64(raw[wordBytes*i:])
	}
}
