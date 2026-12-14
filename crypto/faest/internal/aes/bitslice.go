package aes

import "encoding/binary"

// The constant-time S-box is a bitsliced circuit. A planes value holds the
// state of four blocks in eight uint64 planes, one plane per bit of the byte,
// with plane 0 the most significant. Bit 32h+8k+4s+i of a plane belongs to
// block 2h+s, state row k and column i. libfaest's single-block code uses only
// the low nibble of each byte (src/common/softaes.c:35-74) and leaves the rest
// of the 32-bit planes idle; the same circuits process four blocks here.
//
// Every operation on planes is a bitwise function of its inputs: nothing
// indexes memory or branches on the data.
type planes [8]uint64

// Sizes of the AES block and of the bitsliced pass.
const (
	slots      = 4  // blocks in one bitsliced pass
	blockWords = 4  // 32-bit words in an AES block
	blockBytes = 16 // bytes in an AES block
	wordBytes  = 4  // bytes in a 32-bit word
	wordBits   = 32
	nibbleBits = 4
	byteBits   = 8
)

const (
	mask55 = 0x5555555555555555
	mask33 = 0x3333333333333333
	mask0f = 0x0f0f0f0f0f0f0f0f
)

// swapMove exchanges the bits of a selected by mask<<shift with the bits of b
// selected by mask. It ports srm1r_swap_move (src/common/softaes.c:17-24).
//
//faest:ct
func swapMove(a, b, mask uint64, shift uint) (uint64, uint64) {
	t := ((a >> shift) ^ b) & mask

	return a ^ t<<shift, b ^ t
}

// transpose transposes the 4x4 bit matrix in each nibble of the four words,
// and is its own inverse. It ports srm1r_transpose
// (src/common/softaes.c:26-33), widened to 64 bits.
//
//nolint:mnd // The shifts of the 4x4 bit transpose are the algorithm.
//faest:ct
func transpose(w *[4]uint64) {
	w[0], w[1] = swapMove(w[0], w[1], mask55, 1)
	w[2], w[3] = swapMove(w[2], w[3], mask55, 1)
	w[0], w[2] = swapMove(w[0], w[2], mask33, 2)
	w[1], w[3] = swapMove(w[1], w[3], mask33, 2)
}

// pack loads four blocks, given as little-endian column words, into planes.
// It ports srm1r_pack and srm1r_to_planes (src/common/softaes.c:35-64)
// without the byte gather, which there performs ShiftRows; shiftRows does that
// here.
func pack(blocks *[slots][blockWords]uint32) planes {
	var low, high [blockWords]uint64
	for j := range blockWords {
		low[j] = uint64(blocks[0][j]) | uint64(blocks[2][j])<<wordBits
		high[j] = uint64(blocks[1][j]) | uint64(blocks[3][j])<<wordBits
	}

	transpose(&low)
	transpose(&high)

	var out planes
	for j := range blockWords {
		out[7-j] = low[j]&mask0f | (high[j]&mask0f)<<nibbleBits
		out[3-j] = (low[j]>>nibbleBits)&mask0f | high[j]&^mask0f
	}

	return out
}

// unpack is the inverse of pack, and ports srm1r_unpack
// (src/common/softaes.c:66-74).
func unpack(in *planes, blocks *[slots][blockWords]uint32) {
	var low, high [blockWords]uint64
	for j := range blockWords {
		low[j] = in[7-j]&mask0f | (in[3-j]&mask0f)<<nibbleBits
		high[j] = (in[7-j]>>nibbleBits)&mask0f | in[3-j]&^mask0f
	}

	transpose(&low)
	transpose(&high)

	for j := range blockWords {
		blocks[0][j] = uint32(low[j]) //nolint:gosec // The truncation takes the low half.
		blocks[2][j] = uint32(low[j] >> wordBits)
		blocks[1][j] = uint32(high[j]) //nolint:gosec // The truncation takes the low half.
		blocks[3][j] = uint32(high[j] >> wordBits)
	}
}

// xor adds other to p.
//
//faest:ct
func (p *planes) xor(other *planes) {
	p[0] ^= other[0]
	p[1] ^= other[1]
	p[2] ^= other[2]
	p[3] ^= other[3]
	p[4] ^= other[4]
	p[5] ^= other[5]
	p[6] ^= other[6]
	p[7] ^= other[7]
}

// subBytes applies the AES S-box to every byte. It ports srm1r_subbytes
// (src/common/softaes.c:76-186) unchanged, only widened to 64 bits. Its names
// are the C's, with the first letter doubled where the C name has two
// characters (s0 is ss0) and single letters spelled midA to midH.
//
//nolint:funlen // One straight-line circuit, kept line for line with softaes.c:76-186 to review against the C.
//faest:ct
func (p *planes) subBytes() {
	pp0, pp1, pp2, pp3, pp4, pp5, pp6, pp7 := p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]

	ss0 := pp1 ^ pp4
	ss1 := pp5 ^ pp7
	ss2 := pp3 ^ ss0
	ss3 := pp0 ^ pp2
	qq0 := ss1 ^ ss2
	ss4 := pp0 ^ pp6
	ss5 := pp2 ^ pp6
	ss6 := pp3 ^ ss1
	ss7 := pp5 ^ ss3
	qq1 := ss1 ^ ss5
	qq2 := pp2 ^ qq0
	qq3 := ss4 ^ ss2
	qq4 := ss3 ^ qq0
	ss8 := pp4 ^ ss3
	qq5 := ss6 ^ ss8
	qq6 := pp2 ^ pp3
	qq7 := pp6 ^ ss2
	ss9 := pp6 ^ ss0
	qq8 := ss3 ^ ss9
	qq9 := ss4 ^ ss6
	q10 := ss0 ^ ss5
	q12 := pp7 ^ ss2
	q13 := pp1 ^ ss7
	q14 := pp7 ^ ss3
	q15 := ss2 ^ ss7
	q16 := pp1 ^ ss1
	q17 := pp1 ^ pp7
	q11 := pp5

	t20 := qq6 & q12
	t21 := qq3 & q14
	t22 := qq1 & q16
	t23 := qq2 & q17
	xx0 := ((qq3 | q14) ^ (qq0 & qq7)) ^ (t20 ^ t22)
	xx1 := ((qq4 | q13) ^ (q10 & q11)) ^ (t21 ^ t20)
	xx2 := ((qq2 | q17) ^ (qq5 & qq9)) ^ (t21 ^ t22)
	xx3 := ((qq8 | q15) ^ t23) ^ (t21 ^ (qq4 & q13))

	midA := xx1 &^ xx3
	midB := xx0 &^ xx3
	midC := xx3 &^ xx1
	midD := xx2 &^ xx1
	midE := xx0 ^ midA
	yy0 := xx3 ^ (xx2 &^ midE)
	midF := xx1 ^ midB
	yy1 := midC ^ (xx2 & midF)
	midG := xx2 ^ midC
	yy2 := xx1 ^ (xx0 &^ midG)
	midH := xx3 ^ midD
	yy3 := midA ^ (xx0 & midH)
	y02 := yy2 ^ yy0
	y13 := yy3 ^ yy1
	y23 := yy3 ^ yy2
	y01 := yy1 ^ yy0
	y00 := y02 ^ y13

	aa0 := y01 & q11
	aa1 := yy0 & q12
	aa2 := yy1 & qq0
	aa3 := y23 & q17
	aa4 := yy2 & qq5
	aa5 := yy3 & q15
	aa6 := y13 & q14
	aa7 := y00 & q16
	aa8 := y02 & q13
	aa9 := y01 & qq7
	a10 := yy0 & q10
	a11 := yy1 & qq6
	a12 := y23 & qq2
	a13 := yy2 & qq9
	a14 := yy3 & qq8
	a15 := y13 & qq3
	a16 := y00 & qq1
	a17 := y02 & qq4

	rr0 := aa1 ^ aa5
	rr1 := aa9 ^ a15
	rr2 := aa4 ^ rr0
	rr3 := aa2 ^ a10
	rr4 := a11 ^ a17
	rr5 := aa8 ^ rr1
	rr6 := aa0 ^ a16
	rr7 := aa7 ^ a13
	rr8 := a11 ^ a14
	rr9 := rr3 ^ rr4
	r10 := rr5 ^ rr6
	r11 := rr2 ^ rr9
	r12 := aa3 ^ rr0
	r13 := rr7 ^ rr8
	r14 := r12 ^ r13
	r15 := aa6 ^ a10
	r16 := r15 ^ rr2
	r17 := a12 ^ a13
	r18 := a15 ^ r17
	r19 := aa1 ^ a14
	r20 := a17 ^ rr3
	r21 := rr7 ^ r19
	r22 := rr5 ^ r20
	r23 := aa9 ^ a12

	p[0] = r10 ^ r14
	p[1] = ^(r10 ^ r16)
	p[2] = ^(aa2 ^ rr2)
	p[3] = r18 ^ r11
	p[4] = r21 ^ r22
	p[5] = rr8 ^ r23
	p[6] = ^(rr1 ^ rr4)
	p[7] = ^(a16 ^ r11)
}

// shiftRows rotates row k left by k columns. The libfaest code does this in
// the byte gather of srm1r_pack instead (src/common/softaes.c:50-64).
func (p *planes) shiftRows() {
	for i := range p {
		p[i] = shiftRowsPlane(p[i])
	}
}

// shiftRowsPlane rotates, within each nibble lane group, the columns of row k
// left by k: lane i of row k takes lane (i+k)%4.
//
//nolint:mnd // The shifts and masks are the row geometry of the plane layout.
//faest:ct
func shiftRowsPlane(x uint64) uint64 {
	return x&0x000000ff000000ff |
		(x>>1)&0x0000770000007700 | (x<<3)&0x0000880000008800 |
		(x>>2)&0x0033000000330000 | (x<<2)&0x00cc000000cc0000 |
		(x>>3)&0x1100000011000000 | (x<<1)&0xee000000ee000000
}

// rotr8 rotates each 32-bit half of x right by one byte, which moves row k+1
// to row k.
//
//nolint:mnd // Eight bits are one row.
//faest:ct
func rotr8(x uint64) uint64 {
	return (x>>8)&0x00ffffff00ffffff | (x<<24)&0xff000000ff000000
}

// rotr16 rotates each 32-bit half of x right by two bytes.
//
//nolint:mnd // Sixteen bits are two rows.
//faest:ct
func rotr16(x uint64) uint64 {
	return (x>>16)&0x0000ffff0000ffff | (x<<16)&0xffff0000ffff0000
}

// mixColumns multiplies every column by the AES MDS matrix. It ports
// srm1r_mix_columns (src/common/softaes.c:188-224), with the 32-bit rotations
// replaced by per-half rotations.
//
//faest:ct
func (p *planes) mixColumns() {
	adj0, adj1, adj2, adj3 := rotr8(p[0]), rotr8(p[1]), rotr8(p[2]), rotr8(p[3])
	adj4, adj5, adj6, adj7 := rotr8(p[4]), rotr8(p[5]), rotr8(p[6]), rotr8(p[7])
	pair0, pair1, pair2, pair3 := p[0]^adj0, p[1]^adj1, p[2]^adj2, p[3]^adj3
	pair4, pair5, pair6, pair7 := p[4]^adj4, p[5]^adj5, p[6]^adj6, p[7]^adj7
	p[0] = pair1 ^ adj0 ^ rotr16(pair0)
	p[1] = pair2 ^ adj1 ^ rotr16(pair1)
	p[2] = pair3 ^ adj2 ^ rotr16(pair2)
	p[3] = pair4 ^ adj3 ^ rotr16(pair3) ^ pair0
	p[4] = pair5 ^ adj4 ^ rotr16(pair4) ^ pair0
	p[5] = pair6 ^ adj5 ^ rotr16(pair5)
	p[6] = pair7 ^ adj6 ^ rotr16(pair6) ^ pair0
	p[7] = pair0 ^ adj7 ^ rotr16(pair7)
}

// roundKeys holds the round keys of one key in plane form, the same key in
// all four slots.
type roundKeys [15]planes

// set packs the first rounds+1 round keys of the expanded key sched.
func (rk *roundKeys) set(sched *[60]uint32, rounds int) {
	var blocks [slots][blockWords]uint32

	for r := 0; r <= rounds; r++ {
		for slot := range blocks {
			copy(blocks[slot][:], sched[blockWords*r:blockWords*(r+1)])
		}

		rk[r] = pack(&blocks)
	}
}

// encrypt encrypts the four blocks in place with the round keys in rk. Slots
// that carry no block still go through the circuit, and their output is
// meaningless.
func (rk *roundKeys) encrypt(rounds int, blocks *[slots][blockWords]uint32) {
	state := pack(blocks)
	state.xor(&rk[0])

	for r := 1; r < rounds; r++ {
		state.subBytes()
		state.shiftRows()
		state.mixColumns()
		state.xor(&rk[r])
	}

	state.subBytes()
	state.shiftRows()
	state.xor(&rk[rounds])
	unpack(&state, blocks)
}

// SubBytes applies the AES S-box to every byte of state, in groups of four
// blocks, zero-padding a final partial group. It does the work of
// soft_sub_bytes (src/faest/soft_aes.h:74-93), which pads to 16 bytes and
// undoes the ShiftRows that srm1r_pack applies.
func SubBytes(state []byte) {
	const group = slots * blockBytes

	for off := 0; off < len(state); off += group {
		var buf [group]byte

		copied := copy(buf[:], state[off:])

		var blocks [slots][blockWords]uint32
		for b := range blocks {
			for j := range blocks[b] {
				blocks[b][j] = binary.LittleEndian.Uint32(buf[blockBytes*b+4*j:])
			}
		}

		sliced := pack(&blocks)
		sliced.subBytes()
		unpack(&sliced, &blocks)

		for b := range blocks {
			for j := range blocks[b] {
				binary.LittleEndian.PutUint32(buf[blockBytes*b+4*j:], blocks[b][j])
			}
		}

		copy(state[off:], buf[:copied])
	}
}

// subWord applies the S-box to each byte of w. It ports soft_sub_word with
// vartime unset (src/faest/soft_aes.h:29-38).
func subWord(w uint32) uint32 {
	blocks := [slots][blockWords]uint32{{w, w, w, w}}
	sliced := pack(&blocks)
	sliced.subBytes()
	unpack(&sliced, &blocks)

	return blocks[0][0]
}
