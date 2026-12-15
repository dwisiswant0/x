package core

import (
	"crypto/subtle"
	"encoding/binary"

	"go.dw1.io/x/crypto/faest/internal/aes"    //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/gf"     //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config
)

// The QuickSilver proof of the AES circuit. Both sides absorb the constraints
// of the circuit, weighted by powers of a random point, into 8 accumulators
// (7 for the prover, who has the polynomial of degree 7 and sends its
// coefficients; the verifier only the value at delta). The kernels below are
// qs.h of the SIMD tiers with one lane: each call reduces what it absorbed
// and XORs it into qsState.acc, so a tier can replace one kernel at a time and
// the tests can compare the state after every call.
//
// The generic kernels use gf.Mul, so they run in constant time on the
// prover's secrets. Which side runs (prove) is public.

// qsByte is a byte of the circuit: the tags of its 8 bits, each a field
// element in 32 bytes, and its value, which only the prover knows (qs.h:1-4).
// The tags are zero beyond lambda/8 bytes.
type qsByte struct {
	t [8][32]byte
	v byte
}

// qsState is the state of one proof. Every tier fills it in the same way.
type qsState struct {
	// weight holds the weight of each constraint, in the order they appear: key
	// bits, key schedule, then the rounds of each block.
	weight [400][32]byte
	// acc holds the accumulators, reduced.
	acc [8][32]byte
	// deltaPow holds delta^0 to delta^7 for the verifier.
	deltaPow [8][32]byte
	// delta is the verifier's point. The caller sets it before qsSetup.
	delta [32]byte
	// r0sM and r1tM are r0*s^M and r1*t^M, the weights beyond the last
	// constraint.
	r0sM, r1tM [32]byte
	// pts holds the four points the rows are hashed at: s, t and their square
	// roots.
	pts [4][32]byte
	// a holds the coefficients that qsHorner computes. The proof adds the
	// accumulators to them.
	a [7][32]byte
	// rkBytes holds the round keys of an EM key schedule, which are public:
	// aes.ExpandKey(owf_in, nk, nk) as little-endian words (qs.h:907-911).
	rkBytes [15 * 32]byte

	keys               [240]qsByte
	tmp                [64]qsByte
	in, state, shifted [32]qsByte
	out                [64]qsByte
}

// qpoly is a polynomial of degree at most 7 in delta, whose coefficients are
// field elements. The verifier only has the value at delta, in coefficient 0.
type qpoly [8]gf.Elem

// qlane is a circuit byte whose tags are field elements: one lane of qs_lanes
// (qs.h:11-14).
type qlane struct {
	t [8]gf.Elem
	v byte
}

// qsMath holds what the generic kernels share: the field, the constants of
// the field, and the accumulators of one call.
type qsMath struct {
	p      *params.Params
	lambda int
	prove  bool
	k      *params.QS
	f      int
	s      *qsState
	delta  gf.Elem
	acc    [8]gf.Elem
}

//nolint:mnd,varnamelen // a port of the cited C, whose names and numbers are kept
func newQSMath(p *params.Params, s *qsState, prove bool) qsMath {
	q := qsMath{
		p: p, lambda: p.Lambda, prove: prove, k: params.QSConstants(), f: p.Lambda/64 - 2, s: s,
		delta: gf.Elem{}, acc: [8]gf.Elem{},
	}

	if !prove {
		q.delta = loadElem(p.Lambda, &s.delta)
	}

	return q
}

func loadElem(lambda int, b *[32]byte) gf.Elem {
	return gf.Load(lambda, b[:])
}

// storeElem writes all 32 bytes, so the bytes above lambda/8 are zero.
func storeElem(b *[32]byte, e gf.Elem) {
	for i, limb := range e {
		binary.LittleEndian.PutUint64(b[8*i:], limb)
	}
}

func xorElem(a, b gf.Elem) gf.Elem {
	return gf.Elem{a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3]}
}

func (q *qsMath) mul(a, b gf.Elem) gf.Elem {
	return gf.Mul(q.lambda, a, b)
}

// finish adds the accumulators of the call to the state's.
func (q *qsMath) finish() {
	for j := range q.acc {
		storeElem(&q.s.acc[j], xorElem(loadElem(q.lambda, &q.s.acc[j]), q.acc[j]))
	}
}

// constant returns the QS constant with the given index of the set's field.
func (q *qsMath) constant(idx int) gf.Elem {
	return gf.Elem(q.k.Const[q.f][idx])
}

func (q *qsMath) conj(j, b int) gf.Elem {
	return gf.Elem(q.k.Conjugates[q.f][j][b])
}

// The indices of the constants in params.QS.Const (qs_constants.h:66-82).
const (
	qsOmega = iota
	qsDelta
	qsDelta2
	qsGamma1
	qsGamma2
	qsGamma4
	qsGamma8
	qsSbox0
	_ // sbox1 to sbox7 follow sbox0
	_
	_
	_
	_
	_
	_
	qsSbox8
)

// selectMask is all ones if bit b of v is set and all zeros if not, as a limb
// mask. v is secret.
//
//faest:ct
func selectMask(v byte, b uint) uint64 {
	return -uint64(v >> b & 1)
}

// selectSum returns the sum of the table entries whose bit of v is set
// (qs.h:73-85). v is secret, hence the masks.
//
//nolint:mnd,varnamelen // a port of the cited C, whose names and numbers are kept
func selectSum(v byte, table *[8]gf.Elem) gf.Elem {
	var r gf.Elem

	for b := range uint(8) {
		mask := selectMask(v, b)

		for i := range r {
			r[i] ^= table[b][i] & mask
		}
	}

	return r
}

// laneOf loads the tags of a circuit byte.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func (q *qsMath) laneOf(b *qsByte) qlane {
	var x qlane

	for k := range x.t {
		x.t[k] = loadElem(q.lambda, &b.t[k])
	}

	x.v = b.v

	return x
}

// qbXor sets r to a+b (qs.h:131-141).
func qbXor(r, a, b *qsByte) {
	for k := range r.t {
		subtle.XORBytes(r.t[k][:], a.t[k][:], b.t[k][:])
	}

	r.v = a.v ^ b.v
}

// qbXorConst sets r to a plus the public byte c. The prover has no tags to add:
// a constant's tag is c times delta, which only the verifier has
// (qs.h:144-156).
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func (q *qsMath) qbXorConst(r, a *qsByte, c byte) {
	for k := range r.t {
		r.t[k] = a.t[k]

		if !q.prove && c>>k&1 == 1 {
			subtle.XORBytes(r.t[k][:], r.t[k][:], q.s.delta[:])
		}
	}

	r.v = a.v ^ c
}

// qbConst sets r to the public byte c (qs.h:158-164).
func (q *qsMath) qbConst(r *qsByte, c byte) {
	*r = qsByte{t: [8][32]byte{}, v: 0}

	q.qbXorConst(r, r, c)
}

// qbLoad sets r to byte i of the witness, with its tags from rows. The verifier
// has no witness (qs.h:166-175).
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func (q *qsMath) qbLoad(r *qsByte, rows, w []byte, i int) {
	lb := q.p.LambdaBytes

	for k := range r.t {
		r.t[k] = [32]byte{}
		copy(r.t[k][:], rows[(8*i+k)*lb:][:lb])
	}

	r.v = 0
	if w != nil {
		r.v = w[i]
	}
}

// qbXtime sets r to a times x in the field of the byte's bits (qs.h:177-195).
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func qbXtime(r, a *qsByte) {
	r.t[0] = a.t[7]
	subtle.XORBytes(r.t[1][:], a.t[0][:], a.t[7][:])
	r.t[2] = a.t[1]
	subtle.XORBytes(r.t[3][:], a.t[2][:], a.t[7][:])
	subtle.XORBytes(r.t[4][:], a.t[3][:], a.t[7][:])
	r.t[5] = a.t[4]
	r.t[6] = a.t[5]
	r.t[7] = a.t[6]
	r.v = xtime(a.v)
}

// xtime multiplies a byte by x in the AES field.
//
//faest:ct
func xtime(a byte) byte {
	return a<<1 ^ 0x1b&-(a>>7) //nolint:mnd // the AES polynomial
}

// inverseAffine returns the byte before the affine map of the S-box
// (qs.h:197-212): the tags are linear in the bits, and the verifier's tag of
// the constant 0x05 is delta in bits 0 and 2.
//
//nolint:mnd,varnamelen // a port of the cited C, whose names and numbers are kept
func (q *qsMath) inverseAffine(x *qlane) qlane {
	var r qlane

	for i := range r.t {
		r.t[i] = xorElem(xorElem(x.t[(i+7)%8], x.t[(i+5)%8]), x.t[(i+2)%8])
	}

	if !q.prove {
		r.t[0] = xorElem(r.t[0], q.delta)
		r.t[2] = xorElem(r.t[2], q.delta)
	}

	r.v = rotl8(x.v, 1) ^ rotl8(x.v, 3) ^ rotl8(x.v, 6) ^ 0x05

	return r
}

// rotl8 rotates a byte left by a constant.
//
//nolint:mnd // a port of the cited C, whose names and numbers are kept
//faest:ct
func rotl8(v byte, n uint) byte {
	return v<<n | v>>(8-n)
}

// conjAll returns the tags of the 8 conjugates of a byte from its 8 bit tags
// (qs.h:288-318): it first moves to the tower basis, where the conjugates are
// simple, with the rows of qs_tower_rows.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func (q *qsMath) conjAll(t *[8]gf.Elem) [8]gf.Elem {
	var (
		u    [8]gf.Elem
		a    [4]gf.Elem
		a1   [4]gf.Elem
		b    [2][4]gf.Elem
		x    [8]gf.Elem
		rows = &q.k.TowerRows
	)

	for k := range u {
		for i := range t {
			if rows[k]>>i&1 == 1 {
				u[k] = xorElem(u[k], t[i])
			}
		}
	}

	omega, delta, delta2 := q.constant(qsOmega), q.constant(qsDelta), q.constant(qsDelta2)
	gamma := [4]gf.Elem{q.constant(qsGamma1), q.constant(qsGamma2), q.constant(qsGamma4), q.constant(qsGamma8)}

	for i := range a {
		a[i] = xorElem(u[2*i], q.mul(u[2*i+1], omega))
		a1[i] = xorElem(a[i], u[2*i+1])
	}

	for h := range b {
		b[h][0] = xorElem(a[2*h], q.mul(a[2*h+1], delta))
		b[h][1] = xorElem(a1[2*h], q.mul(a1[2*h+1], delta2))
		b[h][2] = xorElem(b[h][0], a[2*h+1])
		b[h][3] = xorElem(b[h][1], a1[2*h+1])
	}

	for i := range a {
		x[i] = xorElem(b[0][i], q.mul(b[1][i], gamma[i]))
		x[i+4] = xorElem(x[i], b[1][i])
	}

	return x
}

// liftAll returns the 8 conjugates of a byte as polynomials: the tag and, for
// the prover, the value (qs.h:320-340).
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func (q *qsMath) liftAll(x *qlane) [8]qpoly {
	var r [8]qpoly

	c := q.conjAll(&x.t)

	for j := range r {
		r[j][0] = c[j]

		if q.prove {
			var table [8]gf.Elem
			for b := range table {
				table[b] = q.conj(j, b)
			}

			r[j][1] = selectSum(x.v, &table)
		}
	}

	return r
}

// lift returns conjugate j of a byte as a polynomial. Unlike liftAll it works
// from the definition (qs.h:342-358).
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func (q *qsMath) lift(x *qlane, j int) qpoly {
	var r qpoly

	r[0] = x.t[0]

	for b := 1; b < 8; b++ {
		r[0] = xorElem(r[0], q.mul(x.t[b], q.conj(j, b)))
	}

	if q.prove {
		var table [8]gf.Elem
		for b := range table {
			table[b] = q.conj(j, b)
		}

		r[1] = selectSum(x.v, &table)
	}

	return r
}

// polyMul multiplies a, of degree da, by b, of degree db, and keeps the
// coefficients up to maxdeg (qs.h:236-296). The verifier has only the value at
// delta, so it multiplies the constant terms.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func (q *qsMath) polyMul(a *qpoly, da int, b *qpoly, db, maxdeg int) qpoly {
	var r qpoly

	if !q.prove {
		r[0] = q.mul(a[0], b[0])

		return r
	}

	for k := 0; k <= min(da+db, maxdeg); k++ {
		for i := max(0, k-db); i <= min(da, k); i++ {
			r[k] = xorElem(r[k], q.mul(a[i], b[k-i]))
		}
	}

	return r
}

// polyAdd returns a+b up to degree d (qs.h:298-308). The verifier keeps only
// the constant term.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func (q *qsMath) polyAdd(a, b *qpoly, d int) qpoly {
	var r qpoly

	for k := 0; k <= d && (q.prove || k == 0); k++ {
		r[k] = xorElem(a[k], b[k])
	}

	return r
}

// absorb7 adds c times the weight w to the accumulators (qs.h:415-428).
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func (q *qsMath) absorb7(c *qpoly, w gf.Elem) {
	if !q.prove {
		q.acc[0] = xorElem(q.acc[0], q.mul(c[0], w))

		return
	}

	for j := range params.DZK {
		q.acc[j] = xorElem(q.acc[j], q.mul(c[j], w))
	}
}

// sbox returns the polynomial of the S-box constraint of a byte, without the
// constant 0x63, which the caller adds for the verifier (qs.h:431-460).
//
//nolint:mnd,varnamelen // a port of the cited C, whose names and numbers are kept
func (q *qsMath) sbox(x *qlane) qpoly {
	var (
		prod1 [4]qpoly
		sum1  [4]qpoly
		prod2 [2]qpoly
		sum2  [2]qpoly
	)

	conj := q.liftAll(x)

	for i := range prod1 {
		prod1[i] = q.polyMul(&conj[2*i], 1, &conj[2*i+1], 1, 2)

		sum1[i][0] = xorElem(
			q.mul(conj[2*i+1][0], q.constant(qsSbox0+2*i)),
			q.mul(conj[2*i][0], q.constant(qsSbox0+2*i+1)),
		)

		if q.prove {
			var table [8]gf.Elem
			for b := range table {
				table[b] = gf.Elem(q.k.PairBits[q.f][i][b])
			}

			sum1[i][1] = selectSum(x.v, &table)
		}
	}

	for i := range prod2 {
		prod2[i] = q.polyMul(&prod1[2*i], 2, &prod1[2*i+1], 2, 4)
		t0 := q.polyMul(&sum1[2*i], 1, &prod1[2*i+1], 2, 3)
		t1 := q.polyMul(&sum1[2*i+1], 1, &prod1[2*i], 2, 3)
		sum2[i] = q.polyAdd(&t0, &t1, 3)
	}

	t0 := q.polyMul(&sum2[0], 3, &prod2[1], 4, 6)
	t1 := q.polyMul(&sum2[1], 3, &prod2[0], 4, 6)

	return q.polyAdd(&t0, &t1, 6)
}

// inverseSbox returns the polynomial of the inverse S-box constraint of a
// byte, the product of the conjugates 1 to 7 of its input (qs.h:462-479).
//
//nolint:mnd // a port of the cited C, whose names and numbers are kept
func (q *qsMath) inverseSbox(y *qlane) qpoly {
	x := q.inverseAffine(y)
	conj := q.liftAll(&x)

	a := q.polyMul(&conj[1], 1, &conj[2], 1, 2)
	b := q.polyMul(&conj[3], 1, &conj[4], 1, 2)
	c := q.polyMul(&conj[5], 1, &conj[6], 1, 2)
	ab := q.polyMul(&a, 2, &b, 2, 4)
	cc := q.polyMul(&c, 2, &conj[7], 1, 3)

	return q.polyMul(&ab, 4, &cc, 3, 6)
}

// qsSetupGeneric computes the weights and the points of the proof from the
// challenge chall2, and clears the accumulators and the coefficients. For the
// verifier it also computes the powers of s.delta, which the caller has set
// (qs.h:775-802 and 820-845). The weight of constraint k is r0*s^(M-1-k) +
// r1*t^(M-1-k), for M constraints, s and t the two points of chall2.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func qsSetupGeneric(p *params.Params, s *qsState, chall2 []byte, prove bool, _ []byte) {
	q := newQSMath(p, s, prove)
	lb := p.LambdaBytes

	m := qsSetupBegin(p, s)
	r0 := gf.Load(p.Lambda, chall2)
	r1 := gf.Load(p.Lambda, chall2[lb:])
	z0 := gf.Load(p.Lambda, chall2[2*lb:])
	z1 := gf.Elem{binary.LittleEndian.Uint64(chall2[3*lb:])}

	// r0 and r1 run through r_0*s^e and r_1*t^e. Weight k takes e = M-1-k.
	for e := range m {
		storeElem(&s.weight[m-1-e], xorElem(r0, r1))
		r0, r1 = q.mul(r0, z0), q.mul(r1, z1)
	}

	storeElem(&s.r0sM, r0)
	storeElem(&s.r1tM, r1)

	qsSetupPoints(&q, chall2)
}

// qsConstraints returns M, the number of constraints of the circuit, which is
// the number of weights qsSetup fills. The weights of a round are those of its
// 4*nst bytes.
func qsConstraints(p *params.Params) int {
	return 1 + 2*p.SKE + p.Beta*(p.Rounds/2)*4*p.NSt //nolint:mnd // a word is 4 bytes
}

// qsSetupBegin clears the accumulators and the coefficients of s, and returns
// the number of weights that qsSetup fills.
func qsSetupBegin(p *params.Params, s *qsState) int {
	s.acc = [8][32]byte{}
	s.a = [7][32]byte{}

	return qsConstraints(p)
}

// qsSetupPoints sets the 4 points of the rows, which come from chall2, and for
// the verifier the powers of delta. It is the part of qsSetup that doesn't
// grow with the circuit, so a tier doesn't replace it.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func qsSetupPoints(q *qsMath, chall2 []byte) {
	p, s := q.p, q.s
	lb := p.LambdaBytes

	z0 := gf.Load(p.Lambda, chall2[2*lb:])
	z1 := gf.Elem{binary.LittleEndian.Uint64(chall2[3*lb:])}

	storeElem(&s.pts[0], z0)
	storeElem(&s.pts[1], z1)
	storeElem(&s.pts[2], gf.Sqrt(p.Lambda, z0))
	storeElem(&s.pts[3], gf.Sqrt(p.Lambda, z1))

	if !q.prove {
		pw := gf.Elem{1}
		for i := range s.deltaPow {
			storeElem(&s.deltaPow[i], pw)
			pw = q.mul(pw, q.delta)
		}
	}
}

// qsHornerGeneric evaluates the rows at the 4 points by Horner's rule and
// derives the first coefficients of the proof from them, in s.a
// (proof.h:43-50, qs.h:540-566 and 847-905). The verifier first adds delta to
// the row of every witness bit that d has set.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func qsHornerGeneric(p *params.Params, s *qsState, rows, w, d []byte, prove bool, _ []byte) {
	q := newQSMath(p, s, prove)
	lb := p.LambdaBytes

	if !prove {
		addDeltaToRows(p, rows, d, q.delta)
	}

	var y [4]gf.Elem

	for i := range y {
		z := loadElem(p.Lambda, &s.pts[i])

		var acc gf.Elem

		for r := range p.Ell {
			acc = xorElem(q.mul(acc, z), gf.Load(p.Lambda, rows[r*lb:]))
		}

		y[i] = acc
	}

	qsHornerFinish(&q, rows, w, &y)
}

// addDeltaToRows adds delta to each row whose bit of d is set, which is how
// the verifier takes the proof's rows to the points of the keys.
func addDeltaToRows(set *params.Params, rows, d []byte, delta gf.Elem) {
	lambdaBytes := set.LambdaBytes

	for i := range set.Ell {
		mask := -uint64(getBit(d, i))
		row := rows[i*lambdaBytes:][:lambdaBytes]

		for j := range lambdaBytes / 8 {
			v := binary.LittleEndian.Uint64(row[8*j:]) ^ delta[j]&mask
			binary.LittleEndian.PutUint64(row[8*j:], v)
		}
	}
}

// qsHornerFinish turns the evaluations y of the rows at the 4 points into the
// first coefficients of the proof, in s.a. A tier replaces the loop over the
// rows that gives y, and shares this. It squares y[2] and y[3] in place.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func qsHornerFinish(q *qsMath, rows, w []byte, y *[4]gf.Elem) {
	p, s := q.p, q.s

	// y[2] and y[3] were evaluated at the square roots of the points, so that
	// their squares are the sums of the squared rows.
	y[2], y[3] = q.mul(y[2], y[2]), q.mul(y[3], y[3])

	r0sM, r1tM := loadElem(p.Lambda, &s.r0sM), loadElem(p.Lambda, &s.r1tM)
	plain := xorElem(q.mul(r0sM, y[0]), q.mul(r1tM, y[1]))
	squared := xorElem(q.mul(r0sM, y[2]), q.mul(r1tM, y[3]))

	var a [7]gf.Elem

	if q.prove {
		a[params.DZK-2], a[params.DZK-1] = squared, plain
	} else {
		a[0] = xorElem(q.mul(squared, loadElem(p.Lambda, &s.deltaPow[5])), q.mul(plain, loadElem(p.Lambda, &s.deltaPow[6])))
	}

	addFirstConstraint(q, rows, w, &a)

	for j := range a {
		storeElem(&s.a[j], a[j])
	}
}

// addFirstConstraint adds the constraint of the first two key bits, which are
// the first two rows, to a. w is the witness, which the verifier doesn't have.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func addFirstConstraint(q *qsMath, rows, w []byte, a *[7]gf.Elem) {
	p, s := q.p, q.s

	t0, t1 := gf.Load(p.Lambda, rows), gf.Load(p.Lambda, rows[p.LambdaBytes:])
	prod := q.mul(t0, t1)
	weight0 := loadElem(p.Lambda, &s.weight[0])

	if q.prove {
		m1, m0 := selectMask(w[0], 1), selectMask(w[0], 0)

		var lin gf.Elem
		for j := range lin {
			lin[j] = t0[j]&m1 ^ t1[j]&m0
		}

		a[params.DZK-2] = xorElem(a[params.DZK-2], q.mul(prod, weight0))
		a[params.DZK-1] = xorElem(a[params.DZK-1], q.mul(lin, weight0))

		return
	}

	prod = q.mul(prod, loadElem(p.Lambda, &s.deltaPow[5]))
	a[0] = xorElem(a[0], q.mul(prod, weight0))
}

// qsKeyScheduleGeneric loads the key schedule bytes of the witness and absorbs
// the constraints of the S-boxes of the key schedule (qs.h:568-620 and
// 916-937). It isn't called for EM, whose key schedule is public.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func qsKeyScheduleGeneric(p *params.Params, s *qsState, rows, w []byte, prove bool, _ []byte) {
	q := newQSMath(p, s, prove)

	expandKeys(&q, p, s, rows, w)

	in := scheduleSboxes(&q, p, s)

	for n := range p.SKE {
		x := q.laneOf(&s.keys[in[n]])
		yo := q.laneOf(&s.tmp[n])
		y := q.inverseAffine(&yo)
		x1, x2 := q.lift(&x, 0), q.lift(&x, 1)
		y1, y2 := q.lift(&y, 0), q.lift(&y, 1)
		wa, wb := loadElem(p.Lambda, &s.weight[1+2*n]), loadElem(p.Lambda, &s.weight[2+2*n])
		a := q.polyMul(&x2, 1, &y1, 1, 1)
		b := q.polyMul(&x1, 1, &y2, 1, 1)

		q.acc[5] = xorElem(q.acc[5], q.mul(a[0], wa))
		q.acc[6] = xorElem(q.acc[6], q.mul(q.keyLin(&a, &x1), wa))
		q.acc[5] = xorElem(q.acc[5], q.mul(b[0], wb))
		q.acc[6] = xorElem(q.acc[6], q.mul(q.keyLin(&b, &y1), wb))
	}

	q.finish()
}

// expandKeys loads the key bytes that the schedule takes from the witness, and
// derives the others by XOR.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func expandKeys(q *qsMath, p *params.Params, s *qsState, rows, w []byte) {
	lb, nk := p.LambdaBytes, p.NK

	for i := range lb {
		q.qbLoad(&s.keys[i], rows, w, i)
	}

	from := lb

	for word := nk; word < 4*(p.Rounds+1); word++ {
		if aes.KSSubWord(word%nk, nk) {
			for i := range 4 {
				q.qbLoad(&s.keys[4*word+i], rows, w, from+i)
			}

			from += 4
		} else {
			for i := range 4 {
				qbXor(&s.keys[4*word+i], &s.keys[4*(word-nk)+i], &s.keys[4*(word-1)+i])
			}
		}
	}
}

// scheduleSboxes sets tmp[n], the input of the S-box of schedule byte n before
// the affine map is undone, and returns in[n], the key byte that the S-box is
// applied to. The indices are public.
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func scheduleSboxes(q *qsMath, p *params.Params, s *qsState) [64]uint16 {
	nk := p.NK

	var in [64]uint16

	rcon := byte(1)
	n := 0

	for word := nk; n < p.SKE; word++ {
		col := word % nk
		if !aes.KSSubWord(col, nk) {
			continue
		}

		for r := range 4 {
			qbXor(&s.tmp[n], &s.keys[4*word+r], &s.keys[4*(word-nk)+r])

			if r == 0 && col == 0 {
				q.qbXorConst(&s.tmp[n], &s.tmp[n], rcon)
				rcon = xtime(rcon)
			}

			// RotWord: every nk-th word takes the previous word rotated by a byte.
			if col == 0 {
				in[n] = uint16(4*(word-1) + (r+1)%4) //nolint:gosec // an index of the 240 key bytes
			} else {
				in[n] = uint16(4*(word-1) + r) //nolint:gosec // as above
			}

			n++
		}
	}

	return in
}

// keyLin returns the coefficient of the linear term of a key schedule
// constraint: the product's, which only the prover has, plus the tag of the
// factor that the other side's constant multiplies.
func (q *qsMath) keyLin(prod, lin *qpoly) gf.Elem {
	if q.prove {
		return xorElem(prod[1], lin[0])
	}

	return lin[0]
}

// addRoundKey sets dst to a plus the round key byte idx, which is a witness byte
// for an AES set and a public byte for an EM set.
func (q *qsMath) addRoundKey(dst, a *qsByte, idx int) {
	if q.p.EM {
		q.qbXorConst(dst, a, q.s.rkBytes[idx])
	} else {
		qbXor(dst, a, &q.s.keys[idx])
	}
}

// mixColumns sets the state of round r+1 to the MixColumns of the shifted bytes
// of round r, plus the round key. It is the last loop of qsRoundGeneric
// (qs.h:649-772).
//
//nolint:mnd,varnamelen // a port of the cited C, whose names and numbers are kept
func (q *qsMath) mixColumns(r int) {
	s := q.s
	nst := q.p.NSt
	bl := 4 * nst //nolint:mnd // a word is 4 bytes

	for c := range nst {
		a := s.shifted[4*c : 4*c+4]

		var (
			dbl [4]qsByte
			sum qsByte
			t   qsByte
		)

		for row := range dbl {
			qbXtime(&dbl[row], &a[row])
		}

		qbXor(&sum, &a[0], &a[1])
		qbXor(&sum, &sum, &a[2])
		qbXor(&sum, &sum, &a[3])

		for row := range 4 {
			next := &s.state[4*c+row]

			qbXor(&t, &a[row], &sum)
			qbXor(&t, &t, &dbl[row])
			qbXor(next, &t, &dbl[(row+1)%4])
			q.addRoundKey(next, next, (2*r+2)*bl+4*c+row)
		}
	}
}

// qsRoundGeneric absorbs the constraints of round r of block b of the
// encryption, and sets up the block at round 0 (qs.h:649-772, 907-915 and
// 939-944). The state, shifted and in and out bytes persist in s from round to
// round.
//
//nolint:cyclop,funlen,gocognit,mnd,varnamelen // a port of one iteration of qs_encryption
func qsRoundGeneric(
	p *params.Params, s *qsState, rows, w, owfIn, owfOut []byte, b, r int, prove bool, _ []byte,
) {
	q := newQSMath(p, s, prove)
	nst := p.NSt
	bl := 4 * nst //nolint:mnd // a word is 4 bytes
	shifts := [4]int{0, 1, 2, 3}

	if nst == 8 { //nolint:mnd // the 256-bit-block cipher shifts by 0, 1, 3 and 4
		shifts = [4]int{0, 1, 3, 4}
	}

	first := (p.LKE + b*p.LEnc) / 8 //nolint:mnd // bits to bytes
	k0 := qsRoundBase(p, b, r)

	if r == 0 {
		q.setupBlock(rows, w, owfIn, owfOut, b)

		for i := range bl {
			q.addRoundKey(&s.state[i], &s.in[i], i)
		}
	}

	// The weight of the 4 constraints that go through the S-box of state
	// byte i are those of the bytes of its column and its row's shift.
	for i := range bl {
		rp := i % 4
		cc := (i/4 + nst - shifts[rp]) % nst

		var wt [4]gf.Elem
		for c := range wt {
			wt[c] = loadElem(p.Lambda, &s.weight[k0+4*cc+(rp+4-c)%4])
		}

		x := q.laneOf(&s.state[i])
		sb := q.sbox(&x)
		kw := xorElem(
			q.mul(xorElem(wt[0], wt[1]), q.conj(0, 1)),
			xorElem(wt[1], xorElem(wt[2], wt[3])),
		)

		if !prove {
			q.acc[7] = xorElem(q.acc[7], q.mul(q.constant(qsSbox8), kw))
		}

		q.absorb7(&sb, kw)
	}

	for c := range nst {
		for row := range 4 {
			idx := (2*r+1)*bl + 4*c + row
			kw := loadElem(p.Lambda, &s.weight[k0+4*c+row])

			switch {
			case p.EM && !prove:
				var t gf.Elem

				for bit := range 8 {
					if s.rkBytes[idx]>>bit&1 == 1 {
						t = xorElem(t, q.conj(0, bit))
					}
				}

				q.acc[7] = xorElem(q.acc[7], q.mul(t, kw))
			case !p.EM:
				k := q.laneOf(&s.keys[idx])
				t := q.lift(&k, 0)
				q.acc[6] = xorElem(q.acc[6], q.mul(t[0], kw))
			}
		}
	}

	for i := range bl {
		if r == p.Rounds/2-1 {
			q.addRoundKey(&s.shifted[i], &s.out[i], p.Rounds*bl+i)
		} else {
			q.qbLoad(&s.shifted[i], rows, w, first+r*bl+i)
		}
	}

	for i := range bl {
		rp := i % 4
		cc := (i/4 + shifts[rp]) % nst
		wl := loadElem(p.Lambda, &s.weight[k0+4*cc+rp])

		y := q.laneOf(&s.shifted[i])
		sb := q.inverseSbox(&y)
		q.absorb7(&sb, wl)
	}

	if r != p.Rounds/2-1 {
		q.mixColumns(r)
	}

	q.finish()
}

// qsRoundBase returns the index of the weight of the first byte of round rnd of
// block blk. After the first constraint, the weights of an AES set hold the key
// schedule and then the rounds of each block in turn. An EM set has no key
// schedule to weigh.
//
//nolint:mnd // a word is 4 bytes
func qsRoundBase(p *params.Params, blk, rnd int) int {
	width := 4 * p.NSt
	base := 1

	if !p.EM {
		base += 2*p.SKE + blk*(p.Rounds/2)*width
	}

	return base + rnd*width
}

// setupBlock prepares the input and output bytes of block b of the
// encryption, which the first round starts from (qs.h:907-915 and 939-944).
//
//nolint:varnamelen // a port of the cited C, whose names and numbers are kept
func (q *qsMath) setupBlock(rows, w, owfIn, owfOut []byte, b int) {
	p, s := q.p, q.s
	bl := 4 * p.NSt //nolint:mnd // a word is 4 bytes

	if p.EM {
		var sched [120]uint32

		aes.ExpandKey(sched[:], owfIn, p.NK, p.NK)

		for i := range (p.Rounds + 1) * p.NK {
			binary.LittleEndian.PutUint32(s.rkBytes[4*i:], sched[i])
		}

		for i := range bl {
			q.qbLoad(&s.in[i], rows, w, i)
			q.qbXorConst(&s.out[i], &s.in[i], owfOut[i])
		}

		return
	}

	for i := range blockBytes {
		c := owfIn[i]
		if b == 1 && i == 0 {
			c ^= 1
		}

		q.qbConst(&s.in[i], c)
		q.qbConst(&s.out[i], owfOut[blockBytes*b+i])
	}
}
