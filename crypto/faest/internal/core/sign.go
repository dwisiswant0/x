package core

import (
	"crypto/sha3"
	"crypto/subtle"
	"encoding/binary"

	"go.dw1.io/x/crypto/faest/internal/gf"     //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config
)

// Sign signs with the secret key sk, whose public key is pk, and writes the
// signature to sig. h has absorbed pk and then the message; Sign consumes it
// and leaves it as scratch. rho is the randomness that makes the signature
// hedged, of any length (sign.c:181-266).
//
// Sign panics unless sig, sk and pk have the sizes of the set and sk is valid.
// The root checks both.
func Sign(t *Tier, p *params.Params, sig []byte, h *sha3.SHAKE, sk, pk, rho []byte) {
	sign(t, p, sig, h, sk, pk, rho, nil)
}

// sign is Sign with a tracer, which the tests use.
//
//nolint:funlen,varnamelen // a port of the cited C, whose names and numbers are kept
func sign(t *Tier, p *params.Params, sig []byte, h *sha3.SHAKE, sk, pk, rho []byte, trace tracer) {
	if len(sig) != p.SigLength || len(sk) != p.SKLength || len(pk) != p.PKLength || !ValidKey(p, sk) {
		panic("core: invalid key or signature size")
	}

	w := getWork(p, t.sign)
	defer w.putSecret()

	w.trace = trace

	var (
		lb      = p.LambdaBytes
		key     = sk[p.OWFInputLength:]
		input   = pk[:p.OWFInputLength]
		output  = pk[p.OWFInputLength:]
		mu      [2 * params.MaxLambdaBytes]byte
		chall1  = w.chall1[:8*lb+8]
		chall2  = w.chall2[:3*lb+8]
		hcom    [2 * params.MaxLambdaBytes]byte
		vTilde  = w.tilde[:4*lb]
		a       [params.DZK][32]byte
		prefix  = w.prefix[:3*lb+8+params.DZK*lb]
		chall3  [params.MaxLambdaBytes]byte
		ivPre   = sig[p.OffIVPre : p.OffIVPre+params.IVLength]
		c       = sig[p.OffC:p.OffCMult]
		cMult   = sig[p.OffCMult:p.OffUTilde]
		uTilde  = sig[p.OffUTilde : p.OffUTilde+4*lb]
		d       = sig[p.OffD:p.OffATilde]
		hidden  = w.hidden[:p.Tau]
		ctr     uint32
		ctrByte [4]byte
	)

	mustWrite(h, []byte{domH2_0})
	mustRead(h, mu[:2*lb])
	w.emit("mu", mu[:2*lb])

	// The root and the pre-IV come from the key, the message digest and the
	// randomness. The key is secret, the others aren't.
	h.Reset()
	mustWrite(h, key[:lb])
	mustWrite(h, mu[:2*lb])
	mustWrite(h, rho)
	mustWrite(h, []byte{domH3})
	mustRead(h, w.root[:lb])
	mustRead(h, ivPre)
	w.emit("root", w.root[:lb])
	w.emit("iv_pre", ivPre)

	hashTo(h, domH4, w.iv[:], ivPre, mu[:2*lb])
	w.emit("iv", w.iv[:])

	w.commit(h, w.root[:lb], c, cMult, hcom[:2*lb])
	w.emit("hcom", hcom[:2*lb])
	w.emit("c_sha256", c)
	w.emit("c_mult", cMult)

	hashTo(h, domH2_1, chall1, mu[:2*lb], hcom[:2*lb], c, cMult, ivPre)
	w.emit("chall_1", chall1)

	t.sign.voleHash(p.Lambda, p.Ell, chall1, w.u[:p.EllBytes], nil, &w.uBar, uTilde, w.scratch)
	t.sign.voleHash(p.Lambda, p.Ell, chall1, nil, w.rows[:p.Ell*lb], &w.vBar, vTilde, w.scratch)
	w.emit("u_sha256", w.u[:p.EllBytes])
	w.emit("v_sha256", w.rows[:p.Ell*lb])
	w.emitMasks("u_bar", &w.uBar)
	w.emitMasks("v_bar", &w.vBar)

	extendWitness(p, w.witness[:p.EllBytes], key, sk[:p.OWFInputLength])
	w.emit("witness_sha256", w.witness[:p.EllBytes])
	w.emit("u_tilde", uTilde)
	w.emit("v_tilde", vTilde)

	subtle.XORBytes(d, w.witness[:p.EllBytes], w.u[:p.EllBytes])
	w.emit("d_sha256", d)

	hashTo(h, domH2_2, chall2, chall1, uTilde, vTilde, d)
	w.emit("chall_2", chall2)

	w.prove(w.witness[:p.EllBytes], input, output, chall2, &a)

	copy(prefix, chall2)

	for i := range params.DZK {
		copy(prefix[3*lb+8+i*lb:], a[i][:lb])
		w.emit("a", a[i][:lb])
	}

	for i := 1; i < params.DZK; i++ {
		copy(sig[p.OffATilde+(i-1)*lb:], a[i][:lb])
	}

	ctr = w.grind(prefix, chall3[:lb])
	copy(sig[p.OffChall3:], chall3[:lb])
	w.emit("chall_3", chall3[:lb])
	binary.LittleEndian.PutUint32(ctrByte[:], ctr)
	w.emit("ctr", ctrByte[:])

	decodeChallenge(p, chall3[:lb], hidden)
	w.open(w.root[:lb], hidden, sig[p.OffDecom:p.OffChall3])
	w.emit("decom_sha256", sig[p.OffDecom:p.OffChall3])
	copy(sig[p.OffCtr:], ctrByte[:])
}

// emitMasks hands the masks to the tracer as one value, the 10 masks of lambda/8
// bytes back to back.
func (w *work) emitMasks(name string, masks *[nMask][32]byte) {
	if w.trace == nil {
		return
	}

	lb := w.p.LambdaBytes
	flat := make([]byte, 0, nMask*lb)

	for i := range masks {
		flat = append(flat, masks[i][:lb]...)
	}

	w.trace(name, flat)
}

// Verify reports whether sig is a signature of the message that h has absorbed,
// after the public key pk, under pk (sign.c:268-320). Verify consumes h and
// leaves it as scratch. It panics unless sig and pk have the sizes of the set.
// The root checks both.
func Verify(t *Tier, p *params.Params, sig []byte, h *sha3.SHAKE, pk []byte) bool {
	return verify(t, p, sig, h, pk, nil)
}

// verify is Verify with a tracer, which the tests use.
//
//nolint:funlen,varnamelen // a port of faest_generic_verify
func verify(t *Tier, p *params.Params, sig []byte, h *sha3.SHAKE, pk []byte, trace tracer) bool {
	if len(sig) != p.SigLength || len(pk) != p.PKLength {
		panic("core: invalid key or signature size")
	}

	var (
		lb     = p.LambdaBytes
		mu     [2 * params.MaxLambdaBytes]byte
		hcom   [2 * params.MaxLambdaBytes]byte
		delta  [32]byte
		dTilde [4 * params.MaxLambdaBytes]byte
		a0     [32]byte
		expect [params.MaxLambdaBytes]byte
		chall3 = sig[p.OffChall3 : p.OffChall3+lb]
		ivPre  = sig[p.OffIVPre : p.OffIVPre+params.IVLength]
		c      = sig[p.OffC:p.OffCMult]
		cMult  = sig[p.OffCMult:p.OffUTilde]
		uTilde = sig[p.OffUTilde : p.OffUTilde+4*lb]
		d      = sig[p.OffD:p.OffATilde]
		aTilde = sig[p.OffATilde:p.OffDecom]
		decom  = sig[p.OffDecom:p.OffChall3]
		ctr    = sig[p.OffCtr:]
		hidden [params.MaxTau]uint16
	)

	mustWrite(h, []byte{domH2_0})
	mustRead(h, mu[:2*lb])

	if !grindingBitsZero(p, chall3) {
		return false
	}

	decodeChallenge(p, chall3, hidden[:p.Tau])

	if !openingIsCanonical(p, hidden[:p.Tau], decom) {
		return false
	}

	w := getWork(p, t.verify)
	defer w.putPublic()

	w.trace = trace

	chall1, chall2, qTilde := w.chall1[:8*lb+8], w.chall2[:3*lb+8], w.tilde[:4*lb]

	hashTo(h, domH4, w.iv[:], ivPre, mu[:2*lb])
	w.reconstruct(h, chall3, decom, c, cMult, hcom[:2*lb], delta[:lb])
	w.emit("hcom", hcom[:2*lb])
	w.emit("delta", delta[:lb])
	w.emit("q_sha256", w.rows[:p.Ell*lb])
	w.emitMasks("q_bar", &w.vBar)

	hashTo(h, domH2_1, chall1, mu[:2*lb], hcom[:2*lb], c, cMult, ivPre)
	w.emit("chall_1", chall1)

	t.verify.voleHash(p.Lambda, p.Ell, chall1, nil, w.rows[:p.Ell*lb], &w.vBar, qTilde, w.scratch)
	w.emit("q_tilde", qTilde)

	dl := gf.Load(p.Lambda, delta[:])

	for i := range 4 {
		prod := gf.Mul(p.Lambda, gf.Load(p.Lambda, uTilde[i*lb:]), dl)

		prod.Put(p.Lambda, dTilde[i*lb:])
		subtle.XORBytes(dTilde[i*lb:(i+1)*lb], dTilde[i*lb:(i+1)*lb], qTilde[i*lb:(i+1)*lb])
	}

	w.emit("d_tilde", dTilde[:4*lb])

	hashTo(h, domH2_2, chall2, chall1, uTilde, dTilde[:4*lb], d)
	w.emit("chall_2", chall2)

	w.verifyProof(d, delta[:lb], pk[:p.OWFInputLength], pk[p.OWFInputLength:], chall2, aTilde, a0[:lb])
	w.emit("q_after_d_sha256", w.rows[:p.Ell*lb])
	w.emit("a0", a0[:lb])

	hashTo(h, domH2_3, expect[:lb], chall2, a0[:lb], aTilde, ctr[:4])

	return subtle.ConstantTimeCompare(expect[:lb], chall3) == 1
}
