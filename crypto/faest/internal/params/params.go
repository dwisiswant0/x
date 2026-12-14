// Package params holds the 12 FAEST parameter sets and their constant tables,
// ported from libfaest's params.h, params.c, tables.c and qs_constants.h. All of
// it is public data.
package params

import "math/bits"

// The security levels, lambda, and the numbers that params.h writes as
// literals inside its macros.
const (
	lambda128 = 128
	lambda192 = 192
	lambda256 = 256

	bitsPerByte   = 8
	aesWordBits   = 32 // bits in an AES word: FAEST_P_NK, FAEST_P_NST, FAEST_P_LENC
	extraRounds   = 6  // FAEST_P_ROUNDS: lambda/32 + 6
	aesBlockBytes = 16 // FAEST_P_IN and FAEST_P_OUT for the AES-based sets
	comLeafBlocks = 3  // FAEST_P_COM: lambda/8-byte blocks per commitment, comLeafEM for EM
	comLeafEM     = 2
	uTildeBlocks  = 4 // FAEST_P_D: the size of u_tilde in lambda/8-byte blocks
	counterBytes  = 4 // FAEST_P_SIG: the grinding counter

	shake128Rate = 168
	shake256Rate = 136
)

// ceilBytes returns the number of bytes that hold n bits.
func ceilBytes(n int) int {
	return (n + bitsPerByte - 1) / bitsPerByte
}

// Limits that size fixed buffers (libfaest params.h:9-17).
const (
	DZK            = 7
	NMask          = DZK + 3
	IVLength       = 16
	MaxLambdaBytes = 32
	MaxTau         = 33
	MaxEll         = 2208
	MaxEllBytes    = MaxEll / 8
	MaxDeltaBits   = 250
	MaxNMult       = 704
)

// Params describes one FAEST parameter set. The fields up to NMult are the
// columns of params.c:3-26, and the rest follow from them by the macros of
// params.h:94-185.
type Params struct {
	// KeygenName is upstream's p->name, for example "FAEST-128s". Key
	// generation hashes it, so it never changes.
	KeygenName  string
	Lambda      int
	LambdaBytes int
	EM          bool
	Tau         int
	WGrind      int
	TOpen       int
	NMult       int

	NK              int
	NSt             int
	Rounds          int
	Beta            int
	SKE             int
	LKE             int
	LEnc            int
	Ell             int
	EllBytes        int
	DeltaBits       int
	K               int
	Tau1            int
	MaxDepth        int
	Leaves          int
	EllHat          int
	EllHatBytes     int
	ComLength       int
	NMultBytes      int
	OWFInputLength  int
	OWFOutputLength int
	SKLength        int
	PKLength        int
	OpeningLength   int
	SigLength       int

	// Offsets of the signature fields. The first field starts at offset 0 and
	// the grinding counter, the last, ends the signature.
	OffC      int
	OffCMult  int
	OffUTilde int
	OffD      int
	OffATilde int
	OffDecom  int
	OffChall3 int
	OffIVPre  int
	OffCtr    int
	FirstLeaf int
	DeepLevel int
	tables    func() *Tables
}

// newParams builds a set from the values libfaest writes out by hand and
// derives the rest with the macros of params.h:94-185. tables must serve a set
// with this lambda, tau, wGrind and nMult.
func newParams(name string, lambda int, em bool, tau, wGrind, tOpen, nMult int, tables func() *Tables) *Params {
	set := new(Params)
	set.KeygenName = name
	set.Lambda = lambda
	set.LambdaBytes = lambda / bitsPerByte
	set.EM = em
	set.Tau = tau
	set.WGrind = wGrind
	set.TOpen = tOpen
	set.NMult = nMult
	set.tables = tables

	set.deriveCircuit()
	set.deriveTree()
	set.deriveSizes()
	set.deriveOffsets()

	return set
}

// Depth returns the depth of the tree of vector i (params.h:191-195).
func (p *Params) Depth(i int) int {
	if i < p.Tau1 {
		return p.K
	}

	return p.K - 1
}

// ColumnOffset returns the index of the first column of vector i
// (params.h:197-201).
func (p *Params) ColumnOffset(i int) int {
	if i < p.Tau1 {
		return i * p.K
	}

	return p.Tau1*p.K + (i-p.Tau1)*(p.K-1)
}

// Rate returns the rate in bytes of the SHAKE the set uses: SHAKE128 for
// lambda 128, SHAKE256 otherwise.
func (p *Params) Rate() int {
	if p.Lambda == lambda128 {
		return shake128Rate
	}

	return shake256Rate
}

// Tables returns the constant tables of the set. Sets that use the same table
// set share one copy. Callers must not modify the result.
func (p *Params) Tables() *Tables {
	return p.tables()
}

// deriveCircuit sets the fields that describe the AES circuit: the key
// schedule, the encryption and the number of witness bits, ell (params.h:94-101).
func (p *Params) deriveCircuit() {
	lambda := p.Lambda

	p.NK = lambda / aesWordBits
	p.NSt = 4
	p.Beta = 1
	p.SKE = 52

	if p.EM {
		p.NSt = lambda / aesWordBits
		p.SKE = 0
	} else {
		if lambda > lambda128 {
			p.Beta = 2
		}

		switch lambda {
		case lambda128:
			p.SKE = 40
		case lambda192:
			p.SKE = 32
		}
	}

	p.Rounds = lambda/aesWordBits + extraRounds
	p.LKE = lambda + bitsPerByte*p.SKE
	p.LEnc = (p.Rounds/2 - 1) * aesWordBits * p.NSt
	p.Ell = p.LKE + p.Beta*p.LEnc
	p.EllBytes = p.Ell / bitsPerByte
}

// deriveTree sets the fields that describe the vector commitments: how many
// bits each of the tau trees opens, and how many leaves they have in all
// (params.h:102-110).
func (p *Params) deriveTree() {
	p.DeltaBits = p.Lambda - p.WGrind
	p.K = p.DeltaBits/p.Tau + 1
	p.Tau1 = p.DeltaBits % p.Tau
	p.Leaves = p.Tau1<<p.K + (p.Tau-p.Tau1)<<(p.K-1)

	p.MaxDepth = p.K - 1
	if p.Tau1 != 0 {
		p.MaxDepth = p.K
	}

	p.EllHat = p.Ell + NMask*p.MaxDepth
	p.EllHatBytes = ceilBytes(p.EllHat)
	p.FirstLeaf = p.Leaves - 1
	// This is floor(log2(2*Leaves-1)), which equals FAEST_LOG2 (params.h:79-92)
	// for every argument from 64 to 131071, and every set falls in that range.
	p.DeepLevel = bits.Len(uint(2*p.Leaves-1)) - 1
}

// deriveSizes sets the lengths of the keys and of one opening
// (params.h:111-115, 157-159).
func (p *Params) deriveSizes() {
	p.ComLength = comLeafBlocks * p.LambdaBytes
	p.OWFInputLength = aesBlockBytes
	p.OWFOutputLength = aesBlockBytes * p.Beta

	if p.EM {
		p.ComLength = comLeafEM * p.LambdaBytes
		p.OWFInputLength = p.LambdaBytes
		p.OWFOutputLength = p.LambdaBytes
	}

	p.NMultBytes = ceilBytes(p.NMult)
	p.SKLength = p.OWFInputLength + p.LambdaBytes
	p.PKLength = p.OWFInputLength + p.OWFOutputLength
	p.OpeningLength = p.Tau*p.ComLength + p.TOpen*p.LambdaBytes
}

// deriveOffsets sets where each field of a signature starts, and the length of
// the signature (params.h:116-125).
func (p *Params) deriveOffsets() {
	p.OffC = 0
	p.OffCMult = (p.Tau - 1) * p.EllBytes
	p.OffUTilde = p.OffCMult + NMask*p.NMultBytes
	p.OffD = p.OffUTilde + uTildeBlocks*p.LambdaBytes
	p.OffATilde = p.OffD + p.EllBytes
	p.OffDecom = p.OffATilde + (DZK-1)*p.LambdaBytes
	p.OffChall3 = p.OffDecom + p.OpeningLength
	p.OffIVPre = p.OffChall3 + p.LambdaBytes
	p.OffCtr = p.OffIVPre + IVLength
	p.SigLength = p.OffCtr + counterBytes
}

// FAEST128s through FAESTEM256f are the 12 parameter sets, in the order of
// params.c:3-26. The arguments of newParams are the columns of that file.
//
//nolint:gochecknoglobals,mnd // read-only sets; the literals are columns of params.c
var (
	FAEST128s   = newParams("FAEST-128s", lambda128, false, 11, 7, 102, 312, tables128s)
	FAEST128f   = newParams("FAEST-128f", lambda128, false, 17, 8, 108, 312, tables128f)
	FAEST192s   = newParams("FAEST-192s", lambda192, false, 16, 12, 162, 504, tables192s)
	FAEST192f   = newParams("FAEST-192f", lambda192, false, 24, 8, 163, 504, tables192f)
	FAEST256s   = newParams("FAEST-256s", lambda256, false, 22, 6, 225, 696, tables256s)
	FAEST256f   = newParams("FAEST-256f", lambda256, false, 33, 8, 229, 704, tables256f)
	FAESTEM128s = newParams("FAEST-EM-128s", lambda128, true, 11, 7, 103, 312, tables128s)
	FAESTEM128f = newParams("FAEST-EM-128f", lambda128, true, 17, 8, 105, 312, tables128f)
	FAESTEM192s = newParams("FAEST-EM-192s", lambda192, true, 16, 8, 162, 504, tablesEM192s)
	FAESTEM192f = newParams("FAEST-EM-192f", lambda192, true, 25, 8, 171, 504, tablesEM192f)
	FAESTEM256s = newParams("FAEST-EM-256s", lambda256, true, 22, 6, 218, 696, tables256s)
	FAESTEM256f = newParams("FAEST-EM-256f", lambda256, true, 33, 8, 229, 704, tables256f)
)

// All lists the 12 parameter sets in the order of params.c:3-26, which is also
// the order of the golden signature vectors.
//
//nolint:gochecknoglobals // see the sets above
var All = [12]*Params{
	FAEST128s, FAEST128f, FAEST192s, FAEST192f, FAEST256s, FAEST256f,
	FAESTEM128s, FAESTEM128f, FAESTEM192s, FAESTEM192f, FAESTEM256s, FAESTEM256f,
}
