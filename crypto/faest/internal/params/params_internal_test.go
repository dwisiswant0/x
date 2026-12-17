package params

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"strconv"
	"strings"
	"testing"

	"go.dw1.io/x/crypto/faest/internal/faesttest" //nolint:depguard // depguard has no allowlist without a config
)

const moduleRoot = "../.."

// upstream holds what libfaest states for each set. The key and signature
// lengths come from the <name>_SECRETKEYBYTES, _PUBLICKEYBYTES and _SIGBYTES
// macros of src/include/faest*.h. The rest comes from an independent
// evaluation of the macros at params.h:94-185.
//
//nolint:gochecknoglobals // read-only test table
var upstream = []struct {
	name                     string
	sk, pk, sig              int
	k, tau1, leaves, ell     int
	ellHat, deepLevel, delta int
}{
	{"FAEST-128s", 32, 32, 4066, 12, 0, 22528, 960, 1070, 15, 121},
	{"FAEST-128f", 32, 32, 5170, 8, 1, 2304, 960, 1040, 12, 120},
	{"FAEST-192s", 40, 48, 9410, 12, 4, 40960, 1728, 1848, 16, 180},
	{"FAEST-192f", 40, 48, 11738, 8, 16, 5120, 1728, 1808, 13, 184},
	{"FAEST-256s", 48, 48, 16626, 12, 8, 61440, 2208, 2328, 16, 250},
	{"FAEST-256f", 48, 48, 20856, 8, 17, 6400, 2208, 2288, 13, 248},
	{"FAEST-EM-128s", 32, 32, 3466, 12, 0, 22528, 640, 750, 15, 121},
	{"FAEST-EM-128f", 32, 32, 4170, 8, 1, 2304, 640, 720, 12, 120},
	{"FAEST-EM-192s", 48, 48, 7874, 12, 8, 49152, 1152, 1272, 16, 184},
	{"FAEST-EM-192f", 48, 48, 9818, 8, 9, 4352, 1152, 1232, 13, 184},
	{"FAEST-EM-256s", 64, 64, 14554, 12, 8, 61440, 1792, 1912, 16, 250},
	{"FAEST-EM-256f", 64, 64, 18084, 8, 17, 6400, 1792, 1872, 13, 248},
}

func TestDerived(t *testing.T) {
	t.Parallel()

	if len(upstream) != len(All) {
		t.Fatalf("%d expected rows for %d sets", len(upstream), len(All))
	}

	for idx, want := range upstream {
		t.Run(want.name, func(t *testing.T) {
			t.Parallel()

			set := All[idx]

			if set.KeygenName != want.name {
				t.Fatalf("KeygenName = %q, want %q", set.KeygenName, want.name)
			}

			// FIPS 197: AES-128, -192 and -256 have key words 4, 6 and 8 and
			// 10, 12 and 14 rounds. The EM sets use a block as wide as the key.
			wantNK := map[int]int{128: 4, 192: 6, 256: 8}[set.Lambda]
			wantNSt := 4

			if set.EM {
				wantNSt = wantNK
			}

			fields := []struct {
				field     string
				got, want int
			}{
				{"NK", set.NK, wantNK},
				{"NSt", set.NSt, wantNSt},
				{"Rounds", set.Rounds, wantNK + 6},
				{"SKLength", set.SKLength, want.sk},
				{"PKLength", set.PKLength, want.pk},
				{"SigLength", set.SigLength, want.sig},
				{"K", set.K, want.k},
				{"Tau1", set.Tau1, want.tau1},
				{"Leaves", set.Leaves, want.leaves},
				{"FirstLeaf", set.FirstLeaf, want.leaves - 1},
				{"Ell", set.Ell, want.ell},
				{"EllBytes", set.EllBytes, want.ell / 8},
				{"EllHat", set.EllHat, want.ellHat},
				{"EllHatBytes", set.EllHatBytes, (want.ellHat + 7) / 8},
				{"DeepLevel", set.DeepLevel, want.deepLevel},
				{"DeltaBits", set.DeltaBits, want.delta},
				{"LambdaBytes", set.LambdaBytes, set.Lambda / 8},
			}
			for _, field := range fields {
				if field.got != field.want {
					t.Errorf("%s = %d, want %d", field.field, field.got, field.want)
				}
			}
		})
	}
}

// cLayout holds the sizes and signature offsets of each set, as upstream's own
// faest_params structs hold them. testdata/ctrace/layout.c prints these rows from
// upstream's params.c and tables.c (see the README there), so the Go derivation
// is checked against the C and not against itself. The signature length is the
// last offset, off_ctr, plus the 4 bytes of the counter.
//
//nolint:gochecknoglobals // read-only test table
var cLayout = []struct {
	name                           string
	com, nMultBytes, owfIn, owfOut int
	opening                        int
	off                            [9]int // c, c_mult, u_tilde, d, a_tilde, decom, chall_3, iv_pre, ctr
}{
	{"FAEST-128s", 48, 39, 16, 16, 2160, [9]int{0, 1200, 1590, 1654, 1774, 1870, 4030, 4046, 4062}},
	{"FAEST-128f", 48, 39, 16, 16, 2544, [9]int{0, 1920, 2310, 2374, 2494, 2590, 5134, 5150, 5166}},
	{"FAEST-192s", 72, 63, 16, 32, 5040, [9]int{0, 3240, 3870, 3966, 4182, 4326, 9366, 9390, 9406}},
	{"FAEST-192f", 72, 63, 16, 32, 5640, [9]int{0, 4968, 5598, 5694, 5910, 6054, 11694, 11718, 11734}},
	{"FAEST-256s", 96, 87, 16, 32, 9312, [9]int{0, 5796, 6666, 6794, 7070, 7262, 16574, 16606, 16622}},
	{"FAEST-256f", 96, 88, 16, 32, 10496, [9]int{0, 8832, 9712, 9840, 10116, 10308, 20804, 20836, 20852}},
	{"FAEST-EM-128s", 32, 39, 16, 16, 2000, [9]int{0, 800, 1190, 1254, 1334, 1430, 3430, 3446, 3462}},
	{"FAEST-EM-128f", 32, 39, 16, 16, 2224, [9]int{0, 1280, 1670, 1734, 1814, 1910, 4134, 4150, 4166}},
	{"FAEST-EM-192s", 48, 63, 24, 24, 4656, [9]int{0, 2160, 2790, 2886, 3030, 3174, 7830, 7854, 7870}},
	{"FAEST-EM-192f", 48, 63, 24, 24, 5304, [9]int{0, 3456, 4086, 4182, 4326, 4470, 9774, 9798, 9814}},
	{"FAEST-EM-256s", 64, 87, 32, 32, 8384, [9]int{0, 4704, 5574, 5702, 5926, 6118, 14502, 14534, 14550}},
	{"FAEST-EM-256f", 64, 88, 32, 32, 9440, [9]int{0, 7168, 8048, 8176, 8400, 8592, 18032, 18064, 18080}},
}

// TestSignatureLayout compares the sizes and signature offsets of every set
// with the values of cLayout.
func TestSignatureLayout(t *testing.T) {
	t.Parallel()

	if len(cLayout) != len(All) {
		t.Fatalf("%d rows for %d sets", len(cLayout), len(All))
	}

	for idx, want := range cLayout {
		t.Run(want.name, func(t *testing.T) {
			t.Parallel()

			set := All[idx]
			got := [9]int{
				set.OffC, set.OffCMult, set.OffUTilde, set.OffD, set.OffATilde,
				set.OffDecom, set.OffChall3, set.OffIVPre, set.OffCtr,
			}

			if set.KeygenName != want.name || got != want.off {
				t.Errorf("%s offsets = %v, want %s %v", set.KeygenName, got, want.name, want.off)
			}

			if set.SigLength != want.off[8]+4 {
				t.Errorf("SigLength = %d, want %d", set.SigLength, want.off[8]+4)
			}

			sizes := [4]int{set.ComLength, set.NMultBytes, set.OWFInputLength, set.OWFOutputLength}
			if sizes != [4]int{want.com, want.nMultBytes, want.owfIn, want.owfOut} {
				t.Errorf("com, nMultBytes, owfIn, owfOut = %v, want %d %d %d %d",
					sizes, want.com, want.nMultBytes, want.owfIn, want.owfOut)
			}

			if set.OpeningLength != want.opening {
				t.Errorf("OpeningLength = %d, want %d", set.OpeningLength, want.opening)
			}
		})
	}
}

// TestLimits checks that the buffer limits cover every set and that the
// largest sets reach them, so a limit that a set outgrows is caught.
func TestLimits(t *testing.T) {
	t.Parallel()

	var maxEll, maxTau, maxDelta, maxNMult, maxLambdaBytes int

	for _, set := range All {
		maxEll = max(maxEll, set.Ell)
		maxTau = max(maxTau, set.Tau)
		maxDelta = max(maxDelta, set.DeltaBits)
		maxNMult = max(maxNMult, set.NMult)
		maxLambdaBytes = max(maxLambdaBytes, set.LambdaBytes)
	}

	checks := []struct {
		name       string
		got, limit int
	}{
		{"Ell", maxEll, MaxEll},
		{"Tau", maxTau, MaxTau},
		{"DeltaBits", maxDelta, MaxDeltaBits},
		{"NMult", maxNMult, MaxNMult},
		{"LambdaBytes", maxLambdaBytes, MaxLambdaBytes},
	}
	for _, check := range checks {
		if check.got != check.limit {
			t.Errorf("largest %s is %d, limit is %d", check.name, check.got, check.limit)
		}
	}
}

func TestRate(t *testing.T) {
	t.Parallel()

	for _, set := range All {
		want := 136
		if set.Lambda == 128 {
			want = 168
		}

		if got := set.Rate(); got != want {
			t.Errorf("%s: Rate() = %d, want %d", set.KeygenName, got, want)
		}
	}
}

// TestGoldenSignatureVectors compares the sets with the libfaest vectors: the
// order of the names and the lengths of the keys.
func TestGoldenSignatureVectors(t *testing.T) {
	t.Parallel()

	vectors := faesttest.Load(t, moduleRoot)

	if len(vectors.SignatureVectors) != len(All) {
		t.Fatalf("%d signature vectors for %d sets", len(vectors.SignatureVectors), len(All))
	}

	for idx, vector := range vectors.SignatureVectors {
		t.Run(vector.Name, func(t *testing.T) {
			t.Parallel()

			set := All[idx]
			if set.KeygenName != vector.Name {
				t.Fatalf("All[%d] is %q, vector is %q", idx, set.KeygenName, vector.Name)
			}

			if len(vector.SK) != set.SKLength || len(vector.PK) != set.PKLength {
				t.Errorf("sk %d B, pk %d B, want %d and %d", len(vector.SK), len(vector.PK), set.SKLength, set.PKLength)
			}

			if len(vector.A) != DZK {
				t.Errorf("%d a values, want %d", len(vector.A), DZK)
			}
		})
	}
}

func TestGoldenKeygen(t *testing.T) {
	t.Parallel()

	vectors := faesttest.Load(t, moduleRoot)

	byName := make(map[string]*Params)
	for _, set := range All {
		byName[set.KeygenName] = set
	}

	for idx, vector := range vectors.Keygen {
		t.Run(vector.Name+"/"+strconv.Itoa(idx), func(t *testing.T) {
			t.Parallel()

			set, ok := byName[vector.Name]
			if !ok {
				t.Fatalf("no set called %q", vector.Name)
			}

			if len(vector.SK) != set.SKLength || len(vector.PK) != set.PKLength {
				t.Errorf("sk %d B, pk %d B, want %d and %d", len(vector.SK), len(vector.PK), set.SKLength, set.PKLength)
			}
		})
	}
}

// TestDepth ports params.h:191-201 to a test, in the unsigned arithmetic of the
// C, and compares it with the methods for every vector.
func TestDepth(t *testing.T) {
	t.Parallel()

	for _, set := range All {
		t.Run(set.KeygenName, func(t *testing.T) {
			t.Parallel()

			var sum int

			for idx := range set.Tau {
				kBits, tau1, vec := uint(set.K), uint(set.Tau1), uint(idx)

				wantDepth := kBits - 1
				wantOffset := tau1*kBits + (vec-tau1)*(kBits-1)

				if vec < tau1 {
					wantDepth = kBits
					wantOffset = vec * kBits
				}

				if got := set.Depth(idx); got != int(wantDepth) {
					t.Errorf("Depth(%d) = %d, want %d", idx, got, wantDepth)
				}

				if got := set.ColumnOffset(idx); got != int(wantOffset) {
					t.Errorf("ColumnOffset(%d) = %d, want %d", idx, got, wantOffset)
				}

				sum += set.Depth(idx)
			}

			// The vectors tile the DeltaBits columns with no gap.
			if sum != set.DeltaBits {
				t.Errorf("depths sum to %d, want DeltaBits = %d", sum, set.DeltaBits)
			}
		})
	}
}

// tableSets names the set of tables.c that each Params of the first eight
// serves. The EM-128 and EM-256 sets use the non-EM sets.
//
//nolint:gochecknoglobals // read-only test table
var tableSets = map[string]*Params{
	"128s": FAEST128s, "128f": FAEST128f, "192s": FAEST192s, "192f": FAEST192f,
	"256s": FAEST256s, "256f": FAEST256f, "em-192s": FAESTEM192s, "em-192f": FAESTEM192f,
}

func TestTablesShape(t *testing.T) {
	t.Parallel()

	for _, set := range All {
		t.Run(set.KeygenName, func(t *testing.T) {
			t.Parallel()

			tables := set.Tables()
			if tables != set.Tables() {
				t.Error("Tables() returned a different value the second time")
			}

			lengths := []struct {
				array     string
				got, want int
			}{
				{"f", len(tables.F), set.NMult * words(set.Lambda)},
				{"g", len(tables.G), set.NMult * words(set.DeltaBits)},
				{"w_tree", len(tables.WTree), set.Lambda * words(set.DeltaBits)},
				{"w_gate", len(tables.WGate), set.Lambda * words(set.NMult)},
				{"w_crt", len(tables.WCRT), set.Lambda * words(set.DeltaBits)},
				{"m_tree", len(tables.MTree), words(set.DeltaBits + 1)},
				{"moduli", len(tables.TreeModuli), set.Tau},
			}
			for _, length := range lengths {
				if length.got != length.want {
					t.Errorf("%s has %d elements, want %d", length.array, length.got, length.want)
				}
			}
		})
	}
}

func TestTablesShared(t *testing.T) {
	t.Parallel()

	pairs := [][2]*Params{
		{FAESTEM128s, FAEST128s}, {FAESTEM128f, FAEST128f},
		{FAESTEM256s, FAEST256s}, {FAESTEM256f, FAEST256f},
	}
	for _, pair := range pairs {
		if pair[0].Tables() != pair[1].Tables() {
			t.Errorf("%s and %s don't share tables", pair[0].KeygenName, pair[1].KeygenName)
		}
	}
}

// TestTransposed checks the column-major copies of the four matrices, bit by
// bit against the row-major tables.
func TestTransposed(t *testing.T) {
	t.Parallel()

	for _, set := range All {
		t.Run(set.KeygenName, func(t *testing.T) {
			t.Parallel()

			tables := set.Tables()
			cols := tables.Transposed()

			if cols != tables.Transposed() {
				t.Error("Transposed() returned a different value the second time")
			}

			// F, w_tree, w_gate and w_crt, with the rows and columns of each.
			checkTransposed(t, tables.F, cols.F, set.NMult, set.Lambda)
			checkTransposed(t, tables.WTree, cols.WTree, set.Lambda, set.DeltaBits)
			checkTransposed(t, tables.WGate, cols.WGate, set.Lambda, set.NMult)
			checkTransposed(t, tables.WCRT, cols.WCRT, set.Lambda, set.DeltaBits)
		})
	}
}

// checkTransposed checks that cols has the size of a matrix of ncols columns of
// nrows bits, that every bit of it is the bit of the row-major matrix, and that
// the bits above nrows are clear.
func checkTransposed(t *testing.T, matrix, cols []uint64, nrows, ncols int) {
	t.Helper()

	rowWords, colWords := words(ncols), words(nrows)

	if len(cols) != ncols*colWords {
		t.Fatalf("%dx%d: %d words, want %d", nrows, ncols, len(cols), ncols*colWords)
	}

	for col := range ncols {
		for row := range colWords * wordBits {
			var want uint64
			if row < nrows {
				want = matrix[row*rowWords+col/wordBits] >> (col % wordBits) & 1
			}

			if got := cols[col*colWords+row/wordBits] >> (row % wordBits) & 1; got != want {
				t.Fatalf("%dx%d: bit %d of column %d is %d, want %d", nrows, ncols, row, col, got, want)
			}
		}
	}
}

// TestDecodePanics checks that a blob of the wrong size is rejected, instead
// of being read with wrong offsets.
func TestDecodePanics(t *testing.T) {
	t.Parallel()

	blob, err := blobs.ReadFile("tables/128s.bin")
	if err != nil {
		t.Fatal(err)
	}

	qsBlob, err := blobs.ReadFile("tables/qs.bin")
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		run  func()
	}{
		{"tables too short", func() { decodeTables("128s", blob[:len(blob)-1], 128, 121, 11, 312) }},
		{"tables too long", func() { decodeTables("128s", append(bytes.Clone(blob), 0), 128, 121, 11, 312) }},
		{"tables for other dimensions", func() { decodeTables("128s", blob, 192, 180, 16, 504) }},
		{"qs too short", func() { decodeQS(qsBlob[:len(qsBlob)-1]) }},
		{"qs too long", func() { decodeQS(append(bytes.Clone(qsBlob), 0)) }},
	}
	for _, tcase := range tests {
		t.Run(tcase.name, func(t *testing.T) {
			t.Parallel()

			defer func() {
				if recover() == nil {
					t.Error("no panic")
				}
			}()

			tcase.run()
		})
	}
}

// digestLines reads testdata/tables.sha256 into a map from name to hex digest.
func digestLines(t *testing.T) map[string]string {
	t.Helper()

	data, err := os.ReadFile("testdata/tables.sha256")
	if err != nil {
		t.Fatal(err)
	}

	out := make(map[string]string)

	for line := range strings.SplitSeq(strings.TrimSuffix(string(data), "\n"), "\n") {
		digest, name, ok := strings.Cut(line, "  ")
		if !ok {
			t.Fatalf("malformed line %q", line)
		}

		if _, dup := out[name]; dup {
			t.Fatalf("%s appears twice", name)
		}

		out[name] = digest
	}

	return out
}

// sum64 returns the hex SHA-256 of words as little-endian bytes.
func sum64(words ...[]uint64) string {
	hash := sha256.New()

	for _, vals := range words {
		for _, val := range vals {
			hash.Write(binary.LittleEndian.AppendUint64(nil, val))
		}
	}

	return hex.EncodeToString(hash.Sum(nil))
}

// sum16 is sum64 for 16-bit elements.
func sum16(vals []uint16) string {
	hash := sha256.New()

	for _, val := range vals {
		hash.Write(binary.LittleEndian.AppendUint16(nil, val))
	}

	return hex.EncodeToString(hash.Sum(nil))
}

// moduli widens the uint16 moduli so that one table can hold every array.
func moduli(tables *Tables) []uint64 {
	out := make([]uint64, len(tables.TreeModuli))
	for i, val := range tables.TreeModuli {
		out[i] = uint64(val)
	}

	return out
}

// TestTableSpots compares the first, middle and last element of eight arrays
// with values read from libfaest's tables.c, so that a blob that differs from
// the C is caught without trusting the generator. The array names are the C
// names without the leading t.
func TestTableSpots(t *testing.T) {
	t.Parallel()

	tests := []struct {
		array string
		set   *Params
		get   func(*Tables) []uint64
		n     int
		at    [3]int
		want  [3]uint64
	}{
		{"128s_f", FAEST128s, func(tb *Tables) []uint64 { return tb.F }, 624,
			[3]int{0, 312, 623}, [3]uint64{0, 0xca3083f566ed2717, 0xc2d863c5c154f85b}},
		{"128f_g", FAEST128f, func(tb *Tables) []uint64 { return tb.G }, 624,
			[3]int{0, 312, 623}, [3]uint64{0x289534e3225d98c6, 0x4853abbb8b71f569, 0x403f4d67f41c05}},
		{"192f_w_tree", FAEST192f, func(tb *Tables) []uint64 { return tb.WTree }, 576,
			[3]int{0, 288, 575}, [3]uint64{0xd6d3454238eb7e3e, 0xe3335f5e63c3f97, 0x5c2b4d8e510d85}},
		{"256f_w_gate", FAEST256f, func(tb *Tables) []uint64 { return tb.WGate }, 2816,
			[3]int{0, 1408, 2815}, [3]uint64{0x525b000b98100502, 0x2ffe000770381647, 7}},
		{"em_192f_w_crt", FAESTEM192f, func(tb *Tables) []uint64 { return tb.WCRT }, 576,
			[3]int{0, 288, 575}, [3]uint64{0xe47be0c07c9f1105, 0xdd70156e1af47956, 0}},
		{"192s_m_tree", FAEST192s, func(tb *Tables) []uint64 { return tb.MTree }, 3,
			[3]int{0, 1, 2}, [3]uint64{0xcdc51dc4753f9725, 0x5e78504fe1be1f5d, 0x11a6c933284239}},
		{"256s_moduli", FAEST256s, moduli, 22,
			[3]int{0, 11, 21}, [3]uint64{0x1009, 0x82d, 0x8b1}},
		{"em_192s_moduli", FAESTEM192s, moduli, 16,
			[3]int{0, 8, 15}, [3]uint64{0x1009, 0x805, 0x871}},
	}
	for _, tcase := range tests {
		t.Run(tcase.array, func(t *testing.T) {
			t.Parallel()

			vals := tcase.get(tcase.set.Tables())
			if len(vals) != tcase.n {
				t.Fatalf("%d elements, want %d", len(vals), tcase.n)
			}

			for i, idx := range tcase.at {
				if vals[idx] != tcase.want[i] {
					t.Errorf("element %d = %#x, want %#x", idx, vals[idx], tcase.want[i])
				}
			}
		})
	}
}

// TestDigests compares every decoded array with the SHA-256 that _asm/tables
// wrote next to the blobs. The digests come from the same generator run as the
// blobs, so this catches a decoder that reads a blob differently from the way the
// generator wrote it, and a blob or digest that changed on its own. It does not
// check the blobs against tables.c; TestTableSpots does that for a sample.
func TestDigests(t *testing.T) {
	t.Parallel()

	digests := digestLines(t)

	// The file also lists g_gfni, which no tier decodes yet. Each set has 10
	// lines, w_crt_gfni and w_crt_m4r among them, and qs has 4.
	if want := len(tableSets)*10 + 4; len(digests) != want {
		t.Errorf("tables.sha256 has %d lines, want %d", len(digests), want)
	}

	for name, set := range tableSets {
		tables := set.Tables()
		arrays := []struct {
			array string
			got   string
		}{
			{"f", sum64(tables.F)},
			{"g", sum64(tables.G)},
			{"w_tree", sum64(tables.WTree)},
			{"w_gate", sum64(tables.WGate)},
			{"w_crt", sum64(tables.WCRT)},
			{"m_tree", sum64(tables.MTree)},
			{"moduli", sum16(tables.TreeModuli)},
			{"w_crt_gfni", sum64(tables.WCRTGFNI())},
			{"w_crt_m4r", sum16(tables.WCRTM4R())},
		}

		for _, array := range arrays {
			key := name + "/" + array.array

			t.Run(key, func(t *testing.T) {
				t.Parallel()

				if want, ok := digests[key]; !ok || array.got != want {
					t.Errorf("digest = %s, want %s (listed: %v)", array.got, want, ok)
				}
			})
		}
	}
}

// TestWCRTM4R checks the derived offsets against the lengths and the first
// elements that tables.c gives for each set, and against the definition: the
// offset of group g of row r is where the entry for the row's nibble sits in a
// table of 16 entries of 32 bytes per group. TestDigests compares the whole
// array with the digest of tables.c.
func TestWCRTM4R(t *testing.T) {
	t.Parallel()

	// The array sizes are those of the t<set>_w_crt_m4r declarations of
	// tables.c, and the first three elements are read off the C source.
	spots := map[string]struct {
		size  int
		first [3]uint16
	}{
		"128s":    {3751, [3]uint16{0x01e0, 0x0340, 0x0480}},
		"128f":    {3600, [3]uint16{0x0100, 0x0200, 0x0400}},
		"192s":    {8100, [3]uint16{0x00a0, 0x02c0, 0x0420}},
		"192f":    {8464, [3]uint16{0x01a0, 0x0240, 0x0420}},
		"256s":    {15750, [3]uint16{0x01c0, 0x0280, 0x04c0}},
		"256f":    {15376, [3]uint16{0x00c0, 0x02e0, 0x0560}},
		"em-192s": {8464, [3]uint16{0x0160, 0x0300, 0x0420}},
		"em-192f": {8464, [3]uint16{0x00a0, 0x0200, 0x0420}},
	}

	for name, set := range tableSets {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			want, ok := spots[name]
			if !ok {
				t.Fatalf("no expectations for table set %s", name)
			}

			tables := set.Tables()
			got := tables.WCRTM4R()

			if len(got) != want.size {
				t.Fatalf("%d offsets, want %d", len(got), want.size)
			}

			if [3]uint16(got[:3]) != want.first {
				t.Errorf("first offsets = %#x, want %#x", got[:3], want.first)
			}

			if i := firstOffsetMismatch(tables, set.DeltaBits, got); i >= 0 {
				t.Fatalf("offset %d = %d", i, got[i])
			}

			if &tables.WCRTM4R()[0] != &got[0] {
				t.Error("WCRTM4R() returned a different slice the second time")
			}
		})
	}
}

// firstOffsetMismatch returns the index of the first of the offsets that is not
// the definition of w_crt_m4r for a matrix of delta rows and columns, or -1. The
// offset of group g of row r is 32*(16*g+nibble), where nibble is the 4 bits of
// the row that start at column 4*g, and bits beyond delta are zero.
func firstOffsetMismatch(tables *Tables, delta int, offsets []uint16) int {
	groups := (delta + 3) / 4

	for row := range delta {
		for group := range groups {
			var nibble int

			for bit := range 4 {
				if col := 4*group + bit; col < delta {
					nibble |= int(tables.WCRT[row*words(delta)+col/64]>>(col%64)&1) << bit
				}
			}

			if idx := row*groups + group; offsets[idx] != uint16(32*(16*group+nibble)) {
				return idx
			}
		}
	}

	return -1
}

// TestWCRTGFNI checks the derived blocks against the definition, bit by bit:
// bit col of byte 7-row of block o*ng+g is bit 8*g+col of row 8*o+row of
// w_crt, and bits of w_crt beyond delta are zero. TestDigests compares the
// whole array with the digest of tables.c.
func TestWCRTGFNI(t *testing.T) {
	t.Parallel()

	for name, set := range tableSets {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			tables := set.Tables()
			got := tables.WCRTGFNI()
			inBytes := (set.DeltaBits + 7) / 8

			if want := set.Lambda / 8 * inBytes; len(got) != want {
				t.Fatalf("%d blocks, want %d", len(got), want)
			}

			for idx, block := range got {
				for row := range 8 {
					for col := range 8 {
						want := wcrtBit(tables, set.DeltaBits, 8*(idx/inBytes)+row, 8*(idx%inBytes)+col)

						if bit := block >> (8*(7-row) + col) & 1; bit != want {
							t.Fatalf("block %d, row %d, column %d = %d, want %d", idx, row, col, bit, want)
						}
					}
				}
			}

			if &tables.WCRTGFNI()[0] != &got[0] {
				t.Error("WCRTGFNI() returned a different slice the second time")
			}
		})
	}
}

// wcrtBit returns bit col of the given row of w_crt, which has delta columns,
// or 0 for a column past delta.
func wcrtBit(tables *Tables, delta, row, col int) uint64 {
	if col >= delta {
		return 0
	}

	return tables.WCRT[row*words(delta)+col/64] >> (col % 64) & 1
}

// flatConsts, flatConjugates and flatPairBits list the elements of the QS
// arrays in C order.
func flatConsts(qsc *QS) []uint64 {
	var out []uint64

	for i := range qsc.Const {
		for _, row := range qsc.Const[i] {
			out = append(out, row[:]...)
		}
	}

	return out
}

func flatConjugates(qsc *QS) []uint64 {
	var out []uint64

	for i := range qsc.Conjugates {
		for j := range qsc.Conjugates[i] {
			for _, row := range qsc.Conjugates[i][j] {
				out = append(out, row[:]...)
			}
		}
	}

	return out
}

func flatPairBits(qsc *QS) []uint64 {
	var out []uint64

	for i := range qsc.PairBits {
		for j := range qsc.PairBits[i] {
			for _, row := range qsc.PairBits[i][j] {
				out = append(out, row[:]...)
			}
		}
	}

	return out
}

func TestDigestsQS(t *testing.T) {
	t.Parallel()

	digests := digestLines(t)
	qsc := QSConstants()
	towerSum := sha256.Sum256(qsc.TowerRows[:])

	arrays := []struct{ name, got string }{
		{"qs/tower_rows", hex.EncodeToString(towerSum[:])},
		{"qs/const", sum64(flatConsts(qsc))},
		{"qs/conjugates", sum64(flatConjugates(qsc))},
		{"qs/pair_bits", sum64(flatPairBits(qsc))},
	}
	for _, array := range arrays {
		t.Run(array.name, func(t *testing.T) {
			t.Parallel()

			if want, ok := digests[array.name]; !ok || array.got != want {
				t.Errorf("digest = %s, want %s (listed: %v)", array.got, want, ok)
			}
		})
	}
}

// TestQSSpot checks values of qs_constants.h that can be read off the source.
func TestQSSpot(t *testing.T) {
	t.Parallel()

	qsc := QSConstants()

	if want := [8]uint8{0xdf, 0x3a, 0x4c, 0x1a, 0x70, 0x0c, 0xde, 0xa0}; qsc.TowerRows != want {
		t.Errorf("TowerRows = %x, want %x", qsc.TowerRows, want)
	}

	// qs_const[0][QS_OMEGA], and the QS_SQRTZ row of lambda 256.
	if got, want := qsc.Const[0][0][0], uint64(0x676aac9fa4b20b08); got != want {
		t.Errorf("Const[0][0][0] = %#x, want %#x", got, want)
	}

	if got := qsc.Const[2][16]; got != [4]uint64{0x313, 0x4000000000000000, 0, 0xc000000000000000} {
		t.Errorf("Const[2][16] = %#x", got)
	}

	if qsc != QSConstants() {
		t.Error("QSConstants() returned a different value the second time")
	}
}
