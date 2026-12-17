// Package faesttest loads the libfaest golden vectors for tests. Only _test.go
// files import it.
//
// The vectors come from running libfaest at the pinned commit, as
// testdata/ctrace/README.md describes.
package faesttest

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
)

var (
	errTrailing = errors.New("unexpected data after the JSON document")
	errPin      = errors.New("vectors are from another libfaest commit")
)

// Libfaest is the upstream commit the vectors and the port come from.
const Libfaest = "2bb864ca7e60be832a1958c8c52a2c227cd4cd22"

// vectorsPath and fullPath are where the golden files live, relative to the
// module root.
const (
	vectorsPath = "testdata/ctrace/libfaest-vectors.json"
	fullPath    = "testdata/ctrace/libfaest-full.json"
)

// Hex is a byte slice that decodes from a JSON hex string.
type Hex []byte

// UnmarshalText decodes a hex string.
func (h *Hex) UnmarshalText(text []byte) error {
	b, err := hex.DecodeString(string(text))
	if err != nil {
		return fmt.Errorf("hex: %w", err)
	}

	*h = b

	return nil
}

// Vectors is the content of libfaest-vectors.json.
//
//nolint:tagliatelle // the keys are those of libfaest-vectors.json
type Vectors struct {
	Libfaest         string            `json:"libfaest"`
	SignatureVectors []SignatureVector `json:"signature_vectors"`
	Keygen           []Keygen          `json:"keygen"`
	PRG              []PRG             `json:"prg"`
	LeafHash         []LeafHash        `json:"leaf_hash"`
	FieldMul         []FieldMul        `json:"field_mul"`
	Rijndael         []Rijndael        `json:"rijndael"`
}

// Keygen is one faest_generic_keypair run.
type Keygen struct {
	Name string `json:"name"`
	Seed Hex    `json:"seed"`
	SK   Hex    `json:"sk"`
	PK   Hex    `json:"pk"`
}

// PRG is one prg_many run.
type PRG struct {
	Lambda int    `json:"lambda"`
	Key    Hex    `json:"key"`
	IV     Hex    `json:"iv"`
	Tweak  uint32 `json:"tweak"`
	Len    int    `json:"len"`
	Out    Hex    `json:"out"`
}

// LeafHash is one leaf hash run.
type LeafHash struct {
	Lambda int `json:"lambda"`
	UHash  Hex `json:"uhash"`
	X      Hex `json:"x"`
	Out    Hex `json:"out"`
}

// FieldMul is one field multiplication run.
type FieldMul struct {
	Lambda int `json:"lambda"`
	A      Hex `json:"a"`
	B      Hex `json:"b"`
	Out    Hex `json:"out"`
}

// Rijndael is one key expansion plus block encryption run.
type Rijndael struct {
	NK      int  `json:"nk"`
	NB      int  `json:"nb"`
	Vartime bool `json:"vartime"`
	Key     Hex  `json:"key"`
	In      Hex  `json:"in"`
	Out     Hex  `json:"out"`
}

// SignatureVector holds every intermediate of one signing run. Key names follow
// testdata/ctrace/README.md. Values it lists as SHA-256 digests carry the
// SHA256 suffix.
//
//nolint:tagliatelle // the keys are those of libfaest-vectors.json
type SignatureVector struct {
	Name          string `json:"name"`
	SK            Hex    `json:"sk"`
	PK            Hex    `json:"pk"`
	Msg           Hex    `json:"msg"`
	Rho           Hex    `json:"rho"`
	Mu            Hex    `json:"mu"`
	Root          Hex    `json:"root"`
	IVPre         Hex    `json:"iv_pre"`
	IV            Hex    `json:"iv"`
	HCom          Hex    `json:"hcom"`
	CSHA256       Hex    `json:"c_sha256"`
	CMult         Hex    `json:"c_mult"`
	Chall1        Hex    `json:"chall_1"`
	USHA256       Hex    `json:"u_sha256"`
	VSHA256       Hex    `json:"v_sha256"`
	UBar          Hex    `json:"u_bar"`
	VBar          Hex    `json:"v_bar"`
	WitnessSHA256 Hex    `json:"witness_sha256"`
	UTilde        Hex    `json:"u_tilde"`
	VTilde        Hex    `json:"v_tilde"`
	DSHA256       Hex    `json:"d_sha256"`
	Chall2        Hex    `json:"chall_2"`
	A             []Hex  `json:"a"` // 7 entries
	Chall3        Hex    `json:"chall_3"`
	Ctr           uint32 `json:"ctr"`

	DecomSHA256     Hex    `json:"decom_sha256"`
	SignatureSHA256 Hex    `json:"signature_sha256"`
	Verify          Verify `json:"verify"`
}

// Verify holds the intermediates of verifying a SignatureVector.
//
//nolint:tagliatelle // the keys are those of libfaest-vectors.json
type Verify struct {
	Delta         Hex `json:"delta"`
	QSHA256       Hex `json:"q_sha256"`
	QTilde        Hex `json:"q_tilde"`
	DTilde        Hex `json:"d_tilde"`
	A0            Hex `json:"a0"`
	QAfterDSHA256 Hex `json:"q_after_d_sha256"`
	QBar          Hex `json:"q_bar"`
}

// Full is the content of libfaest-full.json: the intermediates that
// libfaest-vectors.json lists as SHA-256 digests, in full, for two parameter
// sets. testdata/ctrace/README.md gives the layout of each buffer.
type Full struct {
	Libfaest string    `json:"libfaest"`
	Sets     []FullSet `json:"sets"`
}

// FullSet holds the full intermediates of one signature vector. Each value
// hashes to the digest of the same name in the SignatureVector of the same Name.
type FullSet struct {
	Name      string     `json:"name"`
	C         Hex        `json:"c"`
	U         Hex        `json:"u"`
	V         Hex        `json:"v"`
	Witness   Hex        `json:"witness"`
	D         Hex        `json:"d"`
	Decom     Hex        `json:"decom"`
	Signature Hex        `json:"signature"`
	Verify    FullVerify `json:"verify"`
}

// FullVerify holds the verifier's q before and after it applies d.
//
//nolint:tagliatelle // the keys are those of libfaest-full.json
type FullVerify struct {
	Q       Hex `json:"q"`
	QAfterD Hex `json:"q_after_d"`
}

// Load reads the golden vectors from moduleRoot/testdata/ctrace and calls
// tb.Fatal if the file is missing or malformed, or if it comes from another
// libfaest commit. From a test in internal/<pkg>, moduleRoot is "../..".
func Load(tb testing.TB, moduleRoot string) *Vectors {
	tb.Helper()

	vectors, err := load(filepath.Join(moduleRoot, filepath.FromSlash(vectorsPath)))
	if err != nil {
		tb.Fatal(err)
	}

	return vectors
}

// LoadFull reads libfaest-full.json from moduleRoot/testdata/ctrace, with the
// same checks as Load.
func LoadFull(tb testing.TB, moduleRoot string) *Full {
	tb.Helper()

	full, err := loadFull(filepath.Join(moduleRoot, filepath.FromSlash(fullPath)))
	if err != nil {
		tb.Fatal(err)
	}

	return full
}

func load(path string) (*Vectors, error) {
	return read(path, func(v *Vectors) string { return v.Libfaest })
}

func loadFull(path string) (*Full, error) {
	return read(path, func(f *Full) string { return f.Libfaest })
}

// read decodes the file at path. It rejects unknown fields so that a key added
// to the file doesn't go unchecked, and it rejects a pin mismatch so that
// vectors from another commit don't pass as these.
func read[T any](path string, pin func(*T) string) (*T, error) {
	data, err := os.ReadFile(path) //nolint:gosec // tests name their own golden file
	if err != nil {
		return nil, fmt.Errorf("faesttest: %w", err)
	}

	doc, err := decode[T](bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("faesttest: %s: %w", path, err)
	}

	if got := pin(doc); got != Libfaest {
		return nil, fmt.Errorf("faesttest: %s: %w: got %q, want %q", path, errPin, got, Libfaest)
	}

	return doc, nil
}

func decode[T any](r io.Reader) (*T, error) {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()

	var doc T

	err := dec.Decode(&doc)
	if err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}

	// Anything after the first JSON value means the file isn't one document.
	_, err = dec.Token()
	if !errors.Is(err, io.EOF) {
		return nil, errTrailing
	}

	return &doc, nil
}

// Quick reports whether a test should skip its expensive cases: under -short
// or the race detector.
func Quick() bool {
	return testing.Short() || Race
}
