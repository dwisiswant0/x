package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.dw1.io/x/crypto/faest/internal/faesttest" //nolint:depguard // depguard has no allowlist without a config
)

// recorder collects the values a tracer sees, in the order it sees them.
type recorder struct {
	order []string
	vals  map[string][][]byte
}

func newRecorder() *recorder {
	return &recorder{order: nil, vals: map[string][][]byte{}}
}

func (r *recorder) trace(name string, b []byte) {
	if _, ok := r.vals[name]; !ok {
		r.order = append(r.order, name)
	}

	r.vals[name] = append(r.vals[name], bytes.Clone(b))
}

// check compares every traced stage with want, which maps a stage to its
// expected values. A stage whose name ends in _sha256 is a digest of what the
// tracer saw. The subtests are in the order of the stages, so the first
// failure is the first diverging stage.
//
//nolint:varnamelen // test code uses short names and literals
func (r *recorder) check(t *testing.T, want map[string][][]byte) {
	t.Helper()

	for _, name := range r.order {
		exp, ok := want[name]
		if !ok {
			continue
		}

		t.Run(name, func(t *testing.T) {
			got := r.vals[name]
			if len(got) != len(exp) {
				t.Fatalf("traced %d values, want %d", len(got), len(exp))
			}

			for i := range got {
				val := got[i]
				if strings.HasSuffix(name, "_sha256") {
					sum := sha256.Sum256(val)
					val = sum[:]
				}

				if !bytes.Equal(val, exp[i]) {
					t.Errorf("value %d = %x, want %x", i, val, exp[i])
				}
			}
		})
	}

	for name := range want {
		if _, ok := r.vals[name]; !ok {
			t.Errorf("stage %s was not traced", name)
		}
	}
}

func one(b []byte) [][]byte {
	return [][]byte{b}
}

// signStages returns the stages of the signing run of a vector.
//
//nolint:varnamelen // test code uses short names and literals
func signStages(vec *faesttest.SignatureVector) map[string][][]byte {
	var ctr [4]byte

	binary.LittleEndian.PutUint32(ctr[:], vec.Ctr)

	a := make([][]byte, len(vec.A))
	for i := range vec.A {
		a[i] = vec.A[i]
	}

	return map[string][][]byte{
		"mu":             one(vec.Mu),
		"root":           one(vec.Root),
		"iv_pre":         one(vec.IVPre),
		"iv":             one(vec.IV),
		"hcom":           one(vec.HCom),
		"c_sha256":       one(vec.CSHA256),
		"c_mult":         one(vec.CMult),
		"chall_1":        one(vec.Chall1),
		"u_sha256":       one(vec.USHA256),
		"v_sha256":       one(vec.VSHA256),
		"u_bar":          one(vec.UBar),
		"v_bar":          one(vec.VBar),
		"witness_sha256": one(vec.WitnessSHA256),
		"u_tilde":        one(vec.UTilde),
		"v_tilde":        one(vec.VTilde),
		"d_sha256":       one(vec.DSHA256),
		"chall_2":        one(vec.Chall2),
		"a":              a,
		"chall_3":        one(vec.Chall3),
		"ctr":            one(ctr[:]),
		"decom_sha256":   one(vec.DecomSHA256),
	}
}

// verifyStages returns the stages of the verifying run of a vector.
func verifyStages(vec *faesttest.SignatureVector) map[string][][]byte {
	return map[string][][]byte{
		"hcom":             one(vec.HCom),
		"delta":            one(vec.Verify.Delta),
		"q_sha256":         one(vec.Verify.QSHA256),
		"q_bar":            one(vec.Verify.QBar),
		"chall_1":          one(vec.Chall1),
		"q_tilde":          one(vec.Verify.QTilde),
		"d_tilde":          one(vec.Verify.DTilde),
		"chall_2":          one(vec.Chall2),
		"q_after_d_sha256": one(vec.Verify.QAfterDSHA256),
		"a0":               one(vec.Verify.A0),
	}
}

// testTiers returns the tiers to test: every usable one, or only the generic
// tier when the run is quick.
func testTiers(t *testing.T) []*Tier {
	t.Helper()

	if faesttest.Quick() {
		return []*Tier{generic}
	}

	var tiers []*Tier

	for _, tier := range Tiers() {
		if tier.Usable() {
			tiers = append(tiers, tier)
		}
	}

	return tiers
}

//nolint:cyclop,funlen,gocognit,varnamelen // test code uses short names and literals
func TestTrace(t *testing.T) {
	t.Parallel()

	vectors := faesttest.Load(t, moduleRoot)

	if got := len(vectors.SignatureVectors); got != 12 {
		t.Fatalf("the golden file has %d signature vectors, want 12", got)
	}

	for _, tier := range testTiers(t) {
		for i := range vectors.SignatureVectors {
			vec := &vectors.SignatureVectors[i]

			// Under -short or the race detector, only the fast sets: the small
			// ones take much longer.
			if faesttest.Quick() && !strings.HasSuffix(vec.Name, "f") {
				continue
			}

			t.Run(tier.Name+"/"+vec.Name, func(t *testing.T) {
				t.Parallel()

				p := setByName(t, vec.Name)

				sig := make([]byte, p.SigLength)
				rec := newRecorder()
				h := NewHash(p)

				mustWrite(h, vec.PK)
				mustWrite(h, vec.Msg)
				sign(tier, p, sig, h, vec.SK, vec.PK, vec.Rho, rec.trace)

				t.Run("sign", func(t *testing.T) {
					t.Parallel()

					rec.check(t, signStages(vec))

					sum := sha256.Sum256(sig)
					if !bytes.Equal(sum[:], vec.SignatureSHA256) {
						t.Errorf("sha256(sig) = %x, want %x", sum, vec.SignatureSHA256)
					}
				})

				t.Run("verify", func(t *testing.T) {
					t.Parallel()

					vrec := newRecorder()
					h := NewHash(p)

					mustWrite(h, vec.PK)
					mustWrite(h, vec.Msg)

					if !verify(tier, p, sig, h, vec.PK, vrec.trace) {
						t.Error("Verify rejected the golden signature")
					}

					vrec.check(t, verifyStages(vec))
				})

				t.Run("tamper", func(t *testing.T) {
					t.Parallel()

					// One bit of each field of the signature, so that every field
					// is bound to the check.
					fields := []struct {
						name string
						pos  int
					}{
						{"iv_pre", p.OffIVPre},
						{"c", p.OffC},
						{"c_mult", p.OffCMult},
						{"u_tilde", p.OffUTilde},
						{"d", p.OffD + 1},
						{"a_tilde", p.OffATilde},
						{"decom", p.OffDecom},
						{"chall_3", p.OffChall3},
						{"ctr", p.OffCtr},
					}

					for _, f := range fields {
						bad := bytes.Clone(sig)
						bad[f.pos] ^= 1 << 3

						h := NewHash(p)

						mustWrite(h, vec.PK)
						mustWrite(h, vec.Msg)

						if Verify(tier, p, bad, h, vec.PK) {
							t.Errorf("Verify accepted a signature with a bit of %s flipped", f.name)
						}
					}

					h := NewHash(p)

					mustWrite(h, vec.PK)
					mustWrite(h, vec.Msg[1:])

					if Verify(tier, p, sig, h, vec.PK) {
						t.Error("Verify accepted the signature of another message")
					}
				})
			})
		}
	}
}

// TestTraceFull compares the intermediates that libfaest-vectors.json lists as
// digests with their full values, for the two sets that libfaest-full.json
// has. A mismatch of a digest says that a stage differs, this says where.
func TestTraceFull(t *testing.T) {
	t.Parallel()

	path := filepath.Join(moduleRoot, "testdata", "ctrace", "libfaest-full.json")

	_, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("testdata/ctrace/libfaest-full.json doesn't exist")
	}

	checkFull(t, moduleRoot)
}

//nolint:funlen,varnamelen // test code uses short names and literals
func checkFull(t *testing.T, root string) {
	t.Helper()

	vectors := faesttest.Load(t, root)
	full := faesttest.LoadFull(t, root)

	for _, set := range full.Sets {
		t.Run(set.Name, func(t *testing.T) {
			t.Parallel()

			var vec *faesttest.SignatureVector

			for i := range vectors.SignatureVectors {
				if vectors.SignatureVectors[i].Name == set.Name {
					vec = &vectors.SignatureVectors[i]
				}
			}

			if vec == nil {
				t.Fatalf("no signature vector %s", set.Name)
			}

			p := setByName(t, set.Name)
			sig := make([]byte, p.SigLength)
			rec := newRecorder()
			h := NewHash(p)

			mustWrite(h, vec.PK)
			mustWrite(h, vec.Msg)
			sign(generic, p, sig, h, vec.SK, vec.PK, vec.Rho, rec.trace)

			vrec := newRecorder()
			h = NewHash(p)

			mustWrite(h, vec.PK)
			mustWrite(h, vec.Msg)

			if !verify(generic, p, sig, h, vec.PK, vrec.trace) {
				t.Error("Verify rejected the signature")
			}

			// The tracer is given the value that the digest is of.
			for _, c := range []struct {
				name string
				got  []byte
				want []byte
			}{
				{"c", rec.vals["c_sha256"][0], set.C},
				{"u", rec.vals["u_sha256"][0], set.U},
				{"v", rec.vals["v_sha256"][0], set.V},
				{"witness", rec.vals["witness_sha256"][0], set.Witness},
				{"d", rec.vals["d_sha256"][0], set.D},
				{"decom", rec.vals["decom_sha256"][0], set.Decom},
				{"signature", sig, set.Signature},
				{"q", vrec.vals["q_sha256"][0], set.Verify.Q},
				{"q_after_d", vrec.vals["q_after_d_sha256"][0], set.Verify.QAfterD},
			} {
				if !bytes.Equal(c.got, c.want) {
					t.Errorf("%s differs: first difference at byte %d of %d", c.name, firstDiff(c.got, c.want), len(c.want))
				}
			}
		})
	}
}

// firstDiff returns the index of the first byte where a and b differ.
//
//nolint:varnamelen // test code uses short names and literals
func firstDiff(a, b []byte) int {
	for i := range min(len(a), len(b)) {
		if a[i] != b[i] {
			return i
		}
	}

	return min(len(a), len(b))
}
