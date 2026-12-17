package faesttest

import (
	"bytes"
	"crypto/sha256"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"unsafe"
)

const moduleRoot = "../.."

func TestLoad(t *testing.T) {
	t.Parallel()

	vectors := Load(t, moduleRoot)

	if vectors.Libfaest != Libfaest {
		t.Errorf("Libfaest = %q, want %q", vectors.Libfaest, Libfaest)
	}

	counts := []struct {
		name string
		got  int
		want int
	}{
		{"signature_vectors", len(vectors.SignatureVectors), 12},
		{"keygen", len(vectors.Keygen), 24},
		{"prg", len(vectors.PRG), 55},
		{"leaf_hash", len(vectors.LeafHash), 6},
		{"field_mul", len(vectors.FieldMul), 12},
		{"rijndael", len(vectors.Rijndael), 16},
	}
	for _, count := range counts {
		t.Run(count.name, func(t *testing.T) {
			t.Parallel()

			if count.got != count.want {
				t.Errorf("%d entries, want %d", count.got, count.want)
			}
		})
	}

	first := vectors.SignatureVectors[0]
	if first.Name != "FAEST-128s" || len(first.A) != 7 || len(first.SK) != 32 || len(first.PK) != 32 {
		t.Errorf("first signature vector = %q, %d a values, sk %d B, pk %d B",
			first.Name, len(first.A), len(first.SK), len(first.PK))
	}
}

func addUnknownField(b []byte) []byte {
	return bytes.Replace(b, []byte(`"libfaest"`), []byte(`"bogus":1,"libfaest"`), 1)
}

func changePin(b []byte) []byte {
	return bytes.Replace(b, []byte(Libfaest), []byte(strings.Repeat("0", len(Libfaest))), 1)
}

func appendDocument(b []byte) []byte {
	return append(bytes.Clone(b), []byte("{}")...)
}

func breakHex(b []byte) []byte {
	return bytes.Replace(b, []byte(`"sk":"`), []byte(`"sk":"zz`), 1)
}

// TestLoadRejects feeds the decoder a copy of the golden file that has been
// changed in one way, the same way Load reads the real one.
func TestLoadRejects(t *testing.T) {
	t.Parallel()

	golden, err := os.ReadFile(filepath.Join(moduleRoot, vectorsPath))
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		mutate  func([]byte) []byte
		wantErr string
	}{
		{"unknown field", addUnknownField, `unknown field "bogus"`},
		{"other commit", changePin, "another libfaest commit"},
		{"trailing data", appendDocument, "after the JSON document"},
		{"bad hex", breakHex, "invalid byte"},
	}
	for _, tcase := range tests {
		t.Run(tcase.name, func(t *testing.T) {
			t.Parallel()

			mutated := tcase.mutate(golden)
			if bytes.Equal(mutated, golden) {
				t.Fatal("mutation changed nothing")
			}

			path := filepath.Join(t.TempDir(), "vectors.json")

			err := os.WriteFile(path, mutated, 0o600)
			if err != nil {
				t.Fatal(err)
			}

			_, err = load(path)
			if err == nil {
				t.Fatal("load succeeded, want an error")
			}

			if !strings.Contains(err.Error(), tcase.wantErr) {
				t.Errorf("error = %q, want it to contain %q", err, tcase.wantErr)
			}
		})
	}
}

func signatureVector(tb testing.TB, vectors *Vectors, name string) SignatureVector {
	tb.Helper()

	idx := slices.IndexFunc(vectors.SignatureVectors, func(v SignatureVector) bool {
		return v.Name == name
	})
	if idx < 0 {
		tb.Fatalf("no signature vector named %s", name)
	}

	return vectors.SignatureVectors[idx]
}

// bit is get_bit of libfaest (bits.h:28): bit i of a string is bit i%8 of byte i/8.
func bit(b []byte, i int) bool {
	return b[i/8]>>(i%8)&1 == 1
}

// deltaBits is lambda - w_grind of both recorded sets. Only that many bits of
// a row of v or q can be set.
const deltaBits = 120

// plusIf returns row, or row ^ delta if add is set.
func plusIf(row, delta []byte, add bool) []byte {
	out := bytes.Clone(row)
	if add {
		for i := range out {
			out[i] ^= delta[i]
		}
	}

	return out
}

// checkVOLE checks the relations that testdata/ctrace/README.md states between
// the buffers. A port with a wrong row order or bit order can't satisfy them.
func checkVOLE(t *testing.T, set FullSet, delta Hex) {
	t.Helper()

	rowLen := len(delta)

	for idx := range 8 * len(set.U) {
		vrow := set.V[idx*rowLen : (idx+1)*rowLen]
		qrow := set.Verify.Q[idx*rowLen : (idx+1)*rowLen]
		qdrow := set.Verify.QAfterD[idx*rowLen : (idx+1)*rowLen]

		for k := deltaBits; k < 8*rowLen; k++ {
			if bit(vrow, k) || bit(qrow, k) || bit(qdrow, k) {
				t.Fatalf("row %d: bit %d is set, but only the first %d bits can be", idx, k, deltaBits)
			}
		}

		// q is v plus delta where u is set. verify adds delta where d is set,
		// so q_after_d is v plus delta where the witness is set.
		if want := plusIf(vrow, delta, bit(set.U, idx)); !bytes.Equal(qrow, want) {
			t.Fatalf("row %d: q = %x, want v ^ u*delta = %x", idx, qrow, want)
		}

		if want := plusIf(vrow, delta, bit(set.Witness, idx)); !bytes.Equal(qdrow, want) {
			t.Fatalf("row %d: q_after_d = %x, want v ^ witness*delta = %x", idx, qdrow, want)
		}
	}
}

// TestFullLayout checks libfaest-full.json against the layouts that
// testdata/ctrace/README.md states. The hash checks of TestLoadFull don't see
// a layout; these relations between the buffers do.
func TestFullLayout(t *testing.T) {
	t.Parallel()

	full := LoadFull(t, moduleRoot)
	vectors := Load(t, moduleRoot)

	for _, set := range full.Sets {
		t.Run(set.Name, func(t *testing.T) {
			t.Parallel()

			delta := signatureVector(t, vectors, set.Name).Verify.Delta
			ell := 8 * len(set.U)

			sizes := []struct {
				name      string
				got, want int
			}{
				{"witness", len(set.Witness), len(set.U)},
				{"d", len(set.D), len(set.U)},
				{"v", len(set.V), ell * len(delta)},
				{"q", len(set.Verify.Q), ell * len(delta)},
				{"q_after_d", len(set.Verify.QAfterD), ell * len(delta)},
			}
			for _, size := range sizes {
				if size.got != size.want {
					t.Fatalf("%s: %d bytes, want %d", size.name, size.got, size.want)
				}
			}

			// c is the first field of the signature (off_c = 0).
			if !bytes.HasPrefix(set.Signature, set.C) {
				t.Error("the signature doesn't start with c")
			}

			// d = witness ^ u, byte for byte (sign.c:239-241).
			for idx := range set.D {
				if want := set.Witness[idx] ^ set.U[idx]; set.D[idx] != want {
					t.Fatalf("d[%d] = %#02x, want witness ^ u = %#02x", idx, set.D[idx], want)
				}
			}

			checkVOLE(t, set, delta)
		})
	}
}

// TestLoadFull checks that every value of libfaest-full.json hashes to the
// digest that libfaest-vectors.json lists for it, so the two files can't drift
// apart.
func TestLoadFull(t *testing.T) {
	t.Parallel()

	full := LoadFull(t, moduleRoot)
	vectors := Load(t, moduleRoot)

	if full.Libfaest != Libfaest {
		t.Errorf("Libfaest = %q, want %q", full.Libfaest, Libfaest)
	}

	if len(full.Sets) != 2 {
		t.Fatalf("%d sets, want 2", len(full.Sets))
	}

	for _, set := range full.Sets {
		t.Run(set.Name, func(t *testing.T) {
			t.Parallel()

			vec := signatureVector(t, vectors, set.Name)

			checks := []struct {
				name string
				got  Hex
				want Hex
			}{
				{"c", set.C, vec.CSHA256},
				{"u", set.U, vec.USHA256},
				{"v", set.V, vec.VSHA256},
				{"witness", set.Witness, vec.WitnessSHA256},
				{"d", set.D, vec.DSHA256},
				{"decom", set.Decom, vec.DecomSHA256},
				{"signature", set.Signature, vec.SignatureSHA256},
				{"verify.q", set.Verify.Q, vec.Verify.QSHA256},
				{"verify.q_after_d", set.Verify.QAfterD, vec.Verify.QAfterDSHA256},
			}

			for _, check := range checks {
				if sum := sha256.Sum256(check.got); !bytes.Equal(sum[:], check.want) {
					t.Errorf("%s: SHA-256 of %d bytes = %x, want %x", check.name, len(check.got), sum, check.want)
				}
			}
		})
	}
}

// TestLoadFullRejects feeds the decoder a copy of libfaest-full.json that has
// been changed in one way, as TestLoadRejects does for the main file.
func TestLoadFullRejects(t *testing.T) {
	t.Parallel()

	golden, err := os.ReadFile(filepath.Join(moduleRoot, fullPath))
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		mutate  func([]byte) []byte
		wantErr string
	}{
		{"unknown field", addUnknownField, `unknown field "bogus"`},
		{"other commit", changePin, "another libfaest commit"},
		{"trailing data", appendDocument, "after the JSON document"},
		{"bad hex", func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"c":"`), []byte(`"c":"zz`), 1)
		}, "invalid byte"},
	}
	for _, tcase := range tests {
		t.Run(tcase.name, func(t *testing.T) {
			t.Parallel()

			mutated := tcase.mutate(golden)
			if bytes.Equal(mutated, golden) {
				t.Fatal("mutation changed nothing")
			}

			path := filepath.Join(t.TempDir(), "full.json")

			err := os.WriteFile(path, mutated, 0o600)
			if err != nil {
				t.Fatal(err)
			}

			_, err = loadFull(path)
			if err == nil {
				t.Fatal("loadFull succeeded, want an error")
			}

			if !strings.Contains(err.Error(), tcase.wantErr) {
				t.Errorf("error = %q, want it to contain %q", err, tcase.wantErr)
			}
		})
	}
}

func TestLoadMissingFile(t *testing.T) {
	t.Parallel()

	_, err := load(filepath.Join(t.TempDir(), "absent.json"))
	if err == nil {
		t.Fatal("load succeeded, want an error")
	}
}

func TestQuick(t *testing.T) {
	t.Parallel()

	if want := testing.Short() || Race; Quick() != want {
		t.Errorf("Quick() = %v, want %v", Quick(), want)
	}
}

// sink keeps the compiler from dropping a read whose result nobody uses.
//
//nolint:gochecknoglobals // test state
var sink atomic.Uint32

// at returns a pointer to the byte at offset off of b, which may be past its
// end or before its start.
func at(buf []byte, off int) *byte {
	return (*byte)(unsafe.Add(unsafe.Pointer(unsafe.SliceData(buf)), off)) //nolint:gosec // the point of the test
}

// overRead reads the byte after b.
func overRead(buf []byte) byte {
	val := *at(buf, len(buf))
	sink.Store(uint32(val))

	return val
}

func TestGuarded(t *testing.T) {
	t.Parallel()

	page := os.Getpagesize()

	for _, size := range []int{0, 1, 7, 64, page - 1, page, page + 1, 3*page + 5} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			t.Parallel()

			buf := Guarded(t, size)

			if len(buf) != size || cap(buf) != size {
				t.Fatalf("len %d, cap %d, want %d", len(buf), cap(buf), size)
			}

			if !slices.Equal(buf, make([]byte, size)) {
				t.Fatal("the bytes are not zero")
			}

			// Every byte is writable.
			for i := range buf {
				buf[i] = byte(i)
			}

			checkFault(t, buf)
		})
	}
}

// checkFault checks that a read of the byte after buf faults, at that address,
// where the system has a guard page. Elsewhere buf is a plain allocation, and the
// byte after it may be readable or not: on Windows the runtime decommits the
// pages it returns to the OS, so a read of one faults.
func checkFault(t *testing.T, buf []byte) {
	t.Helper()

	if !HasGuardPage {
		return
	}

	addr, faulted := Faulted(func() { overRead(buf) })
	if !faulted {
		t.Fatal("an over-read didn't fault")
	}

	want := uintptr(unsafe.Pointer(at(buf, len(buf)))) //nolint:gosec // the point of the test
	if addr != want {
		t.Errorf("fault at %#x, want the byte after the slice, %#x", addr, want)
	}
}

func TestFaultedPropagates(t *testing.T) {
	t.Parallel()

	defer func() {
		if recover() != "boom" {
			t.Error("Faulted swallowed a panic that is not a fault")
		}
	}()

	Faulted(func() { panic("boom") })
}

func TestCanaried(t *testing.T) {
	t.Parallel()

	const size = 10

	for name, tamper := range map[string]struct {
		fn        func(out []byte)
		wantError bool
	}{
		"intact":        {func([]byte) {}, false},
		"in the output": {func(out []byte) { out[len(out)-1] = 0xff }, false},
		"before":        {func(out []byte) { *at(out, -1) ^= 1 }, true},
		"before, first": {func(out []byte) { *at(out, -canaryLen) = 0 }, true},
		"after":         {func(out []byte) { *at(out, len(out)) ^= 1 }, true},
		"after, last":   {func(out []byte) { *at(out, len(out)+canaryLen-1) = 0 }, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			out, check := Canaried(size)

			if len(out) != size || cap(out) != size {
				t.Fatalf("len %d, cap %d, want %d", len(out), cap(out), size)
			}

			err := check()
			if err != nil {
				t.Fatalf("a fresh canary reports %v", err)
			}

			tamper.fn(out)

			err = check()
			if (err != nil) != tamper.wantError {
				t.Errorf("check() = %v, want an error: %v", err, tamper.wantError)
			}
		})
	}
}
