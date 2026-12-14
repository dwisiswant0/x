package faesttest

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
