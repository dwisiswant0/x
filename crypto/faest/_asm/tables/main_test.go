package main

import (
	"fmt"
	"strings"
	"testing"
)

const firstArray = "t128s_f"

// tablesC returns a tables.c text with every array of every set, each with two
// elements. It replaces the array called target, if any, with what mutate
// returns for it. An empty name drops the array.
func tablesC(target string, mutate func(name, body string) (string, string)) string {
	var text strings.Builder

	for _, set := range sets {
		for _, spec := range arrays {
			name := "t" + set.prefix + "_" + spec.name
			body := "0x01, 0x02"

			if name == target {
				name, body = mutate(name, body)
			}

			if name == "" {
				continue
			}

			fmt.Fprintf(&text, "static const uint%d_t %s[2] = {\n    %s,\n};\n", 8*spec.width, name, body)
		}
	}

	return text.String()
}

func TestParseTables(t *testing.T) {
	t.Parallel()

	got, err := parseTables(tablesC("", nil))
	if err != nil {
		t.Fatal(err)
	}

	if want := len(sets) * len(arrays); len(got) != want {
		t.Fatalf("%d arrays, want %d", len(got), want)
	}

	if arr := got["em-192f/moduli"]; arr.width != 2 || len(arr.vals) != 2 || arr.vals[1] != 2 {
		t.Errorf("em-192f/moduli = %+v", arr)
	}
}

// body returns a mutation that keeps the name and replaces the elements.
func body(elems string) func(string, string) (string, string) {
	return func(name, _ string) (string, string) { return name, elems }
}

// rename returns a mutation that keeps the elements and replaces the name.
func rename(name string) func(string, string) (string, string) {
	return func(_, elems string) (string, string) { return name, elems }
}

func TestParseTablesRejects(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		target  string
		mutate  func(name, body string) (string, string)
		wantErr string
	}{
		{"fewer elements than declared", firstArray, body("0x01"), "only 1 of 2 elements"},
		{"more elements than declared", firstArray, body("0x01, 0x02, 0x03"), "more than 2 elements"},
		{"unknown array", firstArray, rename("t128s_h"), "unknown array"},
		{"unknown set", firstArray, rename("t512s_f"), "unknown table set"},
		{"missing array", "t256f_w_gate", rename(""), "missing array 256f/w_gate"},
		{"not a number", firstArray, body("0x01, FOO"), "not a number"},
		{"value too wide", "t128s_moduli", body("0x01, 0x10000"), "value out of range"},
	}
	for _, tcase := range tests {
		t.Run(tcase.name, func(t *testing.T) {
			t.Parallel()

			_, err := parseTables(tablesC(tcase.target, tcase.mutate))
			if err == nil {
				t.Fatal("parseTables succeeded, want an error")
			}

			if !strings.Contains(err.Error(), tcase.wantErr) {
				t.Errorf("error = %q, want it to contain %q", err, tcase.wantErr)
			}
		})
	}
}

func TestParseQS(t *testing.T) {
	t.Parallel()

	const good = `
/* a comment */
static const uint8_t qs_tower_rows[2] = { 0x01, 0x02 };
static const uint64_t qs_const[2][2] = {
    { 0x01ULL, 0x02ULL },
    { 0x03ULL, 0x04ULL },
};
#define QS_OMEGA 0
`

	// The real arrays have other dimensions, so the dimension check fires.
	_, err := parseQS(good)
	if err == nil || !strings.Contains(err.Error(), "dimensions") {
		t.Errorf("error = %v, want a dimension error", err)
	}

	_, err = parseQS(strings.Replace(good, "qs_tower_rows", "qs_other", 1))
	if err == nil || !strings.Contains(err.Error(), "unknown array") {
		t.Errorf("error = %v, want an unknown array error", err)
	}
}
