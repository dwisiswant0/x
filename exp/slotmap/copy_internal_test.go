package slotmap

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// copyingSource copies a Map by assignment and by passing it by value.
const copyingSource = `package probe

import "go.dw1.io/x/exp/slotmap"

func Assign(m *slotmap.Map[int]) int {
	c := *m
	return c.Len()
}

func ByValue(m slotmap.Map[int]) int {
	return m.Len()
}
`

func TestVetReportsCopies(t *testing.T) {
	t.Parallel()

	// go test puts its own go command first on PATH.
	goCommand, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go command on PATH")
	}

	moduleDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}

	// The probe module reaches this package through a replace directive, so
	// go vet needs no network. It has no go directive: with -mod=mod, the go
	// command adds this module's.
	probeDir := t.TempDir()
	goMod := "module probe\n\n" +
		"require go.dw1.io/x/exp/slotmap v0.0.0\n\n" +
		fmt.Sprintf("replace go.dw1.io/x/exp/slotmap => %q\n", moduleDir)
	writeFile(t, filepath.Join(probeDir, "go.mod"), goMod)
	writeFile(t, filepath.Join(probeDir, "probe.go"), copyingSource)

	vet := exec.CommandContext(t.Context(), goCommand, "vet", ".") //nolint:gosec // the go command that go test runs under
	vet.Dir = probeDir

	vet.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod", "GOPROXY=off")

	output, err := vet.CombinedOutput()
	if err == nil {
		t.Fatalf("go vet accepted code that copies a Map:\n%s", output)
	}

	for _, want := range []string{"assignment copies lock value", "passes lock by value"} {
		if !strings.Contains(string(output), want) {
			t.Errorf("go vet output doesn't contain %q:\n%s", want, output)
		}
	}
}

// The noCopy guard must not give Map the Lock and Unlock methods that go vet
// looks for, as embedding it would.
func TestNoCopyAddsNoMethods(t *testing.T) {
	t.Parallel()

	mapType := reflect.TypeFor[*Map[int]]()
	for _, name := range []string{"Lock", "Unlock"} {
		if _, ok := mapType.MethodByName(name); ok {
			t.Errorf("*Map has method %s", name)
		}
	}
}

func writeFile(t *testing.T, name, content string) {
	t.Helper()

	err := os.WriteFile(name, []byte(content), 0o600)
	if err != nil {
		t.Fatal(err)
	}
}
