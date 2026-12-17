package faesttest

import (
	"strings"
	"testing"
)

// poisonShape has the shape of the work value of internal/core, in little.
type poisonShape struct {
	p      *int
	stride int
	buf    []byte
	view   []byte
	trace  func()
	state  poisonState
}

type poisonState struct {
	counts [4]uint32
	open   []byte
}

func newPoisonShape() *poisonShape {
	shape := &poisonShape{
		p: new(int), stride: 7, buf: make([]byte, 64), view: nil, trace: nil,
		state: poisonState{counts: [4]uint32{}, open: nil},
	}
	shape.view = shape.buf[8:16]

	return shape
}

//nolint:varnamelen // test code uses short names and literals
func TestPoisonWork(t *testing.T) {
	t.Parallel()

	s := newPoisonShape()
	s.state.counts = [4]uint32{1, 2, 3, 4}

	PoisonWorkWith(s, 0xab)

	for i, b := range s.buf {
		if b != 0xab {
			t.Fatalf("buf[%d] = %#x, want 0xab", i, b)
		}
	}

	if s.state.counts != [4]uint32{0xabababab, 0xabababab, 0xabababab, 0xabababab} {
		t.Errorf("counts = %x", s.state.counts)
	}

	if s.stride != 7 || s.p == nil || len(s.view) != 8 {
		t.Error("the poisoner changed what a run reuses")
	}
}

//nolint:varnamelen // test code uses short names and literals
func TestPoisonWorkRejects(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		mutate func(*poisonShape)
		want   string
	}{
		"a tracer":       {func(s *poisonShape) { s.trace = func() {} }, "holds a pointer"},
		"the caller's":   {func(s *poisonShape) { s.state.open = make([]byte, 1) }, "holds a pointer"},
		"a foreign view": {func(s *poisonShape) { s.view = make([]byte, 1) }, "not in the slab"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s := newPoisonShape()
			tc.mutate(s)

			defer func() {
				got, _ := recover().(string)
				if !strings.Contains(got, tc.want) {
					t.Errorf("panic %q, want one with %q", got, tc.want)
				}
			}()

			PoisonWorkWith(s, 0)
		})
	}

	t.Run("an unclassified field", func(t *testing.T) {
		t.Parallel()

		defer func() {
			got, _ := recover().(string)
			if !strings.Contains(got, "not classified") {
				t.Errorf("panic %q, want one about an unclassified field", got)
			}
		}()

		PoisonWorkWith(&struct {
			buf  []byte
			name string
		}{buf: nil, name: ""}, 0)
	})
}
