package cpu

import "testing"

func TestGFNIFrom(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		maxLeaf uint32
		ecx7    uint32
		hasAVX  bool
		want    bool
	}{
		{"bit set", 7, leaf7GFNI, true, true},
		{"bit set among others", 13, 0xffff_ffff, true, true},
		{"bit clear", 7, 0xffff_feff, true, false},
		{"only the neighbours set", 7, 1<<7 | 1<<9, true, false},
		{"no AVX", 7, leaf7GFNI, false, false},
		{"leaf 7 missing", 6, leaf7GFNI, true, false},
		{"leaf 7 missing and no AVX", 0, leaf7GFNI, false, false},
		{"nothing", 0, 0, false, false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := gfniFrom(test.maxLeaf, test.ecx7, test.hasAVX); got != test.want {
				t.Errorf("gfniFrom(%d, %#x, %t) = %t, want %t", test.maxLeaf, test.ecx7, test.hasAVX, got, test.want)
			}
		})
	}
}
