package cpu

import "testing"

func TestVAESFrom(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		maxLeaf uint32
		ecx7    uint32
		hasAVX  bool
		want    bool
	}{
		{"bit set", 7, leaf7VAES, true, true},
		{"bit set among others", 13, 0xffff_ffff, true, true},
		{"bit clear", 7, 0xffff_fdff, true, false},
		{"only the neighbours set", 7, 1<<8 | 1<<10, true, false},
		{"no AVX", 7, leaf7VAES, false, false},
		{"leaf 7 missing", 6, leaf7VAES, true, false},
		{"leaf 7 missing and no AVX", 0, leaf7VAES, false, false},
		{"nothing", 0, 0, false, false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := vaesFrom(test.maxLeaf, test.ecx7, test.hasAVX); got != test.want {
				t.Errorf("vaesFrom(%d, %#x, %t) = %t, want %t", test.maxLeaf, test.ecx7, test.hasAVX, got, test.want)
			}
		})
	}
}
