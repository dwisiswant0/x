package core

import (
	"fmt"
	"math"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"testing"

	"go.dw1.io/x/crypto/faest/internal/linalg" //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/params" //nolint:depguard // depguard has no allowlist without a config
)

//nolint:varnamelen // test code uses short names and literals
func TestTiers(t *testing.T) {
	t.Parallel()

	tiers := Tiers()
	if len(tiers) == 0 || !slices.Contains(tiers, generic) {
		t.Fatalf("Tiers() = %v, want it to hold the generic tier", tiers)
	}

	if !generic.Usable() {
		t.Error("the generic tier isn't usable")
	}

	if !Default().Usable() {
		t.Error("the default tier isn't usable")
	}

	if !slices.Contains(tiers, Default()) {
		t.Error("the default tier isn't one of Tiers()")
	}

	// Every slot of every table is set, so that no tier panics on a nil func.
	for _, tier := range tiers {
		for name, k := range map[string]*kernels{"sign": tier.sign, "verify": tier.verify} {
			for slot, set := range map[string]bool{
				"prgMany": k.prgMany != nil, "expandLevel": k.expandLevel != nil,
				"voleRows": k.voleRows != nil, "voleFinish": k.voleFinish != nil,
				"absorb": k.absorb != nil, "permute": k.permute != nil,
				"leafHash": k.leafHash != nil, "voleHash": k.voleHash != nil,
				"lift": k.lift != nil, "gateLabels": k.gateLabels != nil,
				slotQSSetup: k.qsSetup != nil, slotQSHorner: k.qsHorner != nil,
				slotQSKeySchedule: k.qsKeySchedule != nil, slotQSRound: k.qsRound != nil,
			} {
				if !set {
					t.Errorf("%s.%s.%s is nil", tier.Name, name, slot)
				}
			}
		}
	}
}

// wantDefaultEnv names the tier that Default must return, for CI to say what
// the runner should pick.
const wantDefaultEnv = "FAEST_WANT_DEFAULT"

// TestDefaultTier asserts that Default returns the tier that FAEST_WANT_DEFAULT
// names. It skips when the variable is unset, and fails for a name that is not
// a tier of this build.
func TestDefaultTier(t *testing.T) {
	t.Parallel()

	want := os.Getenv(wantDefaultEnv)
	if want == "" {
		t.Skipf("%s is not set", wantDefaultEnv)
	}

	if !slices.ContainsFunc(Tiers(), func(tier *Tier) bool { return tier.Name == want }) {
		t.Fatalf("%s=%q names no tier of this build, which has %v", wantDefaultEnv, want, tierNames())
	}

	if got := Default().Name; got != want {
		t.Errorf("Default() = %q, want %q", got, want)
	}
}

// tierNames lists the names of Tiers.
func tierNames() []string {
	tiers := Tiers()
	names := make([]string, len(tiers))

	for i, tier := range tiers {
		names[i] = tier.Name
	}

	return names
}

// TestDefaultTierGODEBUG runs TestDefaultTier in a copy of the test binary with
// the CPU feature that an accelerated tier needs switched off through GODEBUG,
// and wants the tier that comes next. A tier that has the feature switched off
// by the environment mustn't be picked, even though the hardware has it.
//
// It is for the amd64 and arm64 builds with assembly, where the avx512,
// vaes_avx2, aesni_avx512 and aesni tiers, and the neon_sha3 and neon_aes
// tiers, are registered. Switching off AVX512F leaves vaes_avx2, because both
// AVX-512 tiers need it and vaes_avx2 doesn't, and switching off AVX2 leaves
// the generic tier. Switching off VPCLMULQDQ leaves aesni_avx512: x/sys clears
// its AVX-512 flag together with the 256-bit one, so the avx512 and vaes_avx2
// tiers both lose it, while aesni_avx512 needs no extension. Switching off
// both leaves aesni. Switching off the SHA3 instructions leaves neon_aes, and
// switching off the AES instructions leaves the generic tier.
func TestDefaultTierGODEBUG(t *testing.T) {
	t.Parallel()

	type godebugCase struct{ godebug, want string }

	var tests []godebugCase

	switch {
	case puregoBuild:
		t.Skip("a purego build has no accelerated tier")
	case runtime.GOARCH == "amd64":
		tests = append(tests,
			godebugCase{"cpu.avx512f=off", "vaes_avx2"},
			godebugCase{"cpu.vpclmulqdq=off", "aesni_avx512"},
			godebugCase{"cpu.avx512f=off,cpu.vpclmulqdq=off", "aesni"},
			godebugCase{"cpu.avx2=off", "generic"})
	case runtime.GOARCH == "arm64":
		tests = append(tests, godebugCase{"cpu.sha3=off", "neon_aes"}, godebugCase{"cpu.aes=off", "generic"})
	default:
		t.Skipf("%s has no accelerated tier", runtime.GOARCH)
	}

	env := slices.DeleteFunc(os.Environ(), func(kv string) bool {
		return strings.HasPrefix(kv, "FAEST_IMPLEMENTATION=") || strings.HasPrefix(kv, wantDefaultEnv+"=") ||
			strings.HasPrefix(kv, "GODEBUG=")
	})

	for _, test := range tests {
		t.Run(test.godebug, func(t *testing.T) {
			t.Parallel()

			// The tier that comes next may not be usable on this CPU, which
			// then picks the one after it.
			if !slices.ContainsFunc(Tiers(), func(tier *Tier) bool { return tier.Name == test.want && tier.Usable() }) {
				t.Skipf("the %s tier is not usable here", test.want)
			}

			//nolint:gosec // the command is this test binary
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestDefaultTier$", "-test.v")
			cmd.Env = slices.Concat(env, []string{wantDefaultEnv + "=" + test.want, "GODEBUG=" + test.godebug})

			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%s with GODEBUG=%s: %v\n%s", os.Args[0], test.godebug, err, out)
			}

			// A skipped child would pass as well, so ask for the test to have run.
			if !strings.Contains(string(out), "--- PASS: TestDefaultTier ") {
				t.Fatalf("the child did not run TestDefaultTier to a pass:\n%s", out)
			}
		})
	}
}

// TestNewWorkScratch checks the size of the scratch of a work value, which is the
// larger of what the tier declares and what linalg needs, and that it is wiped
// with the rest of the work value and doesn't cost an allocation.
//
//nolint:paralleltest,varnamelen // it turns the collector off, which would affect the tests that run beside it
func TestNewWorkScratch(t *testing.T) {
	// A collection starts goroutines, which allocate and would be counted.
	defer debug.SetGCPercent(debug.SetGCPercent(-1))

	p := params.FAEST128f

	for _, need := range []int{0, linalg.ScratchSize(p) - 1, linalg.ScratchSize(p) + 1, 1 << 20} {
		k := *genericSign
		k.scratchNeed = func(*params.Params) int { return need }

		w := newWork(p, &k)

		if want := max(need, linalg.ScratchSize(p)); len(w.scratch) != want || cap(w.scratch) != want {
			t.Errorf("need %d: len %d, cap %d, want %d", need, len(w.scratch), cap(w.scratch), want)
		}

		for i := range w.scratch {
			w.scratch[i] = 0xff
		}

		scratch := w.scratch
		w.wipe()

		if slices.ContainsFunc(scratch, func(b byte) bool { return b != 0 }) {
			t.Errorf("need %d: wipe left scratch bytes", need)
		}
	}

	k := *genericSign
	k.scratchNeed = func(*params.Params) int { return 1 << 20 }

	if got := testing.AllocsPerRun(3, func() { newWork(p, &k) }); got != 2 {
		t.Errorf("newWork makes %v allocations, want 2", got)
	}
}

// panicCall is a kernel call that must panic. want is a substring of the panic
// message of the check that must catch it; an empty want accepts any panic.
type panicCall struct {
	want string
	call func(kern *kernels)
}

// testKernelsPanic runs each call on both kernel tables of every usable tier,
// in a parallel subtest of its own, and fails unless it panics with its message.
func testKernelsPanic(t *testing.T, calls map[string]panicCall) {
	t.Helper()

	for _, tier := range Tiers() {
		if !tier.Usable() {
			continue
		}

		for table, kern := range map[string]*kernels{"sign": tier.sign, "verify": tier.verify} {
			for name, kcall := range calls {
				t.Run(tier.Name+"/"+table+"/"+name, func(t *testing.T) {
					t.Parallel()

					defer func() {
						got := recover()
						if got == nil {
							t.Fatalf("no panic, want %q", kcall.want)
						}

						if msg := fmt.Sprint(got); !strings.Contains(msg, kcall.want) {
							t.Errorf("panic = %q, want it to contain %q", msg, kcall.want)
						}
					}()

					kcall.call(kern)
				})
			}
		}
	}
}

// TestKernelsRejectNegative checks that every usable tier's AES kernels panic
// on a negative count, length or stride. A negative size passes a comparison
// against a buffer length, and an assembly kernel has no slice bound to stop
// it, so the check helpers must reject it.
func TestKernelsRejectNegative(t *testing.T) {
	t.Parallel()

	testKernelsPanic(t, negativeSizeCalls())
}

// negativeSizeCalls returns calls of the AES kernels with one negative size
// each, on buffers that are otherwise large enough.
func negativeSizeCalls() map[string]panicCall {
	ivec := new([16]byte)
	big := make([]byte, 1<<16)

	return map[string]panicCall{
		"prgMany outLen": {"", func(kern *kernels) {
			kern.prgMany(128, ivec, big, 16, []uint32{0}, big[4096:], 64, -5, big)
		}},
		"expandLevel count": {"", func(kern *kernels) { kern.expandLevel(128, ivec, big[:4096], 0, -1, big) }},
		"voleRows nblocks and stride": {"", func(kern *kernels) {
			kern.voleRows(128, ivec, 0, big, 16, -1, big[4096:], -5, big[8192:8192], big)
		}},
		"voleRows nblocks": {"", func(kern *kernels) {
			kern.voleRows(128, ivec, 0, big, 16, -1, big[4096:], 32, big[8192:], big)
		}},
		"voleFinish stride": {"", func(kern *kernels) { kern.voleFinish(big[:4096], -1, big[4096:8192], big) }},
	}
}

// TestKernelsRejectOverflow checks that every usable tier panics with the
// message of its check when a product of the sizes overflows. A check that
// multiplies caller ints lets a wrapped product pass, and an assembly kernel
// has no slice bound to stop it. It covers the slots whose checks guard such a
// product.
func TestKernelsRejectOverflow(t *testing.T) {
	t.Parallel()

	testKernelsPanic(t, overflowSizeCalls())
}

// wraps returns the smallest size for which k*size overflows to a negative int,
// whatever the width of int: the product that a check without a guard compares
// against a length.
func wraps(k int) int {
	return math.MaxInt/k + 1
}

// overflowSizeCalls returns calls of the kernels whose sizes are valid one by
// one but whose product wraps. The buffers are large enough for the sizes that
// don't wrap, except where a call says otherwise.
func overflowSizeCalls() map[string]panicCall {
	ivec := new([16]byte)
	big := make([]byte, 1<<20)
	set := params.All[0]
	masks := new([10][32]byte)
	states := make([][25]uint64, 3)

	const prgManyShort = "PRGMany buffer is too short"

	return map[string]panicCall{
		"prgMany keyStride": {prgManyShort, func(kern *kernels) {
			kern.prgMany(128, ivec, big, wraps(2), []uint32{0, 1, 2}, big[4096:], 64, 16, big)
		}},
		"prgMany keyStride and key": {prgManyShort, func(kern *kernels) {
			kern.prgMany(128, ivec, big, math.MaxInt, []uint32{0, 1}, big[4096:], 64, 16, big)
		}},
		"prgMany outStride": {prgManyShort, func(kern *kernels) {
			kern.prgMany(128, ivec, big, 16, []uint32{0, 1, 2}, big[4096:], wraps(2), 16, big)
		}},
		// The check multiplies the count by 2 children of 16 bytes.
		"expandLevel count": {"ExpandLevel nodes is too short", func(kern *kernels) {
			kern.expandLevel(128, ivec, big[:4096], 0, wraps(32), big)
		}},
		// The check multiplies the blocks by 16 bytes.
		"voleRows nblocks": {"VoleRows stride is shorter than a row", func(kern *kernels) {
			kern.voleRows(128, ivec, 0, big, 16, wraps(16), big[4096:], 32, big[8192:], big)
		}},
		"voleRows seedStride": {"VoleRows seeds are too short", func(kern *kernels) {
			kern.voleRows(128, ivec, 0, big, wraps(15), 1, big[4096:], 32, big[8192:], big)
		}},
		// total is too short for this stride, so a kernel that skipped the
		// acc check would still be stopped by the total check, and the
		// product of the acc check was never a way past it.
		"voleRows stride": {"VoleRows acc is too short", func(kern *kernels) {
			kern.voleRows(128, ivec, 0, big, 16, 0, big[4096:8192], wraps(12), big[8192:], big)
		}},
		// The checks multiply the stride by 12 and by 4. 4*wraps(2) is 2^w for an
		// int of w bits, so both products wrap to zero.
		"voleFinish stride": {"VoleFinish acc is too short", func(kern *kernels) {
			kern.voleFinish(big[:4096], wraps(2), big[4096:8192], big)
		}},
		"absorb stride": {"data too short", func(kern *kernels) {
			kern.absorb(136, states, big[:4096], math.MaxInt, 1, big)
		}},
		// The check multiplies the blocks by the rate.
		"absorb nblocks": {"data too short", func(kern *kernels) {
			kern.absorb(8, states[:1], big[:4096], 0, wraps(8), big)
		}},
		"voleHash bits": {"vole hash size mismatch", func(kern *kernels) {
			kern.voleHash(128, math.MaxInt-3, big[:136], big[:16], nil, masks, big[:64], big)
		}},
		"voleHash rows": {"vole hash size mismatch", func(kern *kernels) {
			kern.voleHash(128, wraps(16), big[:136], nil, big[:16], masks, big[:64], big)
		}},
		"lift stride": {"lift size mismatch", func(kern *kernels) {
			kern.lift(set, big[:1024], wraps(set.DeltaBits-1), big, big)
		}},
		"gateLabels stride": {"gate labels size mismatch", func(kern *kernels) {
			kern.gateLabels(set, big[:1024], wraps(set.DeltaBits-1), big, big)
		}},
	}
}

// TestSizePanics checks that Sign and Verify refuse buffers of the wrong size,
// and Sign an invalid key, instead of reading or writing out of bounds.
//
//nolint:varnamelen // test code uses short names and literals
func TestSizePanics(t *testing.T) {
	t.Parallel()

	p := params.All[1]
	sk, pk := make([]byte, p.SKLength), make([]byte, p.PKLength)
	seed := [32]byte{1}

	NewKey(p, sk, pk, &seed)

	bad := make([]byte, p.SKLength)
	copy(bad, sk)
	bad[p.OWFInputLength] |= 3

	for name, f := range map[string]func(){
		"short sig":  func() { Sign(generic, p, make([]byte, p.SigLength-1), NewHash(p), sk, pk, nil) },
		"short sk":   func() { Sign(generic, p, make([]byte, p.SigLength), NewHash(p), sk[1:], pk, nil) },
		"short pk":   func() { Sign(generic, p, make([]byte, p.SigLength), NewHash(p), sk, pk[1:], nil) },
		"invalid sk": func() { Sign(generic, p, make([]byte, p.SigLength), NewHash(p), bad, pk, nil) },
		"verify sig": func() { Verify(generic, p, make([]byte, p.SigLength+1), NewHash(p), pk) },
		"verify pk":  func() { Verify(generic, p, make([]byte, p.SigLength), NewHash(p), pk[1:]) },
		"newkey sk":  func() { NewKey(p, sk[1:], pk, &seed) },
		"publickey":  func() { PublicKey(p, pk[1:], sk) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: no panic", name)
				}
			}()

			f()
		}()
	}
}
