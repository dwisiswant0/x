package faest

import (
	"os"
	"testing"

	"go.dw1.io/x/crypto/faest/internal/core"      //nolint:depguard // depguard has no allowlist without a config
	"go.dw1.io/x/crypto/faest/internal/faesttest" //nolint:depguard // depguard has no allowlist without a config
)

// TestMain poisons the work value of every Sign and Verify of the tests, so that
// the known-answer, API and fuzz tests show that no run depends on the content
// of a pooled work value.
func TestMain(m *testing.M) {
	os.Exit(faesttest.RunPoisoned(m, core.SetWorkPoison))
}
