package identity

import (
	"testing"

	"github.com/JanWelker/wardend/internal/api/accounts"
	"github.com/JanWelker/wardend/internal/config"
)

func TestUnknownKDFsAreValid(t *testing.T) {
	for _, iter := range []int{100_000, 600_000, 1_000_000, 2_000_000} {
		cfg := config.Default()
		cfg.ClientKDFIter = iter
		for i, k := range unknownKDFs(iter) {
			if err := accounts.ValidateKDF(cfg, k); err != nil {
				t.Errorf("iter %d entry %d (%+v): %v", iter, i, k, err)
			}
		}
	}
}
