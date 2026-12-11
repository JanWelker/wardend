package orgs_test

import (
	"net/http"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/JanWelker/wardend/internal/testutil"
)

// An organization key pair may be set once and never replaced. Parallel
// requests against an organization without keys must produce exactly one
// winner (the guard is part of the UPDATE; the store test covers the
// interleaving deterministically).
func TestOrgKeysSetOnceUnderParallelRequests(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	k := testutil.NewSymmetricKey()
	wrapped, err := testutil.RSAEncrypt(owner.PublicKey, k.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	// An organization created without a key pair (keys are optional).
	if st := owner.PostJSON("/api/organizations", map[string]any{
		"name": "Org", "billingEmail": owner.Email, "collectionName": k.EncryptString("Default"), "key": wrapped,
	}, &out); st != http.StatusOK {
		t.Fatalf("create org: %d %v", st, out)
	}
	id := out["id"].(string)

	const n = 16
	var ok atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		rk := testutil.NewRSAKey()
		body := map[string]any{"publicKey": testutil.PublicKeyB64(rk), "encryptedPrivateKey": k.Encrypt(testutil.PrivateKeyDER(rk))}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if st := owner.PostJSON("/api/organizations/"+id+"/keys", body, nil); st == http.StatusOK {
				ok.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if got := ok.Load(); got != 1 {
		t.Errorf("%d parallel key-pair writes succeeded, want exactly 1", got)
	}
}
