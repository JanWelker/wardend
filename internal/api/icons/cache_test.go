package icons_test

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/storage"
	"github.com/JanWelker/wardend/internal/testutil"
)

func iconFiles(t *testing.T, srv *testutil.Server) []storage.FileInfo {
	t.Helper()
	l, ok := srv.Deps.Files.(interface {
		List(storage.Area) ([]storage.FileInfo, error)
	})
	if !ok {
		t.Fatal("files cannot be listed")
	}
	fs, err := l.List(storage.IconCache)
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func TestCacheEntryBudgetEvictsOldest(t *testing.T) {
	var hits atomic.Int32
	fakeNet(t, siteMux(&hits))
	srv := newIconServer(t, func(c *config.Config) {
		lookupWith(c, map[string]string{"WARDEND_ICON_CACHE_MAX_ENTRIES": "10"})
	})
	base := time.Now().Add(-time.Hour)
	for i := range 14 {
		if resp, _ := get(t, srv, fmt.Sprintf("/icons/site%d.example.com/icon.png", i)); resp.StatusCode != http.StatusOK {
			t.Fatalf("site%d: %d", i, resp.StatusCode)
		}
		// Eviction goes by mtime. Set distinct, increasing ones (all in the
		// past, so the entry just written is always the newest) instead of
		// hoping the file system clock ticked between two writes.
		at := base.Add(time.Duration(i) * time.Second)
		name := filepath.Join(srv.Config.DataDir, "icon_cache", fmt.Sprintf("site%d.example.com.v2.png", i))
		if err := os.Chtimes(name, at, at); err != nil {
			t.Fatal(err)
		}
	}
	fs := iconFiles(t, srv)
	if len(fs) > 10 {
		t.Fatalf("%d cached files, budget is 10", len(fs))
	}
	for _, f := range fs {
		if f.Name == "site0.example.com"+".v2.png" {
			t.Fatal("oldest entry was not evicted")
		}
	}
}

func TestCacheNoMissFilesAndOversizeIconRefused(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/favicon.ico" && strings.HasPrefix(r.Host, "big") {
			w.Write(pngBytes)
			w.Write(make([]byte, 300<<10))
			return
		}
		http.NotFound(w, r)
	})
	fakeNet(t, mux)
	srv := newIconServer(t, nil)
	for _, d := range []string{"nothing.example.org", "big.example.net"} {
		if resp, _ := get(t, srv, "/icons/"+d+"/icon.png"); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: %d", d, resp.StatusCode)
		}
	}
	if fs := iconFiles(t, srv); len(fs) != 0 {
		t.Fatalf("misses or oversize icons reached the disk: %v", fs)
	}
}

func TestNegativeCachePerRegistrableDomainCap(t *testing.T) {
	var hits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { hits.Add(1); http.NotFound(w, r) })
	fakeNet(t, mux)
	srv := newIconServer(t, nil)
	for i := range 16 {
		get(t, srv, fmt.Sprintf("/icons/s%d.attacker.example.com/icon.png", i))
	}
	n := hits.Load()
	resp, _ := get(t, srv, "/icons/s99.attacker.example.com/icon.png")
	if resp.StatusCode != http.StatusNotFound || hits.Load() != n {
		t.Fatalf("status %d, upstream hits %d -> %d: quota exhausted, no fetch expected", resp.StatusCode, n, hits.Load())
	}
	// A different registrable domain is unaffected.
	get(t, srv, "/icons/www.other.example.org/icon.png")
	if hits.Load() == n {
		t.Fatal("other registrable domain was not fetched")
	}
}

func TestPerClientConcurrentFetchCap(t *testing.T) {
	release := make(chan struct{})
	var inflight atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		inflight.Add(1)
		<-release
		http.NotFound(w, r)
	})
	fakeNet(t, mux)
	srv := newIconServer(t, nil) // global cap 8, per client 2
	done := make(chan int, 2)
	for i := range 2 {
		go func() {
			resp, _ := get(t, srv, fmt.Sprintf("/icons/slow%d.example.com/icon.png", i))
			done <- resp.StatusCode
		}()
	}
	testutil.Eventually(t, 3*time.Second, "both fetches in flight", func() bool { return inflight.Load() >= 2 })
	resp, _ := get(t, srv, "/icons/slow2.example.com/icon.png")
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("third concurrent fetch from one client: %d, want 429", resp.StatusCode)
	}
	close(release)
	for range 2 {
		<-done
	}
}

// Made-up names below a zone use up its quota, but the zone's main site still
// gets its icon, and the refusal given to other names is short-lived and
// private instead of a public multi-day 404.
func TestQuotaDoesNotHideTheMainSite(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "example.com" && r.URL.Path == "/favicon.ico" {
			w.Write(pngBytes)
			return
		}
		http.NotFound(w, r)
	})
	fakeNet(t, mux)
	srv := newIconServer(t, nil)
	for i := range 16 {
		get(t, srv, fmt.Sprintf("/icons/nx%d.example.com/icon.png", i))
	}
	resp, _ := get(t, srv, "/icons/other.example.com/icon.png")
	cc := resp.Header.Get("Cache-Control")
	if resp.StatusCode != http.StatusNotFound || !strings.HasPrefix(cc, "private") || strings.Contains(cc, "public") {
		t.Fatalf("quota refusal: status %d, Cache-Control %q", resp.StatusCode, cc)
	}
	resp, _ = get(t, srv, "/icons/example.com/icon.png")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("main site: status %d, want its icon", resp.StatusCode)
	}
}

// Stored icons are bounded per registrable domain: sub-domains of one zone
// evict each other (oldest first, the zone's own name last) and never the
// icons of other sites.
func TestCachePerRegistrableDomainQuota(t *testing.T) {
	var hits atomic.Int32
	fakeNet(t, siteMux(&hits))
	srv := newIconServer(t, func(c *config.Config) {
		lookupWith(c, map[string]string{"WARDEND_ICON_CACHE_MAX_PER_DOMAIN": "4"})
	})
	base := time.Now().Add(-time.Hour)
	domains := []string{"other.example.org", "attacker.net"}
	for i := range 8 {
		domains = append(domains, fmt.Sprintf("s%d.attacker.net", i))
	}
	for i, d := range domains {
		if resp, _ := get(t, srv, "/icons/"+d+"/icon.png"); resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", d, resp.StatusCode)
		}
		at := base.Add(time.Duration(i) * time.Second)
		if err := os.Chtimes(filepath.Join(srv.Config.DataDir, "icon_cache", d+".v2.png"), at, at); err != nil {
			// Already evicted by the quota: nothing to date.
			if !os.IsNotExist(err) {
				t.Fatal(err)
			}
		}
	}
	have := map[string]bool{}
	zone := 0
	for _, f := range iconFiles(t, srv) {
		d := strings.TrimSuffix(f.Name, ".v2.png")
		have[d] = true
		if strings.HasSuffix(d, "attacker.net") {
			zone++
		}
	}
	if zone > 4 {
		t.Fatalf("%d icons of one registrable domain cached, quota is 4: %v", zone, have)
	}
	for _, d := range []string{"other.example.org", "attacker.net", "s7.attacker.net"} {
		if !have[d] {
			t.Errorf("%s evicted: %v", d, have)
		}
	}
	if have["s0.attacker.net"] {
		t.Errorf("oldest sub-domain kept: %v", have)
	}
}
