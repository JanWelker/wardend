package identity_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/testutil"
)

// The per-account backstop is charged before the password is compared, so N
// parallel guesses from N addresses get exactly `backstop` comparisons, not N.
// The clock is fake, so the bucket never refills mid-test and the count is exact.
func TestPasswordBackstopChargedBeforeCheck(t *testing.T) {
	const backstop = 2
	srv := testutil.NewServer(t, func(c *config.Config) {
		c.LoginRateLimit = config.RateLimit{PerMinute: 1, Burst: 10}
		c.LoginAccountRateLimit = config.RateLimit{PerMinute: 1, Burst: backstop}
		behindProxy(c)
	})
	victim := srv.NewClient("victim@example.com")
	victim.MustRegister()
	if st, _ := victim.Token(victim.LoginForm()); st != http.StatusOK { // registers the device
		t.Fatalf("first login: %d", st)
	}

	form := victim.LoginForm()
	form.Set("password", "d3JvbmcgZ3Vlc3M=")
	form.Set("deviceIdentifier", "attacker-device")
	body := form.Encode()

	const n = 30
	var compared atomic.Int32 // answers 400: the password was compared; 429 means refused first
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost,
				srv.URL+"/identity/connect/token", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i+1))
			resp, err := srv.Client().Do(req)
			if err != nil {
				return
			}
			resp.Body.Close()
			if resp.StatusCode == http.StatusBadRequest {
				compared.Add(1)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	if got := compared.Load(); got != backstop {
		t.Fatalf("%d of %d parallel guesses from distinct IPs reached the password comparison, want exactly %d", got, n, backstop)
	}

	// The owner on a device the account knows is not locked out by that flood.
	if st, _ := victim.Token(victim.LoginForm()); st != http.StatusOK {
		t.Fatalf("owner on a known device: %d", st)
	}
}

// A correct password gives back what the attempt charged: any number of
// successful logins from new devices stay within a one-token backstop.
func TestSuccessfulLoginRefundsBackstop(t *testing.T) {
	srv := testutil.NewServer(t, func(c *config.Config) {
		c.LoginRateLimit = config.RateLimit{PerMinute: 1, Burst: 1}
		c.LoginAccountRateLimit = config.RateLimit{PerMinute: 1, Burst: 1}
		behindProxy(c)
	})
	c := srv.NewClient("refund@example.com")
	c.MustRegister()
	for i := 0; i < 5; i++ {
		d := otherDevice(c)
		d.ExtraHeaders.Set("X-Forwarded-For", fmt.Sprintf("192.0.2.%d", i+1))
		if st, _ := d.Token(d.LoginForm()); st != http.StatusOK {
			t.Fatalf("login %d from a new device: %d", i, st)
		}
	}
}
