package auth

import "net/http"

func newRequest(authz string) (*http.Request, error) {
	r, err := http.NewRequest(http.MethodGet, "http://x/", http.NoBody)
	if err == nil && authz != "" {
		r.Header.Set("Authorization", authz)
	}
	return r, err
}
