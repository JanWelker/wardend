package httpx

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func FuzzDecodeJSON(f *testing.F) {
	for _, s := range []string{
		``, `{}`, `[]`, `null`, `{"name":"a","n":1}`, `{"name":1}`, `{"n":"1"}`, `{"a":{"b":[1,2,{"c":null}]}}`,
		`{"name":"a"} trailing`, strings.Repeat("[", 70), strings.Repeat("{\"a\":", 70),
		`"\ud800"`, `{"n":1e999}`, "\x00\xff", `{"name":"` + "\\\"[[[" + `"}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(_ *testing.T, data []byte) {
		var st decTarget
		_ = DecodeJSONBytes(data, &st)
		var m map[string]any
		_ = DecodeJSONBytes(data, &m)
		var a any
		_ = DecodeJSONBytes(data, &a)
		var ns struct {
			A NumberOrString `json:"a"`
			B IntOrString    `json:"b"`
		}
		_ = DecodeJSONBytes(data, &ns)
	})
}

func FuzzIPResolver(f *testing.F) {
	for _, s := range []string{
		"", "1.2.3.4", "1.2.3.4, 5.6.7.8", "10.0.0.5, 10.0.0.6", "::1", "[::1]", "fe80::1%eth0", "::ffff:1.2.3.4",
		",,,", "garbage, 1.2.3.4", "1.2.3.4,", " , ", "[", "%", "\x00", "1.2.3.4:80",
	} {
		f.Add(s, s, "10.0.0.1:80")
	}
	f.Add("1.2.3.4", "6.6.6.6", "[::ffff:10.0.0.1]:1")
	f.Add("1.2.3.4", "", "bogus")
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::/8")}
	xff := NewIPResolver(trusted, "")
	realIP := NewIPResolver(trusted, "X-Real-IP")
	f.Fuzz(func(_ *testing.T, line1, line2, peer string) {
		for _, res := range []*IPResolver{xff, realIP} {
			r := &http.Request{Header: http.Header{}, RemoteAddr: peer}
			r.Header.Add("X-Forwarded-For", line1)
			r.Header.Add("X-Forwarded-For", line2)
			r.Header.Add("X-Real-Ip", line1)
			ip := res.Resolve(r)
			_ = IPKey(ip)
			_ = ip.String()
		}
	})
}

func FuzzDecodeForm(f *testing.F) {
	for _, s := range []string{"", "a=1", "grant_type=password&GrantType=x", "%zz", "a=%", "a&b&&=", "a=1;b=2", "\x00=\xff"} {
		f.Add(s)
	}
	f.Fuzz(func(_ *testing.T, body string) {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		form, err := DecodeForm(httptest.NewRecorder(), r, 1<<16)
		if err == nil {
			_ = form.Get("grant_type")
		}
	})
}
