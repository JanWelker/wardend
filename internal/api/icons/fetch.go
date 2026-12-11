package icons

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

var b64 = base64.RawStdEncoding

const (
	maxIconBytes = 256 << 10 // largest icon we download, store and serve
	minDataIcon  = 67        // upstream: smaller data: icons are junk
	maxTryIcons  = 5
)

var errNoIcon = errors.New("no valid icon found")

// fetcher downloads icons through the SSRF-safe client.
type fetcher struct {
	client *http.Client
	deny   *regexp.Regexp // WARDEND_ICON_DENY_REGEX, applied to every host contacted
}

type page struct {
	body []byte
	url  *url.URL
}

// get fetches rawURL with a fixed header set. A body longer than limit is
// cut off at limit when truncate is set (HTML head parsing) and is an error
// otherwise (icons).
func (f *fetcher) get(ctx context.Context, rawURL, referer string, limit int64, truncate bool) (*page, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if err := checkURL(u, f.deny); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), http.NoBody) //nolint:gosec // G704: u is user-influenced by design; checkURL above and the dial-time SSRF guard (ssrf.go) reject private targets
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,image/avif,image/webp,image/png,image/*;q=0.8,*/*;q=0.5")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	if referer != "" {
		req.Header.Set("Referer", referer)
	}
	resp, err := f.client.Do(req) //nolint:gosec // G704: f.client is the SSRF-safe client (dial-time address check)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	if resp.ContentLength > limit && !truncate {
		return nil, errors.New("body too large")
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		if !truncate {
			return nil, errors.New("body too large")
		}
		b = b[:limit]
	}
	return &page{body: b, url: resp.Request.URL}, nil
}

func isBlocked(err error) bool {
	return errors.Is(err, errBlockedAddr) || errors.Is(err, errBlockedURL)
}

// findPage loads the landing page of domain: https then http, then (as
// upstream) the registrable-looking parent or the www. host.
func (f *fetcher) findPage(ctx context.Context, domain string) (*page, error) {
	try := func(host string) (*page, error) {
		if _, err := ValidateDomain(host); err != nil {
			return nil, err
		}
		p, err := f.get(ctx, "https://"+host+"/", "", maxHTMLParse, true)
		if err == nil || isBlocked(err) {
			return p, err
		}
		return f.get(ctx, "http://"+host+"/", "", maxHTMLParse, true)
	}
	p, err := try(domain)
	if err == nil || isBlocked(err) || ctx.Err() != nil {
		return p, err
	}
	labels := strings.Split(domain, ".")
	var alt string
	if len(labels) > 2 {
		alt = strings.Join(labels[len(labels)-2:], ".")
	} else {
		alt = "www." + domain
	}
	return try(alt)
}

// download discovers and downloads the best icon for domain, returning its
// bytes and detected content type.
func (f *fetcher) download(ctx context.Context, domain string) (icon []byte, ctype string, err error) {
	var list []candidate
	referer := ""
	pg, err := f.findPage(ctx, domain)
	switch {
	case err == nil:
		referer = pg.url.String()
		list = parseIcons(strings.NewReader(string(pg.body)), pg.url)
		list = append(list,
			candidate{35, pg.url.ResolveReference(&url.URL{Path: "/favicon.ico"}).String()},
			candidate{40, pg.url.ResolveReference(&url.URL{Path: "/apple-touch-icon.png"}).String()})
	case isBlocked(err):
		return nil, "", err
	default:
		for _, s := range []string{"https", "http"} {
			list = append(list,
				candidate{35, s + "://" + domain + "/favicon.ico"},
				candidate{40, s + "://" + domain + "/apple-touch-icon.png"})
		}
	}
	sortCandidates(list)
	if len(list) > maxTryIcons {
		list = list[:maxTryIcons]
	}
	lastErr := errNoIcon
	for _, c := range list {
		var data []byte
		if len(c.href) >= 5 && strings.EqualFold(c.href[:5], "data:") {
			d, ok := decodeDataURI(c.href)
			if !ok || len(d) < minDataIcon || len(d) > maxIconBytes {
				continue
			}
			data = d
		} else {
			p, err := f.get(ctx, c.href, referer, maxIconBytes, false)
			if err != nil {
				if isBlocked(err) {
					return nil, "", err
				}
				lastErr = err
				continue
			}
			data = p.body
		}
		// Only the sanitised image leaves this function, never the remote bytes.
		if clean, ct, ok := sanitizeIcon(data); ok {
			return clean, ct, nil
		}
	}
	return nil, "", lastErr
}
