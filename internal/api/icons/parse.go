package icons

import (
	"bytes"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/net/html"
)

// candidate is an icon URL found in a page.
type candidate struct {
	priority int
	href     string // absolute http(s) URL or data: URI
}

const (
	maxHTMLParse    = 384 << 10 // only the head matters
	maxCandidates   = 32
	maxHrefLen      = 2048
	maxDataURILen   = 256 << 10 // encoded length of a data: icon
	maxLinkTagCount = 256
)

var sizesRE = regexp.MustCompile(`(?i)(?:^|\s)(\d{1,5})x(\d{1,5})(?:\s|$)`)

func parseSizes(s string) (w, h int) {
	m := sizesRE.FindStringSubmatch(s)
	if m == nil {
		return 0, 0
	}
	w, _ = strconv.Atoi(m[1])
	h, _ = strconv.Atoi(m[2])
	return w, h
}

// iconPriority mirrors upstream: lower is better; 32x32 wins, then 64, then
// other square sizes between 24 and 192, then 16; non-square sizes last.
func iconPriority(href, sizes string) int {
	w, h := parseSizes(sizes)
	if w != 0 && h != 0 {
		switch {
		case w != h:
			return 200
		case w == 32:
			return 1
		case w == 64:
			return 2
		case w >= 24 && w <= 192:
			return 3
		case w == 16:
			return 4
		}
		return 5
	}
	if i := strings.LastIndexByte(href, '.'); i >= 0 {
		switch strings.ToLower(href[i+1:]) {
		case "png":
			return 10
		case "jpg", "jpeg":
			return 20
		}
	}
	return 30
}

func isIconRel(rel string) bool {
	has := false
	for _, k := range strings.Fields(rel) {
		switch strings.ToLower(k) {
		case "mask-icon":
			return false
		case "icon", "favicon", "fluid-icon", "apple-touch-icon", "apple-touch-icon-precomposed":
			has = true
		}
	}
	return has
}

// parseIcons scans the head of an HTML document for icon links. It honours
// the first <base href> (ignoring data:/javascript: bases), stops at </head>
// or <body>, and returns candidates sorted by priority. Only the first
// maxHTMLParse bytes are read.
func parseIcons(r io.Reader, page *url.URL) []candidate {
	z := html.NewTokenizer(io.LimitReader(r, maxHTMLParse))
	z.SetMaxBuf(128 << 10)
	type link struct{ href, sizes string }
	var links []link
	var baseHref *string
	tags := 0
loop:
	for {
		switch z.Next() {
		case html.ErrorToken:
			break loop
		case html.EndTagToken:
			if n, _ := z.TagName(); string(n) == "head" {
				break loop
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttr := z.TagName()
			switch string(name) {
			case "body", "frameset":
				break loop
			case "base", "link":
				tags++
				if tags > maxLinkTagCount {
					break loop
				}
				isBase := string(name) == "base"
				var href, rel, sizes string
				for hasAttr {
					var k, v []byte
					k, v, hasAttr = z.TagAttr()
					switch string(k) {
					case "href":
						href = string(v)
					case "rel":
						rel = string(v)
					case "sizes":
						sizes = string(v)
					}
				}
				if isBase {
					if baseHref == nil {
						baseHref = &href
					}
				} else if href != "" && isIconRel(rel) {
					links = append(links, link{href, sizes})
				}
			}
		}
	}

	base := page
	if baseHref != nil {
		if u, err := page.Parse(strings.TrimSpace(*baseHref)); err == nil &&
			(u.Scheme == "http" || u.Scheme == "https") {
			base = u
		}
	}
	var out []candidate
	for _, l := range links {
		href := strings.TrimSpace(l.href)
		if len(out) >= maxCandidates {
			break
		}
		if len(href) >= 5 && strings.EqualFold(href[:5], "data:") {
			if len(href) <= maxDataURILen && len(href) >= 11 && strings.EqualFold(href[:11], "data:image/") {
				out = append(out, candidate{iconPriority("", l.sizes), href})
			}
			continue
		}
		if len(href) > maxHrefLen {
			continue
		}
		u, err := base.Parse(href)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
			continue
		}
		u.Fragment = ""
		out = append(out, candidate{iconPriority(u.Path, l.sizes), u.String()})
	}
	sortCandidates(out)
	return out
}

func sortCandidates(c []candidate) {
	sort.SliceStable(c, func(i, j int) bool { return c[i].priority < c[j].priority })
}

// decodeDataURI decodes an image data: URI (base64 or percent-encoded).
func decodeDataURI(s string) ([]byte, bool) {
	rest := s[5:]
	comma := strings.IndexByte(rest, ',')
	if comma < 0 {
		return nil, false
	}
	meta, payload := rest[:comma], rest[comma+1:]
	if strings.HasSuffix(strings.ToLower(strings.ReplaceAll(meta, " ", "")), ";base64") {
		return decodeBase64Lenient(payload)
	}
	v, err := url.PathUnescape(payload)
	if err != nil {
		return nil, false
	}
	return []byte(v), true
}

func decodeBase64Lenient(s string) ([]byte, bool) {
	s = strings.Map(func(r rune) rune {
		if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
			return -1
		}
		return r
	}, s)
	s = strings.TrimRight(s, "=")
	b, err := b64.DecodeString(s)
	if err != nil {
		return nil, false
	}
	return bytes.Clone(b), true
}
