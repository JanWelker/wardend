package main

import (
	"fmt"
	"regexp"
	"strings"
)

const zwsp = "\u200b"

var (
	htmlCommentRe = regexp.MustCompile(`(?s)<!--.*?(?:-->|$)`)
	entityRe      = regexp.MustCompile(`&(#?[A-Za-z0-9]+);`)
	mentionRe     = regexp.MustCompile(`@([A-Za-z0-9_])`)
	issueRefRe    = regexp.MustCompile(`#(\d)`)
	imageRe       = regexp.MustCompile(`!\[`)
)

// SanitizeBody makes AI-written markdown (derived from untrusted upstream text)
// safe to post: it caps the length, removes control and invisible characters,
// drops HTML comments, escapes raw HTML and entities, breaks @mentions and #N
// cross references with a zero-width space, disables markdown images and
// turns links into inert text (except links to upstream commits and pull
// requests). Plain markdown (tables, lists, code) is kept.
func SanitizeBody(s string, limit int) string {
	s = strings.TrimSpace(cleanText(s))
	truncated := false
	// Cut first: cutting after the link rewrite could leave an unclosed code
	// span and turn an inert URL back into a link.
	if len(s) > limit {
		s, truncated = truncateBytes(s, limit)
	}
	s = htmlCommentRe.ReplaceAllString(s, "")
	s = entityRe.ReplaceAllString(s, "&amp;$1;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = imageRe.ReplaceAllString(s, "[")
	s = neutralizeLinks(s)
	s = mentionRe.ReplaceAllString(s, "@"+zwsp+"$1")
	s = issueRefRe.ReplaceAllString(s, "#"+zwsp+"$1")
	s = strings.TrimSpace(s)
	if truncated {
		s += "\n\n_(summary truncated)_"
	}
	return s
}

var (
	// Links to upstream commits and pull requests stay clickable; the PR body
	// lists the analysed commits with such links anyway.
	allowedURLRe = regexp.MustCompile(`^https://github\.com/(?:bitwarden/server|dani-garcia/vaultwarden)/(?:commit/[0-9a-f]{7,40}|pull/[0-9]{1,7})/?$`)
	// [text](destination "title"); the destination may hold balanced parentheses.
	inlineLinkRe = regexp.MustCompile(`\[([^\[\]\n]*)\]\(\s*<?([^()\s<>]*(?:\([^()\s]*\)[^()\s<>]*)*)>?(?:\s+(?:"[^"\n]*"|'[^'\n]*'|\([^()\n]*\)))?\s*\)`)
	// What GitHub autolinks without markup: scheme URLs, www. hosts, mailto:
	// and xmpp:. Over-matching (inside a word) only makes more text inert.
	bareURLRe = regexp.MustCompile(`(?i)(?:(?:https?|ftp)://|www\.|(?:mailto|xmpp):)[^\s<>()\[\]` + "`" + `]*`)
	schemeRe  = regexp.MustCompile(`(?i)^(https?|ftp|mailto|xmpp):(//)?|^(www)\.`)
	refDefRe  = regexp.MustCompile(`(?m)^( {0,3}\[[^\]\n]+\]):`)
)

// defang keeps a URL readable but stops every autolinker: a zero-width space
// after the scheme (or after "www") means GitHub finds no scheme and no www.
// host, so nothing is linked, in prose or anywhere else.
func defang(u string) string {
	return schemeRe.ReplaceAllStringFunc(u, func(m string) string {
		if strings.EqualFold(m, "www.") {
			return m[:3] + zwsp + "."
		}
		i := strings.IndexByte(m, ':')
		return m[:i] + zwsp + m[i:]
	})
}

func neutralizeBare(s string) string {
	return bareURLRe.ReplaceAllStringFunc(s, func(u string) string {
		if allowedURLRe.MatchString(strings.TrimRight(u, ".,;:!?'\"*_~")) {
			return u
		}
		return defang(u)
	})
}

// prose neutralises text that is not part of an allowed link. A leftover
// "](" (a link split by odd nesting or across lines) is broken up too.
func prose(s string) string {
	return strings.ReplaceAll(neutralizeBare(s), "](", "]"+zwsp+"(")
}

// neutralizeLinks turns markdown links, reference definitions and bare URLs
// into inert text unless they point at an upstream commit or pull request.
// It does not try to tell code from prose (a mistake there would re-enable a
// link); in code it only adds invisible characters.
func neutralizeLinks(s string) string {
	s = refDefRe.ReplaceAllString(s, "$1"+zwsp+":")
	var b strings.Builder
	last := 0
	for _, m := range inlineLinkRe.FindAllStringSubmatchIndex(s, -1) {
		b.WriteString(prose(s[last:m[0]]))
		text, dest := s[m[2]:m[3]], s[m[4]:m[5]]
		if allowedURLRe.MatchString(dest) {
			b.WriteString("[" + prose(text) + "](" + dest + ")")
		} else {
			b.WriteString(prose(text))
			if dest != "" {
				// Defanged even without a scheme (a relative link): with no
				// "](" left it is plain text either way.
				b.WriteString(" (" + defang(dest) + ")")
			}
		}
		last = m[1]
	}
	b.WriteString(prose(s[last:]))
	return b.String()
}

// SanitizeInline is for single-line untrusted text (commit subjects). The
// result is safe to place inside an inline code span.
func SanitizeInline(s string, limit int) string {
	s = oneLine(s, limit)
	s = strings.ReplaceAll(s, "`", "'")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = mentionRe.ReplaceAllString(s, "@"+zwsp+"$1")
	s = issueRefRe.ReplaceAllString(s, "#"+zwsp+"$1")
	return s
}

// CommitLinks renders the trusted structure of the index (URLs built by the
// collector) plus sanitised subjects.
func CommitLinks(idx *Index) string {
	var b strings.Builder
	for ui := range idx.Upstreams {
		u := &idx.Upstreams[ui]
		fmt.Fprintf(&b, "\n#### %s (`%s`)\n\n", u.Name, u.Repo)
		if len(u.Commits) == 0 {
			b.WriteString("No relevant commits.\n")
			continue
		}
		for ci := range u.Commits {
			c := &u.Commits[ci]
			fmt.Fprintf(&b, "- [`%s`](%s) `%s`\n", c.SHA[:10], c.URL, SanitizeInline(c.Subject, 100))
		}
		if u.Truncated {
			fmt.Fprintf(&b, "\nMore relevant commits remain upstream; the next run continues after `%s`.\n", u.NextSHA[:10])
		}
	}
	return b.String()
}
