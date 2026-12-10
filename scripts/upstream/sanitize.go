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
// cross references with a zero-width space, and disables markdown images.
// Plain markdown (tables, lists, code, links) is kept.
func SanitizeBody(s string, limit int) string {
	s = cleanText(s)
	s = htmlCommentRe.ReplaceAllString(s, "")
	s = entityRe.ReplaceAllString(s, "&amp;$1;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = imageRe.ReplaceAllString(s, "[")
	s = mentionRe.ReplaceAllString(s, "@"+zwsp+"$1")
	s = issueRefRe.ReplaceAllString(s, "#"+zwsp+"$1")
	s = strings.TrimSpace(s)
	if len(s) > limit {
		s, _ = truncateBytes(s, limit)
		s += "\n\n_(summary truncated)_"
	}
	return s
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
		if u.Mode == "date-fallback" {
			fmt.Fprintf(&b, "_Base commit lookup fell back to dates: %s._\n\n", SanitizeInline(u.FallbackWhy, 200))
		}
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
