package main

import (
	"fmt"
	"regexp"
	"strings"
)

// Glob semantics (paths always use "/"):
//
//	**/  zero or more directories      **  anything, including "/"
//	*    anything except "/"           ?   one character except "/"
//
// A pattern must match the whole path.
type Glob struct {
	src string
	re  *regexp.Regexp
}

func CompileGlob(pattern string) (*Glob, error) {
	if pattern == "" {
		return nil, fmt.Errorf("empty glob")
	}
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(pattern); {
		switch {
		case strings.HasPrefix(pattern[i:], "**/"):
			b.WriteString("(?:.*/)?")
			i += 3
		case strings.HasPrefix(pattern[i:], "**"):
			b.WriteString(".*")
			i += 2
		case pattern[i] == '*':
			b.WriteString("[^/]*")
			i++
		case pattern[i] == '?':
			b.WriteString("[^/]")
			i++
		default:
			b.WriteString(regexp.QuoteMeta(string(pattern[i])))
			i++
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil, fmt.Errorf("glob %q: %w", pattern, err)
	}
	return &Glob{src: pattern, re: re}, nil
}

// Filter decides whether a changed path is relevant: it must match at least one
// include glob and no exclude glob.
type Filter struct {
	include []*Glob
	exclude []*Glob
}

func NewFilter(include, exclude []string) (*Filter, error) {
	f := &Filter{}
	for _, p := range include {
		g, err := CompileGlob(p)
		if err != nil {
			return nil, err
		}
		f.include = append(f.include, g)
	}
	for _, p := range exclude {
		g, err := CompileGlob(p)
		if err != nil {
			return nil, err
		}
		f.exclude = append(f.exclude, g)
	}
	if len(f.include) == 0 {
		return nil, fmt.Errorf("filter has no include globs")
	}
	return f, nil
}

func (f *Filter) Match(path string) bool {
	ok := false
	for _, g := range f.include {
		if g.re.MatchString(path) {
			ok = true
			break
		}
	}
	if !ok {
		return false
	}
	for _, g := range f.exclude {
		if g.re.MatchString(path) {
			return false
		}
	}
	return true
}
