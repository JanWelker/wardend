package main

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
)

// Upstream is the last analysed position in one upstream repository.
type Upstream struct {
	Repo     string `json:"repo"`
	Branch   string `json:"branch"`
	LastSHA  string `json:"last_sha"`
	LastDate string `json:"last_date"` // committer date, RFC 3339
}

type State struct {
	Version   int                 `json:"version"`
	Upstreams map[string]Upstream `json:"upstreams"`
}

// Rules are the path globs of one upstream.
type Rules struct {
	Include []string `json:"include"`
	Exclude []string `json:"exclude"`
}

type Paths struct {
	Version   int              `json:"version"`
	Upstreams map[string]Rules `json:"upstreams"`
}

var (
	shaRe    = regexp.MustCompile(`^[0-9a-f]{40}$`)
	repoRe   = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	branchRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_./-]*$`)
	nameRe   = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
)

func (s *State) Validate() error {
	if len(s.Upstreams) == 0 {
		return fmt.Errorf("state has no upstreams")
	}
	for name, u := range s.Upstreams {
		if !nameRe.MatchString(name) {
			return fmt.Errorf("upstream name %q invalid", name)
		}
		if !repoRe.MatchString(u.Repo) {
			return fmt.Errorf("%s: repo %q invalid", name, u.Repo)
		}
		if !branchRe.MatchString(u.Branch) {
			return fmt.Errorf("%s: branch %q invalid", name, u.Branch)
		}
		if !shaRe.MatchString(u.LastSHA) {
			return fmt.Errorf("%s: last_sha %q is not a full sha", name, u.LastSHA)
		}
	}
	return nil
}

func (s *State) Names() []string {
	names := make([]string, 0, len(s.Upstreams))
	for n := range s.Upstreams {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

func (s *State) Clone() State {
	c := State{Version: s.Version, Upstreams: map[string]Upstream{}}
	for k, v := range s.Upstreams {
		c.Upstreams[k] = v
	}
	return c
}

func LoadState(path string) (*State, error) {
	var s State
	if err := readJSON(path, &s); err != nil {
		return nil, err
	}
	if err := s.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &s, nil
}

func SaveState(path string, s *State) error {
	if err := s.Validate(); err != nil {
		return err
	}
	return writeJSON(path, s)
}

func LoadPaths(path string) (*Paths, error) {
	var p Paths
	if err := readJSON(path, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path) //nolint:gosec // G304: operator-supplied path of a CLI flag
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytesReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return os.WriteFile(path, b, 0o600)
}
