// Package access maps identity-provider groups to the key patterns a user may browse.
//
// Patterns use a deliberately small glob syntax: '*' matches any run of characters
// (including none) and '?' matches exactly one character. Every other character,
// including '[', ']' and '\', is literal. When a pattern is sent to the server as a
// SCAN MATCH argument it is escaped so that the server applies exactly the same
// semantics, and every key returned is re-checked here before it is shown.
package access

import (
	"fmt"
	"sort"
	"strings"
)

// AnyGroup is the group name that matches every user, including anonymous users
// when authentication is disabled.
const AnyGroup = "*"

// Rule grants the members of Group access to keys matching any of Patterns.
type Rule struct {
	Group    string
	Patterns []string
}

// Policy is an ordered set of rules.
type Policy struct {
	Rules []Rule
}

// Parse reads a policy of the form
//
//	group=pattern,pattern;group=pattern
//
// for example "admins=*;orders-team=orders:*,cart:*". Whitespace around
// separators is ignored. Group "*" applies to every user.
func Parse(s string) (Policy, error) {
	var p Policy
	for _, part := range strings.Split(s, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		group, pats, ok := strings.Cut(part, "=")
		group = strings.TrimSpace(group)
		if !ok || group == "" {
			return Policy{}, fmt.Errorf("access rule %q: want group=pattern[,pattern]", part)
		}
		var patterns []string
		for _, pat := range strings.Split(pats, ",") {
			pat = strings.TrimSpace(pat)
			if pat == "" {
				continue
			}
			patterns = append(patterns, pat)
		}
		if len(patterns) == 0 {
			return Policy{}, fmt.Errorf("access rule %q: no patterns", part)
		}
		p.Rules = append(p.Rules, Rule{Group: group, Patterns: patterns})
	}
	return p, nil
}

// PatternsFor returns the de-duplicated, sorted patterns available to a member of groups.
func (p Policy) PatternsFor(groups []string) []string {
	member := make(map[string]bool, len(groups))
	for _, g := range groups {
		member[g] = true
	}
	seen := map[string]bool{}
	var out []string
	for _, r := range p.Rules {
		if r.Group != AnyGroup && !member[r.Group] {
			continue
		}
		for _, pat := range r.Patterns {
			if !seen[pat] {
				seen[pat] = true
				out = append(out, pat)
			}
		}
	}
	sort.Strings(out)
	return out
}

// Relevant filters groups down to those the policy mentions. Storing only these
// keeps session cookies small for users who belong to many groups.
func (p Policy) Relevant(groups []string) []string {
	named := map[string]bool{}
	for _, r := range p.Rules {
		named[r.Group] = true
	}
	var out []string
	for _, g := range groups {
		if named[g] {
			out = append(out, g)
		}
	}
	return out
}

// Allowed reports whether key matches any of patterns.
func Allowed(patterns []string, key string) bool {
	for _, pat := range patterns {
		if Match(pat, key) {
			return true
		}
	}
	return false
}

// Match reports whether s matches the glob pattern (see package doc).
func Match(pattern, s string) bool {
	// Iterative matcher with single-star backtracking; linear in practice.
	p, i := 0, 0
	starP, starI := -1, 0
	for i < len(s) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			starP, starI = p, i
			p++
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == s[i]):
			p++
			i++
		case starP >= 0:
			p = starP + 1
			starI++
			i = starI
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

// ServerPattern converts a pattern to the server's glob dialect, escaping the
// characters that the server would otherwise treat specially.
func ServerPattern(pattern string) string {
	var b strings.Builder
	for i := 0; i < len(pattern); i++ {
		switch c := pattern[i]; c {
		case '[', ']', '\\', '^':
			b.WriteByte('\\')
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}
