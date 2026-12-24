package detect

import (
	"regexp"
	"strings"
)

// litRegexp is a regular expression with the literals every match must
// contain (requiredLiterals, which the fingerprint engine uses the same
// way). Go's regexp has no fast path for a pattern that starts with \b, ^
// or an alternation: it walks the whole text at tens of megabytes a second.
// Looking for the literals first with strings.Contains costs a fraction of
// that, and nearly every response holds none of them. The Find methods below
// return what the regexp would for a text it cannot match (nil).
type litRegexp struct {
	*regexp.Regexp
	lits []litReq
}

func mustLitRegexp(pattern string) *litRegexp {
	return &litRegexp{Regexp: regexp.MustCompile(pattern), lits: requiredLiterals(pattern)}
}

// canMatch reports whether text holds one of the literals a match needs.
// Without a usable literal, or with a case-insensitive one, it says yes.
func (r *litRegexp) canMatch(text string) bool {
	if len(r.lits) == 0 {
		return true
	}
	for _, l := range r.lits {
		if l.fold || strings.Contains(text, l.s) {
			return true
		}
	}
	return false
}

func (r *litRegexp) FindStringIndex(s string) []int {
	if !r.canMatch(s) {
		return nil
	}
	return r.Regexp.FindStringIndex(s)
}

func (r *litRegexp) FindStringSubmatch(s string) []string {
	if !r.canMatch(s) {
		return nil
	}
	return r.Regexp.FindStringSubmatch(s)
}

func (r *litRegexp) FindAllString(s string, n int) []string {
	if !r.canMatch(s) {
		return nil
	}
	return r.Regexp.FindAllString(s, n)
}

func (r *litRegexp) FindAllStringSubmatchIndex(s string, n int) [][]int {
	if !r.canMatch(s) {
		return nil
	}
	return r.Regexp.FindAllStringSubmatchIndex(s, n)
}

func (r *litRegexp) FindAllStringSubmatch(s string, n int) [][]string {
	if !r.canMatch(s) {
		return nil
	}
	return r.Regexp.FindAllStringSubmatch(s, n)
}
