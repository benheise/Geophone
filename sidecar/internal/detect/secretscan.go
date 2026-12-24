package detect

// How the secrets scan stays affordable. Go has no fast path for a regexp
// that begins with a class or a word boundary: it walks the text at a few
// megabytes a second, and does so again for each rule whose keyword the text
// has. But the matches of nearly every rule hold a word of a short list
// ("okta", "ghp_", "key" or "token"), at a limited distance from where they
// begin. So one pass over the text finds the words of all rules, and a rule's
// regexp runs only where what follows the word fits.

import (
	"regexp"
	"regexp/syntax"
	"slices"
	"unicode"
	"unicode/utf8"
)

// plan is how to find a rule's matches without its regexp reading the whole
// text.
type plan struct {
	words  []string       // every match has one of these (in lower case),
	run    *charRun       // or, where there are none, this,
	before int            // after at most this many bytes of its own,
	rest   *regexp.Regexp // and from the word on, it matches this,
	after  int            // for which it needs at most this many bytes (0: all)
	next   *regexp.Regexp // the rule's regexp as group 1, after one character or more
}

// charRun is a number of characters of a kind, or more: 15 digits.
type charRun struct {
	least int
	class [256]bool
}

// ſ and the Kelvin sign: a regexp that ignores case takes them for s and k.
// A text with one of them is not read by plan.
const longS, kelvin = '\u017f', '\u212a'

const (
	maxWords  = 64   // in a plan
	maxBefore = 1000 // bytes
	minRun    = 10
)

// planFor returns the plan for a pattern, or nil if there is none.
func planFor(pattern string) *plan {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil || has(re, syntax.OpBeginText) {
		return nil
	}
	alternatives := []*syntax.Regexp{re}
	if re.Op == syntax.OpAlternate {
		alternatives = re.Sub
	}
	p := &plan{}
	rest := &syntax.Regexp{Op: syntax.OpAlternate}
	for _, a := range alternatives {
		parts := inline(a, nil)
		var words []string
		at, before, sum := 0, 0, 0
		for i, part := range parts {
			if w, _ := beginnings(parts[i:]); shortest(w) > max(2, shortest(words)) {
				words, at, before = w, i, sum
			} else if r := runOf(part); words == nil && r != nil && p.run == nil && len(alternatives) == 1 {
				p.run, at, before = r, i, sum
			}
			n := width(part)
			if n < 0 || sum+n > maxBefore {
				break
			}
			sum += n
		}
		if words != nil {
			p.run = nil
		} else if p.run == nil {
			return nil
		}
		p.words = append(p.words, words...)
		p.before = max(p.before, before)
		rest.Sub = append(rest.Sub, &syntax.Regexp{Op: syntax.OpConcat, Sub: parts[at:]})
	}
	if n := width(rest); n >= 0 {
		p.after = n + utf8.UTFMax // what comes next, for \b and $
	}
	if p.rest, err = regexp.Compile(`\A(?:` + rest.String() + `)`); err != nil {
		return nil
	}
	if p.next, err = regexp.Compile(`(?s:\A..*?)(` + pattern + `)`); err != nil {
		return nil
	}
	return p
}

func runOf(re *syntax.Regexp) *charRun {
	if re.Op != syntax.OpRepeat || re.Min < minRun || re.Sub[0].Op != syntax.OpCharClass {
		return nil
	}
	r := &charRun{least: re.Min}
	class := re.Sub[0].Rune
	for i := 0; i < len(class); i += 2 {
		for c := class[i]; c <= class[i+1]; c++ {
			if c < utf8.RuneSelf {
				r.class[c] = true
			} else if c != longS && c != kelvin {
				return nil
			}
		}
	}
	return r
}

// places returns where such a run of characters begins or goes on.
func (r *charRun) places(text string) (at []int32) {
	n := 0
	for i := range len(text) {
		if !r.class[text[i]] {
			n = 0
		} else if n++; n >= r.least {
			at = append(at, int32(i-r.least+1)) // #nosec G115 -- maxScan
		}
	}
	return at
}

func has(re *syntax.Regexp, op syntax.Op) bool {
	return re.Op == op || slices.ContainsFunc(re.Sub, func(sub *syntax.Regexp) bool { return has(sub, op) })
}

func shortest(words []string) int {
	if len(words) == 0 {
		return 0
	}
	n := len(words[0])
	for _, w := range words {
		n = min(n, len(w))
	}
	return n
}

// inline lists what a regexp matches one after the other, with its groups
// opened.
func inline(re *syntax.Regexp, parts []*syntax.Regexp) []*syntax.Regexp {
	if re.Op == syntax.OpConcat || re.Op == syntax.OpCapture {
		for _, sub := range re.Sub {
			parts = inline(sub, parts)
		}
		return parts
	}
	return append(parts, re)
}

// beginnings returns a list of strings, in lower case, such that whatever
// the parts match begins with one of them. whole means that it is one of
// them. The list {""} says nothing.
func beginnings(parts []*syntax.Regexp) (words []string, whole bool) {
	words = []string{""}
	for _, p := range parts {
		next, all := beginningsOf(p)
		if len(words)*len(next) > maxWords || len(next) > 8 && shortest(words) >= 3 {
			return words, false // more words, but not much better ones
		}
		var longer []string
		for _, a := range words {
			for _, b := range next {
				longer = append(longer, a+b)
			}
		}
		slices.Sort(longer)
		words = slices.Compact(longer)
		if !all {
			return words, false
		}
	}
	return words, true
}

func beginningsOf(re *syntax.Regexp) (words []string, whole bool) {
	unknown := []string{""} // also of \b, which needs the character before
	switch re.Op {
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpEndText:
		return []string{""}, true
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			if r >= utf8.RuneSelf {
				return unknown, false
			}
		}
		return []string{asciiLower(string(re.Rune))}, true
	case syntax.OpCharClass:
		for i := 0; i < len(re.Rune); i += 2 {
			for r := re.Rune[i]; r <= re.Rune[i+1]; r++ {
				if r == longS || r == kelvin {
					continue
				}
				if r >= utf8.RuneSelf {
					return unknown, false
				}
				words = append(words, asciiLower(string(r)))
			}
		}
		slices.Sort(words)
		if words = slices.Compact(words); len(words) == 0 || len(words) > maxWords {
			return unknown, false
		}
		return words, true
	case syntax.OpConcat, syntax.OpCapture:
		return beginnings(re.Sub)
	case syntax.OpAlternate:
		whole = true
		for _, sub := range re.Sub {
			w, all := beginningsOf(sub)
			words, whole = append(words, w...), whole && all
		}
		if len(words) > maxWords {
			return unknown, false
		}
		slices.Sort(words)
		return slices.Compact(words), whole
	case syntax.OpQuest:
		words, whole = beginningsOf(re.Sub[0])
		return append(words, ""), whole
	case syntax.OpPlus:
		words, _ = beginningsOf(re.Sub[0])
		return words, false
	case syntax.OpRepeat:
		n := min(re.Min, 8)
		words, whole = beginnings(slices.Repeat(re.Sub[:1], n))
		return words, whole && n == re.Max
	}
	return unknown, false
}

// width returns the most bytes a regexp can match, or -1 if there is no
// limit.
func width(re *syntax.Regexp) int {
	switch re.Op {
	case syntax.OpLiteral:
		n := 0
		for _, r := range re.Rune {
			w := utf8.RuneLen(r)
			if re.Flags&syntax.FoldCase != 0 {
				for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
					w = max(w, utf8.RuneLen(f))
				}
			}
			n += w
		}
		return n
	case syntax.OpCharClass:
		if len(re.Rune) == 0 {
			return 0
		}
		return utf8.RuneLen(re.Rune[len(re.Rune)-1]) // they are in order
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return utf8.UTFMax
	case syntax.OpConcat, syntax.OpCapture, syntax.OpAlternate, syntax.OpQuest, syntax.OpRepeat:
		n := 0
		for _, sub := range re.Sub {
			w := width(sub)
			if w < 0 {
				return -1
			}
			if re.Op == syntax.OpAlternate {
				n = max(n, w)
			} else {
				n += w
			}
		}
		if re.Op == syntax.OpRepeat {
			if re.Max < 0 {
				return -1
			}
			n *= re.Max
		}
		return n
	case syntax.OpStar, syntax.OpPlus:
		return -1
	}
	return 0 // the assertions
}

// lookup reads a text in lower case. It returns, for each rule, whether the
// text has one of its keywords, and where the words of its plan are.
func (sr *SecretRules) lookup(lower string) (named []bool, at [][]int32) {
	named, at = make([]bool, len(sr.rules)), make([][]int32, len(sr.rules))
	sr.words.each(lower, func(id, i int) {
		rule := id / 2
		if id%2 == 0 {
			named[rule] = true
		} else if n := len(at[rule]); n == 0 || at[rule][n-1] != int32(i) { // #nosec G115 -- maxScan
			at[rule] = append(at[rule], int32(i)) // #nosec G115 -- maxScan
		}
	})
	return named, at
}

// secretWords lists the words that lookup looks for: with twice the rule's
// number for a keyword, and one more for a word of its plan.
func secretWords(rules []glRule) map[string][]int {
	ids := map[string][]int{}
	for i := range rules {
		for _, k := range rules[i].Keywords {
			ids[k] = append(ids[k], 2*i)
		}
		if p := rules[i].plan; p != nil {
			for _, w := range p.words {
				ids[w] = append(ids[w], 2*i+1)
			}
		}
	}
	return ids
}

// each calls found with the matches of re in the text, one after the other
// and as FindAllStringSubmatchIndex returns them, until it returns false. at
// is where the text has the words of the plan. more is asked before each run
// of a regexp whether to go on; each returns false if it said no.
func (p *plan) each(re *regexp.Regexp, text string, at []int32, more func() bool, found func(loc []int) bool) bool {
	end := 0 // of the last match
	for _, i := range at {
		i := int(i)
		if i < end {
			continue
		}
		if !more() {
			return false
		}
		rest := text[i:]
		if p.after > 0 && p.after < len(rest) {
			rest = rest[:p.after]
		}
		if !p.rest.MatchString(rest) {
			continue
		}
		// The next match has this word or a later one, so it begins here or
		// after: at the start of a character.
		from := max(end, i-p.before)
		for n := 1; n < utf8.UTFMax && from > end && !utf8.RuneStart(text[from]); n++ {
			from--
		}
		var loc []int
		if from == 0 {
			loc = re.FindStringSubmatchIndex(text)
		} else if loc = p.next.FindStringSubmatchIndex(text[from-1:]); loc != nil {
			loc = loc[2:]
			for g := range loc {
				if loc[g] >= 0 {
					loc[g] += from - 1
				}
			}
		}
		if loc == nil || !found(loc) {
			return true
		}
		end = loc[1]
	}
	return true
}
