package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp/syntax"
	"slices"
	"sort"
	"strings"
	"unicode"

	"github.com/benheise/geophone/sidecar/internal/detect"
	"github.com/benheise/geophone/sidecar/internal/har"
)

// fieldMinConfirmed is how many distinct confirmed hosts basis "field" needs.
const fieldMinConfirmed = 2

// FieldResult is one technology's field-test record in field.json. Counts
// are distinct hosts; host names and addresses are never stored.
type FieldResult struct {
	Confirmed     int      `json:"confirmed"`      // detected; identified as the product independently
	Missed        int      `json:"missed"`         // identified independently; not detected
	FalsePositive int      `json:"false_positive"` // detected; a person said it isn't the product
	Unconfirmed   int      `json:"unconfirmed"`    // detected on a host found by our own markers only
	NotDetected   int      `json:"not_detected"`   // found by our own markers; not detected
	Versions      []string `json:"versions,omitempty"`
	Sources       []string `json:"sources,omitempty"` // search engines the hosts came from
	Oracles       []string `json:"oracles,omitempty"` // how confirmed hosts were identified
	Last          string   `json:"last,omitempty"`
}

// Field is fingerprints/field.json, written by scripts/fingerprint-field.py.
type Field struct {
	Note  string                 `json:"_note"`
	Techs map[string]FieldResult `json:"techs"`
}

func loadField(path string) (*Field, error) {
	f := &Field{Techs: map[string]FieldResult{}}
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return f, nil
	}
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if f.Techs == nil {
		f.Techs = map[string]FieldResult{}
	}
	return f, nil
}

// searchLiterals returns whole phrases of which every match of pattern
// contains one, for search-engine queries: adjacent literals are joined and
// small alternations expanded ("Foo (?:Admin|Console)" gives "Foo Admin" and
// "Foo Console", where the prefilter's literals would be "Admin" and
// "Console"). Phrases are lower-cased where the pattern ignores case; nil
// means no phrase of 3 characters or more.
func searchLiterals(pattern string) []string {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	const maxSet = 16
	shortest := func(set []string) int {
		n := 1 << 30
		for _, s := range set {
			n = min(n, len(s))
		}
		return n
	}
	better := func(a, b []string) []string {
		if b == nil || (a != nil && shortest(a) > shortest(b)) {
			return a
		}
		return b
	}
	// exact returns every string n matches when that is a small finite set.
	var exact func(*syntax.Regexp) ([]string, bool)
	exact = func(n *syntax.Regexp) ([]string, bool) {
		switch n.Op {
		case syntax.OpLiteral:
			s := string(n.Rune)
			if n.Flags&syntax.FoldCase != 0 {
				s = strings.ToLower(s)
			}
			return []string{s}, true
		case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText,
			syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
			return []string{""}, true
		case syntax.OpCapture:
			return exact(n.Sub[0])
		case syntax.OpCharClass:
			// [Ff] is one letter either case; [._-] ends a phrase (expanding
			// it would only multiply near-identical phrases).
			all := classChars(n)
			return all, len(all) == 1
		case syntax.OpAlternate:
			var all []string
			for _, c := range n.Sub {
				set, ok := exact(c)
				if c.Op == syntax.OpCharClass {
					// The parser turns ECAcc|ECS|ECD into EC(?:Acc|[DS]).
					set = classChars(c)
					ok = len(set) > 0
				}
				if !ok || len(all)+len(set) > maxSet {
					return nil, false
				}
				all = append(all, set...)
			}
			single := true
			for _, a := range all {
				single = single && len(a) < 2
			}
			if single && len(all) > 1 { // (?:a|b): treat like a character class
				return nil, false
			}
			return all, true
		case syntax.OpConcat:
			out := []string{""}
			for _, c := range n.Sub {
				set, ok := exact(c)
				if !ok || len(out)*len(set) > maxSet {
					return nil, false
				}
				var next []string
				for _, a := range out {
					for _, b := range set {
						next = append(next, a+b)
					}
				}
				out = next
			}
			return out, true
		}
		return nil, false
	}
	// required returns the best set of phrases every match contains one of.
	var required func(*syntax.Regexp) []string
	required = func(n *syntax.Regexp) []string {
		if set, ok := exact(n); ok {
			if shortest(set) >= 3 {
				return set
			}
			return nil
		}
		switch n.Op {
		case syntax.OpCapture, syntax.OpPlus:
			return required(n.Sub[0])
		case syntax.OpRepeat:
			if n.Min >= 1 {
				return required(n.Sub[0])
			}
		case syntax.OpAlternate:
			var all []string
			for _, c := range n.Sub {
				set := required(c)
				if set == nil {
					return nil
				}
				all = append(all, set...)
			}
			return all
		case syntax.OpConcat:
			// Join runs of exactly-known pieces; anything else ends a run.
			var best []string
			run := []string{""}
			flush := func() {
				if shortest(run) >= 3 {
					best = better(run, best)
				}
				run = []string{""}
			}
			for _, c := range n.Sub {
				set, ok := exact(c)
				if ok && len(run)*len(set) <= maxSet {
					var next []string
					for _, a := range run {
						for _, b := range set {
							next = append(next, a+b)
						}
					}
					run = next
					continue
				}
				flush()
				if ok {
					run = set // too many combinations with the run before: start afresh
				} else {
					best = better(required(c), best)
				}
			}
			flush()
			return best
		}
		return nil
	}
	return required(re)
}

// classChars lists the characters of a small class (case pairs merged), or
// nil for a class of more than four.
func classChars(n *syntax.Regexp) []string {
	var runes []rune
	for i := 0; i+1 < len(n.Rune); i += 2 {
		for r := n.Rune[i]; r <= n.Rune[i+1]; r++ {
			if len(runes) == 8 {
				return nil
			}
			runes = append(runes, r)
		}
	}
	in := map[rune]bool{}
	for _, r := range runes {
		in[r] = true
	}
	seen := map[string]bool{}
	var all []string
	for _, r := range runes {
		c := string(r)
		if lo, up := unicode.ToLower(r), unicode.ToUpper(r); lo != up && in[lo] && in[up] {
			c = string(lo) // [Ff]
		}
		if !seen[c] {
			seen[c] = true
			all = append(all, c)
		}
	}
	if len(all) > 4 {
		return nil
	}
	return all
}

type planRule struct {
	In          string   `json:"in"`
	Key         string   `json:"key,omitempty"`
	Match       string   `json:"match,omitempty"`
	VersionOnly bool     `json:"version_only,omitempty"`
	Literals    []string `json:"literals,omitempty"`     // every match contains one of these
	KeyLiterals []string `json:"key_literals,omitempty"` // the same for a cookie rule's name regex
}

type planTech struct {
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Category string     `json:"category"`
	Basis    string     `json:"basis"`
	Website  string     `json:"website,omitempty"`
	CPE      []string   `json:"cpe,omitempty"`
	Implies  []string   `json:"implies,omitempty"`
	Rules    []planRule `json:"rules"`
}

// fieldPlan prints the technologies of the given bases with their rules and
// required literals, for the field-test script.
func fieldPlan(dbPath, bases string, w io.Writer) error {
	db, err := loadDB(dbPath)
	if err != nil {
		return err
	}
	want := map[string]bool{}
	for _, b := range strings.Split(bases, ",") {
		if b = strings.TrimSpace(b); b != "" {
			want[b] = true
		}
	}
	out := struct {
		Techs []planTech `json:"techs"`
	}{Techs: []planTech{}}
	for _, t := range db.Techs {
		if !want["all"] && !want[t.Basis] {
			continue
		}
		p := planTech{ID: t.ID, Name: t.Name, Category: t.Category, Basis: t.Basis, Website: t.Website, CPE: t.CPE, Implies: t.Implies, Rules: []planRule{}}
		for _, r := range t.Rules {
			pr := planRule{In: r.In, Key: r.Key, Match: r.Match, VersionOnly: r.VersionOnly}
			if r.Match != "" {
				pr.Literals = searchLiterals(r.Match)
			}
			if r.In == "cookie" {
				pr.KeyLiterals = searchLiterals(r.Key)
			}
			p.Rules = append(p.Rules, pr)
		}
		out.Techs = append(out.Techs, p)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", " ")
	return enc.Encode(out)
}

type harDetection struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Version  string   `json:"version,omitempty"`
	Versions []string `json:"versions,omitempty"` // every distinct version seen, when more than one
	Via      string   `json:"via"`
	URL      string   `json:"url"`
	Implied  bool     `json:"implied,omitempty"`
	Hits     int      `json:"hits"`         // responses it was detected in
	At       []harHit `json:"at,omitempty"` // which ones, unless it was only implied
}

// harHit is a response that shows a technology. Responses that differ in
// nothing but their path are listed once.
type harHit struct {
	URL     string   `json:"url"` // of the first one
	Status  int      `json:"status"`
	In      []string `json:"in"` // the kinds of rule that matched
	Via     string   `json:"via"`
	Version string   `json:"version,omitempty"`
	Hits    int      `json:"hits"`
}

// maxAt is how many responses are listed for a technology.
const maxAt = 100

func (d *harDetection) at(u *url.URL, status int, det detect.Detection) {
	for i := range d.At {
		h := &d.At[i]
		same := h.Status == status && h.Version == det.Version && slices.Equal(h.In, det.In)
		if same && slices.Contains(h.In, "url") {
			same = h.URL == u.String()
		} else if same {
			o, err := url.Parse(h.URL)
			same = err == nil && o.Host == u.Host
		}
		if same {
			h.Hits++
			return
		}
	}
	if len(d.At) < maxAt {
		d.At = append(d.At, harHit{URL: u.String(), Status: status, In: det.In, Via: det.Via, Version: det.Version, Hits: 1})
	}
}

type harReport struct {
	File       string         `json:"file"`
	Entries    int            `json:"entries"`
	Skipped    int            `json:"skipped"`
	Detections []harDetection `json:"detections"`
}

// scanHAR runs the database over every response in a HAR document and
// merges the detections: a version found later refines a shorter one
// ("11" -> "11.4.2"); different versions are all listed.
func scanHAR(db *detect.TechDB, r io.Reader) (harReport, error) {
	var doc har.Log
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return harReport{}, err
	}
	rep := harReport{Entries: len(doc.Log.Entries), Detections: []harDetection{}}
	found := map[string]*harDetection{}
	last := map[string]int{} // the response a technology was last counted for
	var order []string
	for i := range doc.Log.Entries {
		m, err := doc.Log.Entries[i].Message(maxBody)
		if err != nil {
			rep.Skipped++
			continue
		}
		for _, d := range db.Fingerprint(m) {
			h := found[d.Tech.ID]
			if h == nil {
				h = &harDetection{ID: d.Tech.ID, Name: d.Tech.Name, Version: d.Version, Via: d.Via, URL: m.URL.String(), Implied: d.Implied}
				found[d.Tech.ID] = h
				order = append(order, d.Tech.ID)
			}
			if last[d.Tech.ID] != i+1 { // two versions in one response are two detections
				last[d.Tech.ID] = i + 1
				h.Hits++
			}
			if !d.Implied {
				h.Implied = false
				h.at(m.URL, m.Status, d)
			}
			if d.Version == "" {
				continue
			}
			switch {
			case h.Version == "" || strings.HasPrefix(d.Version, h.Version+"."):
				h.Version, h.Via, h.URL = d.Version, d.Via, m.URL.String()
			case d.Version != h.Version && !strings.HasPrefix(h.Version, d.Version+"."):
				if !slices.Contains(h.Versions, d.Version) {
					h.Versions = append(h.Versions, d.Version)
				}
			}
		}
	}
	for _, id := range order {
		h := found[id]
		if len(h.Versions) > 0 {
			if !slices.Contains(h.Versions, h.Version) {
				h.Versions = append(h.Versions, h.Version)
			}
			sort.Strings(h.Versions)
		}
		rep.Detections = append(rep.Detections, *h)
	}
	return rep, nil
}

func harScan(dbPath string, files []string, w io.Writer) error {
	if len(files) == 0 {
		return fmt.Errorf("har: name one or more HAR files")
	}
	db, err := loadDB(dbPath)
	if err != nil {
		return err
	}
	var out []harReport
	for _, name := range files {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		rep, err := scanHAR(db, f)
		f.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		rep.File = name
		out = append(out, rep)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", " ")
	return enc.Encode(out)
}
