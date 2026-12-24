package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"slices"
	"sort"
	"strings"
	"unicode"

	"github.com/benheise/geophone/sidecar/internal/detect"
)

// Verified records which metadata was checked against its source, and when.
type Verified struct {
	Note string            `json:"_note"`
	CPE  map[string]string `json:"cpe"` // cpe:2.3:a:vendor:product -> date checked
	EOL  map[string]string `json:"eol"` // endoflife.date slug -> date
	NPM  map[string]string `json:"npm"` // package name -> date
}

func loadVerified(path string) (*Verified, error) {
	v := &Verified{CPE: map[string]string{}, EOL: map[string]string{}, NPM: map[string]string{}}
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return v, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return v, nil
}

func saveVerified(path string, v *Verified) error {
	v.Note = "Written by fpcheck verify: each CPE was found in the NVD CPE dictionary, each EOL slug at endoflife.date and each npm name in the npm registry on the date given."
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// Categories keep the database consistent; add one here when needed.
var Categories = map[string]bool{
	"Programming language": true, "Runtime": true, "Library": true, "Web server": true, "Reverse proxy": true,
	"Cache": true, "Load balancer": true, "Web framework": true, "JavaScript framework": true,
	"JavaScript library": true, "UI framework": true, "CSS framework": true, "Font library": true,
	"Static site generator": true, "CMS": true, "Blog": true, "Wiki": true, "Forum": true, "E-commerce": true,
	"Learning management": true, "Development tool": true, "CI/CD": true, "Source control": true,
	"Issue tracker": true, "Artifact repository": true, "Code quality": true, "Monitoring": true,
	"Analytics": true, "Tag manager": true, "Marketing": true, "Advertising": true, "Live chat": true,
	"Customer support": true, "Error monitoring": true, "Security": true, "WAF": true,
	"CDN": true, "Script CDN": true, "Hosting": true, "PaaS": true, "Payments": true, "Maps": true,
	"Video player": true, "Rich text editor": true, "Database": true,
	"Search engine": true, "Message broker": true, "Object storage": true, "Container management": true,
	"Orchestration": true, "Secrets management": true, "Service discovery": true, "API gateway": true,
	"Webmail": true, "Mail server": true, "Collaboration": true, "File sharing": true, "Remote access": true,
	"VPN": true, "Network appliance": true, "Firewall": true, "Virtualization": true, "Hosting panel": true,
	"Application server": true, "Business intelligence": true, "Media server": true, "Home automation": true,
	"Password manager": true, "Managed file transfer": true, "Printing": true,
	"Data science": true, "Documentation": true, "Photo gallery": true, "Accessibility": true,
	"Cookie consent": true, "A/B testing": true, "Feature flags": true, "Fonts": true, "Comments": true,
	"Workflow automation": true, "Storage appliance": true, "IT management": true, "ERP": true, "CRM": true,
	"Help desk": true, "Status page": true, "Development server": true, "Low-code": true,
	"Website builder": true, "API documentation": true, "DevOps platform": true, "Application delivery": true,
	"Database administration": true, "DNS filtering": true, "Notebook server": true, "Identity provider": true,
}

var idRe = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

func lintFiles(db, verified, field, probes, corpus string) ([]string, error) {
	f, err := os.Open(db)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	tdb, err := detect.ParseTechDB(f)
	if err != nil {
		return nil, err
	}
	v, err := loadVerified(verified)
	if err != nil {
		return nil, err
	}
	fr, err := loadField(field)
	if err != nil {
		return nil, err
	}
	ps, err := loadProbes(probes)
	if err != nil {
		return nil, err
	}
	cases, err := detect.LoadCorpus(filepath.Join(corpus, "lab"))
	if err != nil {
		return nil, err
	}
	return append(lint(tdb, v, fr), lintBasis(tdb, ps, cases)...), nil
}

// lintBasis returns the technologies whose basis nothing backs: "npm" needs a
// probe, "lab" a page from a running copy.
func lintBasis(db *detect.TechDB, probes []Probe, lab map[string]*detect.CorpusCase) []string {
	var out []string
	backed := map[string]map[string]bool{"npm": {}, "lab": {}}
	for _, p := range probes {
		backed["npm"][p.Tech] = true
		if db.Tech(p.Tech) == nil {
			out = append(out, p.Tech+": in "+probesPath+" but not in the database")
		}
	}
	for _, c := range lab {
		for id, want := range c.Expect {
			if want != "-" {
				backed["lab"][id] = true
			}
		}
	}
	for _, t := range db.Techs {
		switch {
		case t.Basis == "npm" && !backed["npm"][t.ID]:
			out = append(out, t.ID+": basis npm needs a probe in "+probesPath)
		case t.Basis == "lab" && !backed["lab"][t.ID]:
			out = append(out, t.ID+": basis lab needs a page in "+corpusDir+"/lab that expects it")
		}
	}
	sort.Strings(out)
	return out
}

// lint returns the problems ParseTechDB doesn't catch.
func lint(db *detect.TechDB, v *Verified, f *Field) []string {
	var out []string
	add := func(id, format string, a ...any) { out = append(out, id+": "+fmt.Sprintf(format, a...)) }
	for id := range f.Techs {
		if db.Tech(id) == nil {
			add(id, "in %s but not in the database", fieldPath)
		}
	}
	implied := map[string]bool{}
	for _, t := range db.Techs {
		for _, id := range t.Implies {
			implied[id] = true
		}
	}
	prev := ""
	for _, t := range db.Techs {
		if !idRe.MatchString(t.ID) {
			add(t.ID, "id must be lower-case words joined by hyphens")
		}
		if t.ID < prev {
			add(t.ID, "out of order (entries are sorted by id; after %s)", prev)
		}
		prev = t.ID
		if !Categories[t.Category] {
			add(t.ID, "unknown category %q (see Categories in cmd/fpcheck/lint.go)", t.Category)
		}
		if t.Website != "" && !strings.HasPrefix(t.Website, "https://") {
			add(t.ID, "website must be https")
		}
		if t.Basis == "" {
			add(t.ID, "basis missing (lab, npm, field or docs)")
		}
		if t.Basis == "field" {
			if r, ok := f.Techs[t.ID]; !ok || r.Confirmed < fieldMinConfirmed || r.FalsePositive > 0 {
				add(t.ID, "basis field needs %d or more confirmed hosts and no false positives in %s", fieldMinConfirmed, fieldPath)
			}
		}
		detects := slices.ContainsFunc(t.Rules, func(r detect.TechRule) bool { return !r.VersionOnly })
		if !detects && !implied[t.ID] && t.NPM == "" && t.CDNJS == "" {
			add(t.ID, "no rules but version_only ones, not implied and no package name: it can never be detected")
		}
		for _, c := range t.CPE {
			if v.CPE[c] == "" {
				add(t.ID, "CPE %s not verified (run fpcheck verify)", c)
			}
		}
		if t.EOL != "" && v.EOL[t.EOL] == "" {
			add(t.ID, "EOL slug %s not verified (run fpcheck verify)", t.EOL)
		}
		if t.NPM != "" && v.NPM[t.NPM] == "" {
			add(t.ID, "npm package %s not verified (run fpcheck verify)", t.NPM)
		}
		for _, r := range t.Rules {
			if strings.HasPrefix(r.Match, ".*") || strings.HasPrefix(r.Match, "(?i).*") {
				add(t.ID, "%s rule starts with .* (slow, and adds nothing)", r.In)
			}
			if r.In == "html" || r.In == "js" || r.In == "css" {
				if len(r.Match) < 8 {
					add(t.ID, "%s rule %q is too short to be specific", r.In, r.Match)
				}
			}
			if r.Key != "" && r.In != "header" && r.In != "cookie" && r.In != "meta" {
				add(t.ID, "a %s rule has no use for key %q", r.In, r.Key)
			}
			if r.In == "cookie" && !strings.HasPrefix(strings.TrimPrefix(r.Key, "(?i)"), "^") {
				add(t.ID, "cookie name %q must start with ^, or it matches the end of other names", r.Key)
			}
			if strings.Contains(r.Match, "(?P<") && !strings.Contains(r.Match, "(?P<v>") {
				add(t.ID, "named groups other than v are not used")
			}
			if why := never(r); why != "" {
				add(t.ID, "the %s rule can't match: %s", r.In, why)
			}
		}
	}
	sort.Strings(out)
	return out
}

var headerNameRe = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9a-z-]+$")

// never returns why nothing that a rule reads can match it, or "".
func never(r detect.TechRule) string {
	switch r.In {
	case "header":
		if !headerNameRe.MatchString(r.Key) {
			return fmt.Sprintf("no header is called %q", r.Key)
		}
	case "cookie":
		if !can(r.Key, func(c rune) bool { return c > ' ' && c != ';' && c != '=' }) {
			return "a cookie's name has no space, semicolon or equals sign"
		}
	case "url":
		if !can(r.Match, func(c rune) bool { return c > ' ' && c < 0x7f && c != '#' && c != '"' }) {
			return "an address is sent without its # part, and with spaces and letters beyond ASCII encoded"
		}
	case "title":
		re, err := syntax.Parse(r.Match, syntax.Perl)
		if err != nil || spaceAt(re, false) || spaceAt(re, true) || !can(r.Match, func(c rune) bool { return c == ' ' || !unicode.IsSpace(c) }) {
			return "a title is read without space around it, and with one space for each run of them"
		}
	}
	return ""
}

// can reports whether a regexp can match a text that has only the allowed
// characters.
func can(pattern string, allowed func(rune) bool) bool {
	re, err := syntax.Parse(pattern, syntax.Perl)
	return err == nil && canMatch(re, allowed)
}

func canMatch(re *syntax.Regexp, allowed func(rune) bool) bool {
	sub := func(re *syntax.Regexp) bool { return canMatch(re, allowed) }
	switch re.Op {
	case syntax.OpNoMatch:
		return false
	case syntax.OpLiteral:
		return !slices.ContainsFunc(re.Rune, func(c rune) bool { return !allowed(c) })
	case syntax.OpCharClass:
		for i := 0; i < len(re.Rune); i += 2 {
			for c := re.Rune[i]; c <= min(re.Rune[i+1], re.Rune[i]+0xff); c++ {
				if allowed(c) {
					return true
				}
			}
		}
		return false
	case syntax.OpConcat, syntax.OpCapture, syntax.OpPlus:
		return !slices.ContainsFunc(re.Sub, func(re *syntax.Regexp) bool { return !sub(re) })
	case syntax.OpRepeat:
		return re.Min == 0 || sub(re.Sub[0])
	case syntax.OpAlternate:
		return slices.ContainsFunc(re.Sub, sub)
	}
	return true
}

// spaceAt reports whether a regexp that is tied to the beginning of a text,
// or to its end, wants white space there.
func spaceAt(re *syntax.Regexp, end bool) bool {
	parts := re.Sub
	if re.Op != syntax.OpConcat {
		return re.Op == syntax.OpCapture && spaceAt(parts[0], end)
	}
	tie := syntax.OpBeginText
	if end {
		parts, tie = slices.Clone(parts), syntax.OpEndText
		slices.Reverse(parts)
	}
	return parts[0].Op == tie && len(parts) > 1 && isSpace(parts[1], end)
}

// isSpace reports whether whatever a regexp matches begins, or ends, with
// white space.
func isSpace(re *syntax.Regexp, end bool) bool {
	at := func(n int) int {
		if end {
			return n - 1
		}
		return 0
	}
	switch re.Op {
	case syntax.OpLiteral:
		return unicode.IsSpace(re.Rune[at(len(re.Rune))])
	case syntax.OpCharClass:
		return !canMatch(re, func(c rune) bool { return !unicode.IsSpace(c) })
	case syntax.OpConcat, syntax.OpCapture, syntax.OpPlus:
		return isSpace(re.Sub[at(len(re.Sub))], end)
	case syntax.OpRepeat:
		return re.Min > 0 && isSpace(re.Sub[0], end)
	case syntax.OpAlternate:
		return !slices.ContainsFunc(re.Sub, func(re *syntax.Regexp) bool { return !isSpace(re, end) })
	}
	return false
}
