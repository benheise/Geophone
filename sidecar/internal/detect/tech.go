package detect

// Technology detection: an original ("clean-room") engine and fingerprint
// database. Neither the code nor the data is derived from Wappalyzer,
// webappanalyzer or wappalyzergo: the fingerprints in
// fingerprints/technologies.json were written for this project from vendor
// documentation and the products' documented default behaviour (headers they
// set, cookie names, generator tags, library banners). CPE vendor:product
// names follow the NVD CPE dictionary.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"regexp/syntax"
	"slices"
	"sort"
	"strings"

	"golang.org/x/net/html"
)

// TechRule is one way to recognise a technology.
type TechRule struct {
	In    string `json:"in"`              // header, cookie, meta, title, html, script, url, js, css
	Key   string `json:"key,omitempty"`   // header name, cookie-name regex, meta name
	Match string `json:"match,omitempty"` // regex; a (?P<v>...) group captures the version
	// VersionOnly rules never detect a technology by themselves: they only
	// read its version once another rule found it (for markers several
	// products share, such as Atlassian's ajs-version-number).
	VersionOnly bool `json:"version_only,omitempty"`

	key, match *regexp.Regexp
	lits       []litReq // the match needs one of these: a cheap check first
	id         int      // the rule's number in TechDB.words
}

// Tech is one technology in the database.
type Tech struct {
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Category string     `json:"category"`
	Website  string     `json:"website,omitempty"`
	CPE      []string   `json:"cpe,omitempty"`   // cpe:2.3:a:vendor:product (no version)
	NPM      string     `json:"npm,omitempty"`   // package name for OSV lookups and CDN URLs
	CDNJS    string     `json:"cdnjs,omitempty"` // cdnjs/Google library name, where it isn't the npm name
	EOL      string     `json:"eol,omitempty"`   // endoflife.date product slug
	Implies  []string   `json:"implies,omitempty"`
	Basis    string     `json:"basis,omitempty"` // lab, npm or docs: how the rules were checked
	Rules    []TechRule `json:"rules"`
}

// Bases are how a fingerprint was checked: "lab" (seen in a running copy of
// the product; a fixture is in fingerprints/corpus), "npm" (checked against
// the package as published on npm), "field" (detected on public sites that
// were identified as the product independently; fingerprints/field.json has
// the counts), "docs" (vendor documentation only).
var Bases = map[string]string{
	"lab":   "seen in a running copy of the product",
	"npm":   "checked against the package published on npm",
	"field": "detected on public sites identified as the product independently",
	"docs":  "from vendor documentation",
}

// TechDB is the fingerprint database.
type TechDB struct {
	Meta  map[string]string `json:"_meta"`
	Techs []*Tech           `json:"technologies"`
	byID  map[string]*Tech
	byPkg map[string]*Tech // npm and cdnjs names, for CDN URLs
	// words has the literals of the rules for html, js and css bodies, for
	// each of the three.
	words map[string]*wordIndex
	rules int
}

// LoadTechDB reads and compiles a fingerprint file.
func LoadTechDB(path string) (*TechDB, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseTechDB(f)
}

// ParseTechDB compiles a fingerprint database, rejecting bad entries.
func ParseTechDB(r io.Reader) (*TechDB, error) {
	var db TechDB
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&db); err != nil {
		return nil, fmt.Errorf("fingerprints: %w", err)
	}
	db.byID = map[string]*Tech{}
	db.byPkg = map[string]*Tech{}
	var err error
	for _, t := range db.Techs {
		if t.ID == "" || t.Name == "" || t.Category == "" {
			return nil, fmt.Errorf("fingerprints: entry %+v needs id, name and category", t)
		}
		if db.byID[t.ID] != nil {
			return nil, fmt.Errorf("fingerprints: duplicate id %q", t.ID)
		}
		if _, ok := Bases[t.Basis]; t.Basis != "" && !ok {
			return nil, fmt.Errorf("fingerprints: %s: basis %q is not lab, npm, field or docs", t.ID, t.Basis)
		}
		db.byID[t.ID] = t
		for _, name := range []string{t.NPM, t.CDNJS} {
			if name == "" {
				continue
			}
			if o := db.byPkg[name]; o != nil {
				return nil, fmt.Errorf("fingerprints: %s and %s both claim package %q", o.ID, t.ID, name)
			}
			db.byPkg[name] = t
		}
		for _, c := range t.CPE {
			if !strings.HasPrefix(c, "cpe:2.3:a:") && !strings.HasPrefix(c, "cpe:2.3:o:") && !strings.HasPrefix(c, "cpe:2.3:h:") {
				return nil, fmt.Errorf("fingerprints: %s: CPE %q is not cpe:2.3:[aoh]:vendor:product", t.ID, c)
			}
			if strings.Count(c, ":") != 4 {
				return nil, fmt.Errorf("fingerprints: %s: CPE %q must stop at the product (no version)", t.ID, c)
			}
		}
		for i := range t.Rules {
			r := &t.Rules[i]
			switch r.In {
			case "header", "meta":
				if r.Key == "" {
					return nil, fmt.Errorf("fingerprints: %s: a %s rule needs key", t.ID, r.In)
				}
				r.Key = strings.ToLower(r.Key)
			case "cookie":
				if r.Key == "" {
					return nil, fmt.Errorf("fingerprints: %s: a cookie rule needs key (a regex on the name)", t.ID)
				}
				if r.key, err = regexp.Compile(r.Key); err != nil {
					return nil, fmt.Errorf("fingerprints: %s: cookie key: %w", t.ID, err)
				}
			case "title", "html", "script", "url", "js", "css":
				if r.Match == "" {
					return nil, fmt.Errorf("fingerprints: %s: a %s rule needs match", t.ID, r.In)
				}
			default:
				return nil, fmt.Errorf("fingerprints: %s: unknown rule type %q", t.ID, r.In)
			}
			if r.Match != "" {
				if r.match, err = regexp.Compile(r.Match); err != nil {
					return nil, fmt.Errorf("fingerprints: %s: %w", t.ID, err)
				}
				if r.match.MatchString("") {
					return nil, fmt.Errorf("fingerprints: %s: %s rule %q matches anything", t.ID, r.In, r.Match)
				}
				r.lits = requiredLiterals(r.Match)
			}
			if r.VersionOnly && !strings.Contains(r.Match, "(?P<v>") {
				return nil, fmt.Errorf("fingerprints: %s: a version_only rule must capture a version", t.ID)
			}
		}
	}
	ids := map[string]map[string][]int{"html": {}, "js": {}, "css": {}}
	for _, t := range db.Techs {
		for _, id := range t.Implies {
			if db.byID[id] == nil {
				return nil, fmt.Errorf("fingerprints: %s implies unknown %q", t.ID, id)
			}
		}
		for i := range t.Rules {
			r := &t.Rules[i]
			r.id = db.rules
			db.rules++
			for _, l := range r.lits {
				if words := ids[r.In]; words != nil && !l.fold {
					words[l.s] = append(words[l.s], r.id)
				}
			}
		}
	}
	db.words = map[string]*wordIndex{}
	for in, words := range ids {
		db.words[in] = newWordIndex(words)
	}
	return &db, nil
}

// litReq is a literal a match must contain; fold means it is
// case-insensitive and was lower-cased.
type litReq struct {
	s    string
	fold bool
}

// requiredLiterals finds literals of which every match must contain at least
// one (each 3 characters or more), so a rule can be skipped with
// strings.Contains before the regexp runs. Alternations give one literal per
// branch; nil means no usable literal.
func requiredLiterals(pattern string) []litReq {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	shortest := func(set []litReq) int {
		n := 1 << 30
		for _, l := range set {
			n = min(n, len(l.s))
		}
		return n
	}
	var walk func(*syntax.Regexp) []litReq
	walk = func(n *syntax.Regexp) []litReq {
		switch n.Op {
		case syntax.OpLiteral:
			l := litReq{s: string(n.Rune), fold: n.Flags&syntax.FoldCase != 0}
			if l.fold {
				l.s = strings.ToLower(l.s)
			}
			if len(l.s) < 3 {
				return nil
			}
			return []litReq{l}
		case syntax.OpConcat:
			var best []litReq
			for _, c := range n.Sub {
				if set := walk(c); set != nil && (best == nil || shortest(set) > shortest(best)) {
					best = set
				}
			}
			return best
		case syntax.OpCapture, syntax.OpPlus:
			return walk(n.Sub[0])
		case syntax.OpRepeat:
			if n.Min >= 1 {
				return walk(n.Sub[0])
			}
		case syntax.OpAlternate:
			var all []litReq
			for _, c := range n.Sub {
				set := walk(c)
				if set == nil {
					return nil // one branch can match without a literal
				}
				all = append(all, set...)
			}
			return all
		}
		return nil
	}
	return walk(re.Simplify())
}

// usePrefilter is switched off only by the benchmark that measures it.
var usePrefilter = true

// npmVersion matches the versions npm publishes. On a CDN for npm packages
// anything else (@5, @5.3, @^5, @latest) stands for the newest version it
// covers, which the URL doesn't tell.
var npmVersion = regexp.MustCompile(`^\d+\.\d+\.\d+(?:[-+][\w.+-]+)?$`)

// cdnURL reads the package and version from a script or stylesheet URL on
// a public CDN: jsDelivr, unpkg and esm.sh (npm names), cdnjs and Google
// Hosted Libraries (library names; Google has aliases such as jquery/3).
var cdnURL = []struct{ url, version *regexp.Regexp }{
	{regexp.MustCompile(`^(?:https?:)?//(?:cdn|fastly|gcore)\.jsdelivr\.net/npm/(?P<pkg>` + npmName + `)(?:@(?P<v>[^/?#]+))?(?:[/?#]|$)`), npmVersion},
	{regexp.MustCompile(`^(?:https?:)?//unpkg\.com/(?P<pkg>` + npmName + `)(?:@(?P<v>[^/?#]+))?(?:[/?#]|$)`), npmVersion},
	{regexp.MustCompile(`^(?:https?:)?//esm\.sh/(?:v\d+/)?(?P<pkg>` + npmName + `)(?:@(?P<v>[^/?#&]+))?(?:[/?#&]|$)`), npmVersion},
	{regexp.MustCompile(`^(?:https?:)?//cdnjs\.cloudflare\.com/ajax/libs/(?P<pkg>[\w.-]+)/(?P<v>[0-9][\w.+-]*)/`), versionRe},
	{regexp.MustCompile(`^(?:https?:)?//ajax\.googleapis\.com/ajax/libs/(?P<pkg>[\w.-]+)/(?P<v>[0-9][\w.+-]*)/`), regexp.MustCompile(`\.`)},
}

const npmName = `(?:@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*`

// fromCDN returns the library that a CDN's URL is for, and its version if
// the URL has it.
func (db *TechDB) fromCDN(u string) (*Tech, string) {
	for _, c := range cdnURL {
		m := c.url.FindStringSubmatch(u)
		if m == nil {
			continue
		}
		pkg, v := m[c.url.SubexpIndex("pkg")], m[c.url.SubexpIndex("v")]
		if !c.version.MatchString(v) || !versionRe.MatchString(v) {
			v = ""
		}
		return db.byPkg[strings.ToLower(pkg)], v
	}
	return nil, ""
}

// Tech returns a technology by ID.
func (db *TechDB) Tech(id string) *Tech { return db.byID[id] }

// Detection is one technology found in a message.
type Detection struct {
	Tech    *Tech
	Version string
	Via     string   // what matched, for the evidence field
	In      []string // the kinds of rule that matched, "cdn" for the URL of a public CDN; none if implied
	Implied bool
}

var versionRe = regexp.MustCompile(`^[0-9][0-9A-Za-z.+_-]{0,31}$`)

func captureVersion(re *regexp.Regexp, s string) (bool, string) {
	m := re.FindStringSubmatch(s)
	if m == nil {
		return false, ""
	}
	if i := re.SubexpIndex("v"); i > 0 && i < len(m) {
		return true, m[i]
	}
	return true, ""
}

func applyRule(r *TechRule, text string) (bool, string) {
	if r.match == nil {
		return true, ""
	}
	ok, v := captureVersion(r.match, text)
	if !versionRe.MatchString(v) {
		v = ""
	}
	return ok, v
}

// pageFacts is what the engine extracts from a message once. A message has
// one of html, js and css, or none.
type pageFacts struct {
	headers map[string][]string
	cookies map[string]string
	meta    map[string][]string
	scripts []string
	links   []string // stylesheet and preload hrefs
	title   string   // text of the first <title>
	html    string
	js      string
	css     string
	url     string
	has     []bool // by rule: the body has one of its literals
	lower   string // the body in lower case, made on first use
}

// mayMatch reports whether the body holds a literal that the rule needs.
func (f *pageFacts) mayMatch(r *TechRule, body string) bool {
	if len(r.lits) == 0 || f.has[r.id] {
		return true
	}
	for _, l := range r.lits {
		if !l.fold {
			continue
		}
		if f.lower == "" {
			// A regexp that ignores case takes ſ for an s; ToLower keeps it.
			f.lower = strings.ReplaceAll(strings.ToLower(body), "ſ", "s")
		}
		if strings.Contains(f.lower, l.s) {
			return true
		}
	}
	return false
}

func cookieNames(h http.Header, req http.Header) map[string]string {
	out := map[string]string{}
	for _, sc := range h.Values("Set-Cookie") {
		nv := strings.SplitN(strings.SplitN(sc, ";", 2)[0], "=", 2)
		if len(nv) == 2 {
			out[strings.TrimSpace(nv[0])] = strings.TrimSpace(nv[1])
		}
	}
	for _, line := range req.Values("Cookie") {
		for _, part := range strings.Split(line, ";") {
			nv := strings.SplitN(part, "=", 2)
			if len(nv) == 2 {
				out[strings.TrimSpace(nv[0])] = strings.TrimSpace(nv[1])
			}
		}
	}
	return out
}

func extractHTML(body string) (meta map[string][]string, scripts, links []string, title string) {
	meta = map[string][]string{}
	z := html.NewTokenizer(strings.NewReader(body))
	seenTitle := false
	svg := 0 // how deep in <svg>, whose <title> is an image's
	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			return
		case html.EndTagToken:
			if name, _ := z.TagName(); string(name) == "svg" {
				svg = max(0, svg-1)
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttr := z.TagName()
			if string(name) == "svg" && tt == html.StartTagToken {
				svg++
			}
			if string(name) == "title" && !seenTitle && svg == 0 {
				seenTitle = true
				if z.Next() == html.TextToken {
					title = strings.Join(strings.Fields(string(z.Text())), " ")
				}
				continue
			}
			if !hasAttr {
				continue
			}
			tag := string(name)
			if tag != "meta" && tag != "script" && tag != "link" {
				continue
			}
			attrs := map[string]string{}
			for {
				k, v, more := z.TagAttr()
				attrs[strings.ToLower(string(k))] = string(v)
				if !more {
					break
				}
			}
			switch tag {
			case "meta":
				key := attrs["name"]
				if key == "" {
					key = attrs["property"]
				}
				if key == "" {
					key = attrs["http-equiv"]
				}
				if key != "" {
					k := strings.ToLower(key)
					meta[k] = append(meta[k], attrs["content"])
				}
			case "script":
				if src := attrs["src"]; src != "" {
					scripts = append(scripts, src)
				}
			case "link":
				loads := slices.ContainsFunc(strings.Fields(strings.ToLower(attrs["rel"])), func(rel string) bool {
					return rel == "stylesheet" || rel == "preload" || rel == "modulepreload"
				})
				if href := attrs["href"]; href != "" && loads {
					links = append(links, href)
				}
			}
		}
	}
}

// served reports whether an answer with this status says that the site has the
// address: a path that isn't there, or a gateway that got no answer, says
// nothing about the product that such a path belongs to.
func served(status int) bool {
	return status != http.StatusNotFound && status != http.StatusGone && status < 500
}

func (db *TechDB) facts(m *Message) *pageFacts {
	f := &pageFacts{headers: map[string][]string{}, url: m.URL.String()}
	for k, v := range m.RespHeader {
		f.headers[strings.ToLower(k)] = v
	}
	f.cookies = cookieNames(m.RespHeader, m.ReqHeader)
	switch {
	case m.IsHTML():
		f.html = m.Text()
		f.meta, f.scripts, f.links, f.title = extractHTML(f.html)
	case m.IsJS():
		f.js = m.Text()
		f.scripts = []string{f.url}
	case m.MIME == "text/css":
		f.css = m.Text()
	}
	f.has = make([]bool, db.rules)
	for in, body := range map[string]string{"html": f.html, "js": f.js, "css": f.css} {
		db.words[in].each(body, func(rule, _ int) { f.has[rule] = true })
	}
	return f
}

// Fingerprint returns the technologies a message shows, implied ones
// included.
func (db *TechDB) Fingerprint(m *Message) []Detection {
	f := db.facts(m)
	found := map[string]*Detection{}
	var more []*Detection // other versions of a library
	note := func(t *Tech, in, v, via string) {
		d := found[t.ID]
		if d == nil {
			found[t.ID] = &Detection{Tech: t, Version: v, Via: via, In: []string{in}}
			return
		}
		if !slices.Contains(d.In, in) {
			d.In = append(d.In, in)
		}
		// A version fills a gap, or refines a shorter one ("11" -> "11.1.2").
		if v != "" && (d.Version == "" || strings.HasPrefix(v, d.Version+".")) {
			d.Version, d.Via = v, via
		}
	}
	// A page can load a library twice, in two versions, and the older one is
	// the one to know about.
	noteLoaded := func(t *Tech, in, v, via string) {
		note(t, in, v, via)
		if has := found[t.ID].Version; t.NPM == "" && t.CDNJS == "" || v == "" || strings.HasPrefix(has+".", v+".") {
			return
		}
		same := func(d *Detection) bool { return d.Tech == t && d.Version == v }
		if len(more) < maxMore && !slices.ContainsFunc(more, same) {
			more = append(more, &Detection{Tech: t, Version: v, Via: via, In: []string{in}})
		}
	}
	for _, pass := range []bool{false, true} {
		for _, t := range db.Techs {
			for i := range t.Rules {
				r := &t.Rules[i]
				if r.VersionOnly != pass {
					continue
				}
				if pass && found[t.ID] == nil {
					continue
				}
				switch r.In {
				case "header":
					for _, v := range f.headers[r.Key] {
						if ok, ver := applyRule(r, v); ok {
							via := r.Key + ": " + Truncate(v, 80)
							if r.match == nil { // the header is enough, and its value can be a session's token
								via = r.Key + " header"
							}
							note(t, r.In, ver, via)
						}
					}
				case "cookie":
					for name, val := range f.cookies {
						if !r.key.MatchString(name) {
							continue
						}
						if ok, ver := applyRule(r, val); ok {
							note(t, r.In, ver, "cookie "+name)
						}
					}
				case "meta":
					for _, v := range f.meta[r.Key] {
						if ok, ver := applyRule(r, v); ok {
							note(t, r.In, ver, "meta "+r.Key+"="+Truncate(v, 80))
						}
					}
				case "script":
					for _, s := range f.scripts {
						if ok, ver := applyRule(r, s); ok {
							noteLoaded(t, r.In, ver, "script "+Truncate(s, 120))
						}
					}
				case "url":
					if !served(m.Status) {
						continue
					}
					if ok, ver := applyRule(r, f.url); ok {
						note(t, r.In, ver, "URL")
					}
				case "title":
					if f.title == "" {
						continue
					}
					if ok, ver := applyRule(r, f.title); ok {
						note(t, r.In, ver, "title: "+Truncate(f.title, 80))
					}
				case "html", "js", "css":
					text := map[string]string{"html": f.html, "js": f.js, "css": f.css}[r.In]
					if text == "" {
						continue
					}
					if usePrefilter && !f.mayMatch(r, text) {
						continue
					}
					if ok, ver := applyRule(r, text); ok {
						via := r.In + " body"
						if loc := r.match.FindStringIndex(text); loc != nil {
							via = r.In + ": " + Truncate(text[loc[0]:loc[1]], 80)
						}
						note(t, r.In, ver, via)
					}
				}
			}
		}
	}
	// Libraries loaded from a public CDN, with the version in the URL.
	for _, u := range append(append([]string{}, f.scripts...), f.links...) {
		if t, v := db.fromCDN(u); t != nil {
			noteLoaded(t, "cdn", v, "CDN "+Truncate(u, 120))
		}
	}
	// Implications, transitively.
	for changed := true; changed; {
		changed = false
		for _, d := range found {
			for _, id := range d.Tech.Implies {
				if found[id] == nil {
					found[id] = &Detection{Tech: db.byID[id], Via: "implied by " + d.Tech.Name, Implied: true}
					changed = true
				}
			}
		}
	}
	out := make([]Detection, 0, len(found)+len(more))
	for _, d := range found {
		out = append(out, *d)
	}
	for _, d := range more {
		if d.Version != found[d.Tech.ID].Version { // a later rule may have refined that one
			out = append(out, *d)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Tech.ID < out[j].Tech.ID })
	return out
}

// maxMore is how many further versions of libraries a page is reported for.
const maxMore = 10

// CPEWithVersion fills the version into a cpe:2.3 prefix.
func CPEWithVersion(prefix, version string) string {
	v := strings.NewReplacer(":", `\:`, "*", `\*`).Replace(version)
	if v == "" {
		v = "*"
	}
	return prefix + ":" + v + ":*:*:*:*:*:*:*"
}

// TechDetector reports technologies as informational findings.
type TechDetector struct{ DB *TechDB }

func (d *TechDetector) Name() string { return "tech" }

func (d *TechDetector) Inspect(_ context.Context, m *Message, emit Emit) {
	for _, det := range d.DB.Fingerprint(m) {
		t := det.Tech
		name := t.Name
		if det.Version != "" {
			name += " " + det.Version
		}
		f := Base(d.Name(), m, t.ID+"@"+det.Version)
		f.Name = "Technology Detected: " + t.Name
		f.Risk = Info
		if det.Implied {
			f.Confidence = ConfLow
		}
		f.Evidence = det.Via
		f.Description = fmt.Sprintf("%s (%s) is in use on this site.", name, t.Category)
		var cpes []string
		for _, c := range t.CPE {
			cpes = append(cpes, CPEWithVersion(c, det.Version))
		}
		var other []string
		if len(cpes) > 0 {
			other = append(other, "CPE: "+strings.Join(cpes, ", "))
		}
		if t.Website != "" {
			other = append(other, "Website: "+t.Website)
		}
		other = append(other, "Detected by: "+det.Via)
		if b := Bases[t.Basis]; b != "" {
			other = append(other, "Fingerprint: "+b)
		}
		f.OtherInfo = strings.Join(other, "\n")
		f.Data = map[string]any{"tech": t.ID, "name": t.Name, "category": t.Category, "version": det.Version,
			"cpe": cpes, "npm": t.NPM, "eol": t.EOL, "implied": det.Implied, "basis": t.Basis}
		emit(f)
	}
}
