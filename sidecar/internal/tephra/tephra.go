// Package tephra is the reference engine for the Tephra fingerprint library.
//
// It loads a built library (dist/tephra.json), matches observations of one service against it and returns one
// detection per product, following docs/SPEC.md. It uses the Go standard library only, so consumers can vendor
// it (see docs/VENDORING.md). The Python engine (python/tephra.py) and the .NET engine (dotnet/Tephra.cs) must
// return the same detections for every case in conformance/; the conformance suite checks this.
package tephra

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Format is the library format this engine reads.
const Format = "tephra/1"

// Library is a built Tephra library.
type Library struct {
	Format   string     `json:"format"`
	Version  string     `json:"version"`
	Note     string     `json:"_note,omitempty"`
	Products []*Product `json:"products"`

	byID  map[string]*Product
	rules []*Rule // every rule, in library order
}

// Product is one product (or condition) the library recognises.
type Product struct {
	ID        string         `json:"id"`
	Name      string         `json:"name"`
	Vendor    string         `json:"vendor,omitempty"`
	Kind      string         `json:"kind"`
	Category  string         `json:"category"`
	Roles     []string       `json:"roles,omitempty"`
	Appliance bool           `json:"appliance,omitempty"`
	CPE       []string       `json:"cpe,omitempty"`
	Website   string         `json:"website,omitempty"`
	NPM       string         `json:"npm,omitempty"`
	CDNJS     string         `json:"cdnjs,omitempty"`
	EOL       string         `json:"eol,omitempty"`
	Implies   []string       `json:"implies,omitempty"`
	Excludes  []string       `json:"excludes,omitempty"`
	Requires  []string       `json:"requires,omitempty"`
	Aliases   []string       `json:"aliases,omitempty"`
	Legacy    map[string]any `json:"legacy,omitempty"`
	Notes     string         `json:"notes,omitempty"`
	Rules     []*Rule        `json:"rules"`
}

// Cond is an extra condition of a rule: some value of Field must match (or, with Not, none may).
type Cond struct {
	Field string `json:"field"`
	Match string `json:"match,omitempty"`
	Not   bool   `json:"not,omitempty"`

	re *regexp.Regexp
}

// Probe is a fixed path a sensor requests to produce a rule's path:<p>.* fields.
type Probe struct {
	Path            string `json:"path"`
	When            string `json:"when"` // identify | version
	FollowRedirects int    `json:"follow_redirects,omitempty"`
	PortsHint       []int  `json:"ports_hint,omitempty"`
}

// Example is a self-test vector: the rule's match applied to Value must succeed and give Version.
type Example struct {
	Value   string  `json:"value"`
	Version *string `json:"version,omitempty"`
}

// Rule is one way to recognise a product.
type Rule struct {
	ID          string    `json:"id"`
	Field       string    `json:"field"`
	Match       string    `json:"match,omitempty"`
	And         []*Cond   `json:"and,omitempty"`
	Ports       []int     `json:"ports,omitempty"`
	Decode      string    `json:"decode,omitempty"`
	Version     string    `json:"version,omitempty"`
	VersionOnly bool      `json:"version_only,omitempty"`
	Confidence  int       `json:"confidence,omitempty"`
	Roles       []string  `json:"roles,omitempty"`
	Tags        []string  `json:"tags,omitempty"`
	Probe       *Probe    `json:"probe,omitempty"`
	Unverified  bool      `json:"unverified,omitempty"`
	Basis       string    `json:"basis"`
	Evidence    string    `json:"evidence,omitempty"`
	Examples    []Example `json:"examples,omitempty"`
	Legacy      []string  `json:"legacy,omitempty"`
	Generated   string    `json:"generated,omitempty"`
	Prefilter   []string  `json:"prefilter,omitempty"`

	product *Product
	re      *regexp.Regexp
	tpl     []tplPart
	fixed   bool // the version template has no group: a version written into the rule
}

// DefaultConfidence is a rule's confidence when it sets none.
const DefaultConfidence = 85

// Observation is what a sensor saw of one service: named fields (docs/SPEC.md, "Fields") and the port.
type Observation struct {
	Port   int                 `json:"port,omitempty"`
	Fields map[string][]string `json:"fields"`
}

// Options change what Match considers.
type Options struct {
	// IncludeUnverified runs rules marked unverified (identify-paths' --include-unverified).
	IncludeUnverified bool `json:"include_unverified,omitempty"`
}

// Detection is one product found in an observation.
type Detection struct {
	Product         string   `json:"product"`
	Version         string   `json:"version"`
	VersionConflict bool     `json:"version_conflict"`
	Confidence      int      `json:"confidence"`
	Implied         bool     `json:"implied"`
	CPE             []string `json:"cpe"`
	Roles           []string `json:"roles"`
	Tags            []string `json:"tags"`
	Rules           []string `json:"rules"`
	Evidence        []string `json:"evidence,omitempty"`
}

// Load reads and compiles a built library file.
func Load(path string) (*Library, error) {
	f, err := os.Open(path) // #nosec G304 -- the caller names the library file
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Parse(f)
}

// Parse reads and compiles a built library. Fields it does not know are ignored, so a library with new optional
// fields still loads in an older engine (docs/SPEC.md, "Compatibility").
func Parse(r io.Reader) (*Library, error) { return parse(r, false) }

// ParseStrict is Parse, but rejects unknown fields; the build and the lint use it.
func ParseStrict(r io.Reader) (*Library, error) { return parse(r, true) }

func parse(r io.Reader, strict bool) (*Library, error) {
	var lib Library
	dec := json.NewDecoder(r)
	if strict {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(&lib); err != nil {
		return nil, fmt.Errorf("tephra: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("tephra: data after the library")
	}
	if lib.Format != Format {
		return nil, fmt.Errorf("tephra: library format %q, this engine reads %q", lib.Format, Format)
	}
	if err := lib.compile(); err != nil {
		return nil, err
	}
	return &lib, nil
}

func (lib *Library) compile() error {
	lib.byID = map[string]*Product{}
	lib.rules = nil
	ruleIDs := map[string]bool{}
	if len(lib.Products) == 0 {
		return fmt.Errorf("tephra: the library has no products")
	}
	for _, p := range lib.Products {
		if p == nil || p.ID == "" {
			return fmt.Errorf("tephra: a product has no id")
		}
		if lib.byID[p.ID] != nil {
			return fmt.Errorf("tephra: duplicate product %q", p.ID)
		}
		lib.byID[p.ID] = p
		for _, r := range p.Rules {
			if r == nil || r.ID == "" {
				return fmt.Errorf("tephra: a rule of %s has no id", p.ID)
			}
			if ruleIDs[r.ID] {
				return fmt.Errorf("tephra: duplicate rule %q", r.ID)
			}
			ruleIDs[r.ID] = true
			r.product = p
			if err := r.compile(); err != nil {
				return fmt.Errorf("tephra: rule %s: %w", r.ID, err)
			}
			lib.rules = append(lib.rules, r)
		}
	}
	for _, p := range lib.Products {
		for _, list := range [][]string{p.Implies, p.Excludes, p.Requires} {
			for _, id := range list {
				if lib.byID[id] == nil {
					return fmt.Errorf("tephra: %s links to unknown product %q", p.ID, id)
				}
			}
		}
	}
	return nil
}

func (r *Rule) compile() error {
	var err error
	if r.Field == "" {
		return fmt.Errorf("no field")
	}
	if r.Match != "" {
		if r.re, err = regexp.Compile(r.Match); err != nil {
			return err
		}
	}
	for _, c := range r.And {
		if c == nil || c.Field == "" {
			return fmt.Errorf("a condition has no field")
		}
		if c.Match != "" {
			if c.re, err = regexp.Compile(c.Match); err != nil {
				return fmt.Errorf("condition: %w", err)
			}
		}
	}
	switch r.Decode {
	case "", "base64":
	default:
		return fmt.Errorf("unknown decode %q", r.Decode)
	}
	tpl := r.Version
	if tpl == "" && r.re != nil && r.re.SubexpIndex("v") > 0 {
		tpl = "{v}"
	}
	if r.tpl, err = parseTemplate(tpl); err != nil {
		return err
	}
	r.fixed = tpl != "" && !strings.Contains(tpl, "{")
	for _, part := range r.tpl {
		if part.group != "" && (r.re == nil || r.re.SubexpIndex(part.group) < 0) {
			return fmt.Errorf("version template names group %q, which the match does not have", part.group)
		}
	}
	return nil
}

// Product returns a product by ID.
func (lib *Library) Product(id string) *Product { return lib.byID[id] }

// Rules returns every rule in library order.
func (lib *Library) Rules() []*Rule { return lib.rules }

// ProductOf returns the product a rule belongs to.
func (r *Rule) ProductOf() *Product { return r.product }

// ---------------------------------------------------------------------------------------------- templates

type tplPart struct {
	lit    string
	group  string
	filter string // "" or "int"
}

var tplRef = regexp.MustCompile(`\{([A-Za-z_][A-Za-z0-9_]*)(?:\|([a-z]+))?\}`)

func parseTemplate(t string) ([]tplPart, error) {
	var out []tplPart
	last := 0
	for _, m := range tplRef.FindAllStringSubmatchIndex(t, -1) {
		if m[0] > last {
			out = append(out, tplPart{lit: t[last:m[0]]})
		}
		f := ""
		if m[4] >= 0 {
			f = t[m[4]:m[5]]
			if f != "int" {
				return nil, fmt.Errorf("unknown template filter %q", f)
			}
		}
		out = append(out, tplPart{group: t[m[2]:m[3]], filter: f})
		last = m[1]
	}
	if last < len(t) {
		out = append(out, tplPart{lit: t[last:]})
	}
	for _, p := range out {
		if strings.ContainsAny(p.lit, "{}") {
			return nil, fmt.Errorf("bad version template %q", t)
		}
	}
	return out, nil
}

func (r *Rule) expand(m []string) string {
	var b strings.Builder
	for _, p := range r.tpl {
		if p.group == "" {
			b.WriteString(p.lit)
			continue
		}
		v := ""
		if i := r.re.SubexpIndex(p.group); i > 0 && i < len(m) {
			v = m[i]
		}
		if p.filter == "int" {
			v = strings.TrimLeft(v, "0")
			if v == "" && m[r.re.SubexpIndex(p.group)] != "" {
				v = "0"
			}
		}
		b.WriteString(v)
	}
	return Trim(b.String())
}

// versionRe is what a version must look like; anything else is dropped (docs/SPEC.md, "Versions").
var versionRe = regexp.MustCompile(`^[0-9][0-9A-Za-z.+_~()-]{0,63}$`)

// ValidVersion reports whether s is a usable version string.
func ValidVersion(s string) bool { return versionRe.MatchString(s) }

// ---------------------------------------------------------------------------------------------- matching

// Fold lower-cases s for the literal prefilter: ASCII letters, plus the non-ASCII letters that case-fold onto
// ASCII ones (Kelvin sign, long s, dotted and dotless i), so the prefilter can only be more permissive than
// any engine's case-insensitive matching.
func Fold(s string) string {
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 || ('A' <= s[i] && s[i] <= 'Z') {
			ascii = false
			break
		}
	}
	if ascii {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, c := range s {
		switch {
		case 'A' <= c && c <= 'Z':
			b.WriteRune(c + 32)
		case c == 0x212A:
			b.WriteByte('k')
		case c == 0x017F:
			b.WriteByte('s')
		case c == 0x0130 || c == 0x0131:
			b.WriteByte('i')
		default:
			b.WriteRune(c)
		}
	}
	return b.String()
}

// FoldSafe makes (?i) fold ASCII letters only, as the specification says and as Python does with re.ASCII: Go folds
// two other letters onto ASCII ones (U+212A KELVIN SIGN onto k, U+017F LATIN SMALL LETTER LONG S onto s), so they
// are replaced by characters of the same encoded length that fold onto nothing. A pattern is ASCII (with \xHH for
// Latin-1), so it cannot tell the replacement from the original in any other way, and a match's offsets in the
// result are its offsets in s.
func FoldSafe(s string) string {
	if !strings.ContainsAny(s, "\u212a\u017f") {
		return s
	}
	return foldSafe.Replace(s)
}

var foldSafe = strings.NewReplacer("\u212a", "\ufffd", "\u017f", "\u0180")

// matchView is the observation as the patterns see it: FoldSafe applied to every value. It is o itself when no
// value needs it.
func (o *Observation) matchView() *Observation {
	changed := false
	for _, vals := range o.Fields {
		for _, v := range vals {
			if strings.ContainsAny(v, "\u212a\u017f") {
				changed = true
			}
		}
	}
	if !changed {
		return o
	}
	out := &Observation{Port: o.Port, Fields: make(map[string][]string, len(o.Fields))}
	for k, vals := range o.Fields {
		safe := make([]string, len(vals))
		for i, v := range vals {
			safe[i] = FoldSafe(v)
		}
		out.Fields[k] = safe
	}
	return out
}

// UsePrefilter is switched off by tests that check the prefilter changes nothing.
var UsePrefilter = true

// DecodeBase64 returns the UTF-8 text of a base64 value (standard or URL alphabet, padding optional), and false
// when it is not one.
func DecodeBase64(v string) (string, bool) {
	t := Trim(v)
	if t == "" || len(t) > 65536 {
		return "", false
	}
	for i := 0; i < len(t); i++ {
		c := t[i]
		if !('A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '+' || c == '/' || c == '-' || c == '_' || c == '=') {
			return "", false
		}
	}
	t = strings.NewReplacer("-", "+", "_", "/").Replace(t)
	t = strings.TrimRight(t, "=")
	if len(t)%4 == 1 {
		return "", false
	}
	b, err := base64.RawStdEncoding.DecodeString(t)
	if err != nil || !utf8.Valid(b) {
		return "", false
	}
	return string(b), true
}

type hit struct {
	rule    *Rule
	version string
	rank    int // 3 captured by a detection rule, 2 captured by a version-only rule, 1 written into the rule
	conf    int
	ev      string
}

// fire applies a rule to an observation: whether it fires, the version it gives and the evidence. view is
// o.matchView(): patterns run on its values, and what they capture is read from o's.
func (r *Rule) fire(o, view *Observation, folded map[string][]string) (bool, string, string) {
	vals, ok := o.Fields[r.Field]
	if !ok {
		return false, "", ""
	}
	seen := view.Fields[r.Field]
	for i, v := range vals {
		var m []string
		if r.re == nil {
			m = []string{v}
		} else {
			text := seen[i]
			if r.Decode == "base64" {
				d, ok := DecodeBase64(v)
				if !ok {
					continue
				}
				v, text = d, FoldSafe(d)
			} else if UsePrefilter && len(r.Prefilter) > 0 {
				f := folded[r.Field]
				if f == nil {
					f = make([]string, len(vals))
					for j := range vals {
						f[j] = "\x00"
					}
					folded[r.Field] = f
				}
				if f[i] == "\x00" {
					f[i] = Fold(vals[i])
				}
				found := false
				for _, l := range r.Prefilter {
					if strings.Contains(f[i], l) {
						found = true
						break
					}
				}
				if !found {
					continue
				}
			}
			loc := r.re.FindStringSubmatchIndex(text)
			if loc == nil {
				continue
			}
			m = make([]string, len(loc)/2)
			for g := range m {
				if loc[2*g] >= 0 {
					m[g] = v[loc[2*g]:loc[2*g+1]]
				}
			}
		}
		if !r.condsOK(view) {
			return false, "", ""
		}
		ver := ""
		if r.re != nil {
			ver = r.expand(m)
		} else if r.fixed {
			ver = r.expand(nil)
		}
		ver = strings.TrimRight(ver, ".") // "9.0.1." at the end of a sentence is 9.0.1
		if ver != "" && !ValidVersion(ver) {
			ver = ""
		}
		return true, ver, r.Field + "=" + truncate(m[0], 120)
	}
	return false, "", ""
}

func (r *Rule) condsOK(o *Observation) bool {
	for _, c := range r.And {
		hit := false
		for _, v := range o.Fields[c.Field] {
			if c.re == nil || c.re.MatchString(v) {
				hit = true
				break
			}
		}
		if hit == c.Not {
			return false
		}
	}
	return true
}

func truncate(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n])
}

// Match returns the products the observation shows, sorted by product ID (docs/SPEC.md, "Matching").
func (lib *Library) Match(o *Observation, opt Options) []Detection {
	folded := map[string][]string{}
	hits := map[string][]hit{}
	view := o.matchView()
	for _, r := range lib.rules {
		if r.Unverified && !opt.IncludeUnverified {
			continue
		}
		if len(r.Ports) > 0 && !containsInt(r.Ports, o.Port) {
			continue
		}
		ok, ver, ev := r.fire(o, view, folded)
		if !ok {
			continue
		}
		h := hit{rule: r, version: ver, ev: ev}
		switch {
		case ver == "":
		case r.fixed:
			h.rank = 1
		case r.VersionOnly:
			h.rank = 2
		default:
			h.rank = 3
		}
		if r.VersionOnly && ver == "" {
			continue
		}
		if !r.VersionOnly {
			h.conf = r.Confidence
			if h.conf == 0 {
				h.conf = DefaultConfidence
			}
		}
		hits[r.product.ID] = append(hits[r.product.ID], h)
	}
	return lib.aggregate(hits)
}

func containsInt(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

type agg struct {
	p        *Product
	explicit bool
	conf     int
	hits     []hit
}

func (lib *Library) aggregate(hits map[string][]hit) []Detection {
	det := map[string]*agg{}
	for id, hs := range hits {
		a := &agg{p: lib.byID[id], hits: hs}
		for _, h := range hs {
			if !h.rule.VersionOnly {
				a.explicit = true
				a.conf = max(a.conf, h.conf)
			}
		}
		if a.explicit {
			det[id] = a
		}
	}
	// Implications, to a fixed point; an implied product takes the highest confidence of what implies it.
	for changed := true; changed; {
		changed = false
		for _, id := range sortedKeys(det) {
			a := det[id]
			for _, q := range a.p.Implies {
				b := det[q]
				if b == nil {
					b = &agg{p: lib.byID[q], hits: hits[q]}
					det[q] = b
					changed = true
				}
				if !b.explicit && a.conf > b.conf {
					b.conf = a.conf
					changed = true
				}
			}
		}
	}
	// Requires and excludes, all against the same set.
	drop := map[string]bool{}
	for id, a := range det {
		for _, q := range a.p.Requires {
			if det[q] == nil {
				drop[id] = true
			}
		}
		for _, x := range a.p.Excludes {
			drop[x] = true
		}
	}
	out := []Detection{}
	for _, id := range sortedKeys(det) {
		if drop[id] {
			continue
		}
		a := det[id]
		d := Detection{Product: id, Confidence: a.conf, Implied: !a.explicit, Rules: []string{}, Tags: []string{}, Roles: []string{}}
		d.Version, d.VersionConflict = pickVersion(a.hits)
		roles := map[string]bool{}
		tags := map[string]bool{}
		ids := map[string]bool{}
		for _, r := range a.p.Roles {
			roles[r] = true
		}
		for _, h := range a.hits {
			ids[h.rule.ID] = true
			for _, r := range h.rule.Roles {
				roles[r] = true
			}
			for _, t := range h.rule.Tags {
				tags[t] = true
			}
			d.Evidence = append(d.Evidence, h.rule.ID+" "+h.ev)
		}
		d.Rules = setList(ids)
		d.Roles = setList(roles)
		d.Tags = setList(tags)
		d.CPE = []string{}
		cpeVersion := d.Version
		if d.VersionConflict {
			cpeVersion = "" // two sources of the same rank disagree: the CPE names the product, not a version
		}
		for _, c := range a.p.CPE {
			d.CPE = append(d.CPE, CPEWithVersion(c, cpeVersion))
		}
		out = append(out, d)
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	k := make([]string, 0, len(m))
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}

func setList(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// versionParts counts the components of a version (split on . - _ + ~).
func versionParts(v string) int {
	return len(strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune(".-_+~", r) }))
}

// pickVersion chooses a product's version from its hits (docs/SPEC.md, "Versions"): the highest rank, then the
// most components, then the longest, then the greatest in byte order. A version of any rank that refines the
// choice (the choice followed by more components: 11 -> 11.4.14) then replaces it, the most specific first. It
// reports a conflict when another version of the chosen rank disagrees with the result.
func pickVersion(hs []hit) (string, bool) {
	best, rank := "", 0
	for _, h := range hs {
		if h.version == "" {
			continue
		}
		if h.rank > rank || h.rank == rank && better(h.version, best) {
			best, rank = h.version, h.rank
		}
	}
	if best == "" {
		return "", false
	}
	for {
		next := best
		for _, h := range hs {
			if refines(h.version, best) && better(h.version, next) {
				next = h.version
			}
		}
		if next == best {
			break
		}
		best = next
	}
	conflict := false
	for _, h := range hs {
		if h.version == "" || h.rank != rank || h.version == best {
			continue
		}
		if !refines(best, h.version) {
			conflict = true
		}
	}
	return best, conflict
}

// refines reports whether a is b followed by more components (b + one of . - _ + ~ + more).
func refines(a, b string) bool {
	return len(a) > len(b)+1 && strings.HasPrefix(a, b) && strings.ContainsRune(".-_+~", rune(a[len(b)]))
}

func better(a, b string) bool {
	if b == "" {
		return true
	}
	if pa, pb := versionParts(a), versionParts(b); pa != pb {
		return pa > pb
	}
	if len(a) != len(b) {
		return len(a) > len(b)
	}
	return a > b
}

// CPEWithVersion fills a version into a cpe:2.3:<part>:<vendor>:<product> stem; no version gives "*".
func CPEWithVersion(stem, version string) string {
	v := "*"
	if version != "" {
		var b strings.Builder
		for _, c := range version {
			if !('A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '.' || c == '_' || c == '-') {
				b.WriteByte('\\')
			}
			b.WriteRune(c)
		}
		v = b.String()
	}
	return stem + ":" + v + ":*:*:*:*:*:*:*"
}

// ---------------------------------------------------------------------------------------------- self-test

// TestExamples runs every rule's examples and returns the failures.
func (lib *Library) TestExamples() []string {
	var out []string
	for _, r := range lib.rules {
		for i, ex := range r.Examples {
			o := &Observation{Fields: map[string][]string{r.Field: {ex.Value}}}
			saved := r.And
			r.And = nil
			ok, ver, _ := r.fire(o, o.matchView(), map[string][]string{})
			r.And = saved
			switch {
			case !ok:
				out = append(out, fmt.Sprintf("%s example %d: no match", r.ID, i+1))
			case ex.Version != nil && ver != *ex.Version:
				out = append(out, fmt.Sprintf("%s example %d: version %q, want %q", r.ID, i+1, ver, *ex.Version))
			}
		}
	}
	return out
}

// ---------------------------------------------------------------------------------------------- explain

// Explain describes what every rule made of an observation (Hinterland's -ExplainFingerprint): MATCH lines for
// rules that fired, FAIL lines for rules whose field was present but whose match, decoding or condition failed.
func (lib *Library) Explain(o *Observation, opt Options) []string {
	var lines []string
	tried, skipped := 0, 0
	view := o.matchView()
	for _, r := range lib.rules {
		if r.Unverified && !opt.IncludeUnverified {
			skipped++
			continue
		}
		if len(r.Ports) > 0 && !containsInt(r.Ports, o.Port) {
			skipped++
			continue
		}
		vals, ok := view.Fields[r.Field]
		if !ok || len(vals) == 0 {
			continue
		}
		tried++
		fired, ver, ev := r.fire(o, view, map[string][]string{})
		if fired {
			what := r.product.ID
			if ver != "" {
				what += " " + ver
			}
			if r.VersionOnly {
				what += " (version only)"
			}
			lines = append(lines, "MATCH "+r.ID+" "+oneLine(ev)+" -> "+what)
			continue
		}
		why := "match failed"
		if r.re != nil {
			for _, v := range vals {
				if r.Decode == "base64" {
					d, ok := DecodeBase64(v)
					if !ok {
						why = "base64 decoding failed"
						continue
					}
					v = FoldSafe(d)
				}
				if r.re.MatchString(v) {
					why = "condition not met"
					break
				}
			}
		} else {
			why = "condition not met"
		}
		lines = append(lines, "FAIL "+r.ID+" "+r.Field+"="+oneLine(truncate(vals[0], 100))+" "+why)
	}
	lines = append(lines, "SUMMARY rules tried="+strconv.Itoa(tried)+" skipped="+strconv.Itoa(skipped))
	return lines
}

func oneLine(s string) string { return strings.NewReplacer("\r", " ", "\n", " ", "\t", " ").Replace(s) }
