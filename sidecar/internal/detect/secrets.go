package detect

// Secrets in responses, using the gitleaks rule set (MIT; the TOML file is
// pinned in data.lock and loaded at start). The matcher is this project's,
// following gitleaks' semantics: keyword prefilter, regex, secret group,
// entropy threshold, global and per-rule allowlists. Every secret is redacted
// before it is stored or sent to ZAP; findings carry a keyed fingerprint
// (HMAC-SHA256) so repeats can be correlated without keeping the value.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

type glAllowlist struct {
	Description string   `toml:"description"`
	Condition   string   `toml:"condition"`
	RegexTarget string   `toml:"regexTarget"`
	TargetRules []string `toml:"targetRules"` // global ones: the rules it is for; empty: all
	Paths       []string `toml:"paths"`
	Regexes     []string `toml:"regexes"`
	Stopwords   []string `toml:"stopwords"`

	paths, regexes []*regexp.Regexp
}

type glRule struct {
	ID          string        `toml:"id"`
	Description string        `toml:"description"`
	Regex       string        `toml:"regex"`
	Path        string        `toml:"path"`
	SecretGroup int           `toml:"secretGroup"`
	Entropy     float64       `toml:"entropy"`
	Keywords    []string      `toml:"keywords"`
	Tags        []string      `toml:"tags"`
	Allowlists  []glAllowlist `toml:"allowlists"`

	re, path *regexp.Regexp
	plan     *plan // nil: the regexp reads the whole text
}

type glConfig struct {
	Title      string        `toml:"title"`
	MinVersion string        `toml:"minVersion"`
	Allowlist  glAllowlist   `toml:"allowlist"`
	Allowlists []glAllowlist `toml:"allowlists"`
	Rules      []glRule      `toml:"rules"`
}

// SecretRules is a compiled gitleaks configuration.
type SecretRules struct {
	global []glAllowlist
	rules  []glRule
	words  *wordIndex // see lookup
}

func compileAllow(a *glAllowlist) error {
	for _, p := range a.Paths {
		re, err := regexp.Compile(p)
		if err != nil {
			return err
		}
		a.paths = append(a.paths, re)
	}
	for _, p := range a.Regexes {
		re, err := regexp.Compile(p)
		if err != nil {
			return err
		}
		a.regexes = append(a.regexes, re)
	}
	for i, s := range a.Stopwords {
		a.Stopwords[i] = strings.ToLower(s)
	}
	return nil
}

// LoadSecretRules reads a gitleaks TOML file.
func LoadSecretRules(path string) (*SecretRules, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseSecretRules(string(data))
}

// ParseSecretRules compiles a gitleaks configuration.
func ParseSecretRules(data string) (*SecretRules, error) {
	var c glConfig
	md, err := toml.Decode(data, &c)
	if err != nil {
		return nil, fmt.Errorf("gitleaks rules: %w", err)
	}
	// A setting this matcher doesn't know can change what a rule means.
	if u := md.Undecoded(); len(u) > 0 {
		return nil, fmt.Errorf("gitleaks rules: unknown setting %s", u[0])
	}
	sr := &SecretRules{}
	for _, a := range append([]glAllowlist{c.Allowlist}, c.Allowlists...) {
		if err := compileAllow(&a); err != nil {
			return nil, fmt.Errorf("gitleaks global allowlist: %w", err)
		}
		sr.global = append(sr.global, a)
	}
	for _, r := range c.Rules {
		if r.Regex != "" {
			if r.re, err = regexp.Compile(r.Regex); err != nil {
				return nil, fmt.Errorf("gitleaks rule %s: %w", r.ID, err)
			}
			r.plan = planFor(r.Regex)
		}
		if r.Path != "" {
			if r.path, err = regexp.Compile(r.Path); err != nil {
				return nil, fmt.Errorf("gitleaks rule %s path: %w", r.ID, err)
			}
		}
		for i := range r.Keywords {
			r.Keywords[i] = strings.ToLower(r.Keywords[i])
		}
		for i := range r.Allowlists {
			if err := compileAllow(&r.Allowlists[i]); err != nil {
				return nil, fmt.Errorf("gitleaks rule %s allowlist: %w", r.ID, err)
			}
		}
		sr.rules = append(sr.rules, r)
	}
	if len(sr.rules) == 0 {
		return nil, fmt.Errorf("gitleaks rules: no rules")
	}
	sr.words = newWordIndex(secretWords(sr.rules))
	return sr, nil
}

// only returns those of the rules that keep says yes to.
func (sr *SecretRules) only(keep func(id, regex string) bool) *SecretRules {
	some := &SecretRules{global: sr.global}
	for _, r := range sr.rules {
		if keep(r.ID, r.Regex) {
			some.rules = append(some.rules, r)
		}
	}
	some.words = newWordIndex(secretWords(some.rules))
	return some
}

// Rules returns the number of rules.
func (sr *SecretRules) Rules() int { return len(sr.rules) }

func shannon(s string) float64 {
	if s == "" {
		return 0
	}
	counts := map[rune]float64{}
	for _, r := range s {
		counts[r]++
	}
	n := float64(len([]rune(s)))
	var h float64
	for _, c := range counts {
		p := c / n
		h -= p * math.Log2(p)
	}
	return h
}

// maxLine is how long a line can be for an allowlist to look at all of it.
const maxLine = 2000

// lineAt returns the line that a match is on or, if that is longer than
// maxLine, the match alone. It looks no further than it has to: a page can be
// one line, with a match everywhere.
func lineAt(text string, start, end int) string {
	from, to := max(0, start-maxLine), min(len(text), end+maxLine)
	ls := strings.LastIndexByte(text[from:start], '\n')
	le := strings.IndexByte(text[end:to], '\n')
	if ls < 0 && from > 0 || le < 0 && to < len(text) {
		return text[start:end]
	}
	if le < 0 {
		le = to - end
	}
	if ls, le = from+ls+1, end+le; le-ls > maxLine {
		return text[start:end]
	}
	return text[ls:le]
}

// verdicts remembers what the allowlists said about what matches have in
// common: all of them the path, and many of them often the line.
type verdicts struct {
	path, line     string
	onPath, onLine map[*glAllowlist]bool
}

func newVerdicts(path string) *verdicts {
	return &verdicts{path: path, onPath: map[*glAllowlist]bool{}, onLine: map[*glAllowlist]bool{}}
}

// goTo says which line the next match is on.
func (v *verdicts) goTo(line string) {
	if line != v.line {
		v.line = line
		clear(v.onLine)
	}
}

// allows applies one allowlist to a match. With condition AND every check it
// has must hit; otherwise any one does.
func (v *verdicts) allows(a *glAllowlist, secret, match string) bool {
	and := strings.EqualFold(a.Condition, "AND")
	checks := 0
	if len(a.Stopwords) > 0 {
		checks++
		ls := strings.ToLower(secret)
		if hit := slices.ContainsFunc(a.Stopwords, func(w string) bool { return strings.Contains(ls, w) }); hit != and {
			return hit
		}
	}
	if len(a.regexes) > 0 {
		checks++
		hit := false
		switch a.RegexTarget {
		case "match":
			hit = anyMatches(a.regexes, match)
		case "line":
			hit = once(v.onLine, a, a.regexes, v.line)
		default:
			hit = anyMatches(a.regexes, secret)
		}
		if hit != and {
			return hit
		}
	}
	if len(a.paths) > 0 {
		checks++
		if hit := once(v.onPath, a, a.paths, v.path); hit != and {
			return hit
		}
	}
	return and && checks > 0
}

func anyMatches(res []*regexp.Regexp, text string) bool {
	return slices.ContainsFunc(res, func(re *regexp.Regexp) bool { return re.MatchString(text) })
}

// once is anyMatches with the answer kept in seen.
func once(seen map[*glAllowlist]bool, a *glAllowlist, res []*regexp.Regexp, text string) bool {
	hit, ok := seen[a]
	if !ok {
		hit = anyMatches(res, text)
		seen[a] = hit
	}
	return hit
}

// SecretHit is one secret found in a text.
type SecretHit struct {
	RuleID, Description, Secret, Match string

	N int // how many others the rule found before it
}

// globalPathAllowed reports whether the global allowlist skips this path
// (library files, lock files, images...) whatever is in it.
func (sr *SecretRules) globalPathAllowed(path string) bool {
	for _, a := range sr.global {
		if len(a.TargetRules) > 0 || strings.EqualFold(a.Condition, "AND") && len(a.regexes)+len(a.Stopwords) > 0 {
			continue
		}
		for _, re := range a.paths {
			if re.MatchString(path) {
				return true
			}
		}
	}
	return false
}

// ScanBudget is how long the texts of one message may be scanned. A page
// chooses its own text: one that names every rule's keyword and is dense with
// key=value pairs takes seconds, on the one goroutine that reads ZAP's
// history. Past the budget the remaining rules are skipped for that message.
var ScanBudget = 3 * time.Second

const (
	hitsPerRule    = 20   // secrets in a text that a rule is reported for
	matchesPerRule = 2000 // and matches that are looked at, to hide the rest
)

// Scan finds secrets in text served at path.
func (sr *SecretRules) Scan(path, text string) []SecretHit {
	hits, _ := sr.ScanWithin(ScanBudget, path, text)
	return hits
}

// ScanWithin is Scan with a time budget. It reports how many rules it
// skipped because the budget ran out (0: the scan is complete).
func (sr *SecretRules) ScanWithin(budget time.Duration, path, text string) ([]SecretHit, int) {
	return sr.scan(time.Now().Add(budget), path, text, asciiLower(text))
}

func (sr *SecretRules) scan(deadline time.Time, path, text, lower string) (hits []SecretHit, skipped int) {
	if sr.globalPathAllowed(path) {
		return nil, 0
	}
	more := func() bool { return time.Now().Before(deadline) }
	v := newVerdicts(path)
	named, at := sr.lookup(lower)
	for i := range sr.rules {
		r := &sr.rules[i]
		if r.re == nil || len(r.Keywords) > 0 && !named[i] || r.path != nil && !r.path.MatchString(path) {
			continue
		}
		if !more() {
			skipped++
			continue
		}
		seen := map[string]bool{}
		looked := 0
		found := func(loc []int) bool {
			looked++
			if secret, ok := sr.accept(r, v, text, loc); ok && !seen[secret] {
				hits = append(hits, SecretHit{RuleID: r.ID, Description: r.Description, Secret: secret, Match: text[loc[0]:loc[1]], N: len(seen)})
				seen[secret] = true
			}
			return looked < matchesPerRule
		}
		if r.plan != nil {
			if r.plan.run != nil {
				at[i] = r.plan.run.places(text)
			}
			if !r.plan.each(r.re, text, at[i], more, found) {
				skipped++
			}
			continue
		}
		for _, loc := range r.re.FindAllStringSubmatchIndex(text, matchesPerRule) {
			if !found(loc) {
				break
			}
		}
	}
	return hits, skipped
}

// accept returns the secret in a match of the rule's regexp, unless it has
// too little entropy or is on an allowlist.
func (sr *SecretRules) accept(r *glRule, v *verdicts, text string, loc []int) (string, bool) {
	match := text[loc[0]:loc[1]]
	secret := match
	if g := r.SecretGroup; g > 0 && 2*g+1 < len(loc) && loc[2*g] >= 0 {
		secret = text[loc[2*g]:loc[2*g+1]]
	} else {
		for g := 1; 2*g+1 < len(loc); g++ {
			if loc[2*g] >= 0 && loc[2*g+1] > loc[2*g] {
				secret = text[loc[2*g]:loc[2*g+1]]
				break
			}
		}
	}
	if r.Entropy > 0 && shannon(secret) < r.Entropy {
		return "", false
	}
	v.goTo(lineAt(text, loc[0], loc[1]))
	for i := range sr.global {
		a := &sr.global[i]
		if len(a.TargetRules) > 0 && !slices.Contains(a.TargetRules, r.ID) {
			continue
		}
		if v.allows(a, secret, match) {
			return "", false
		}
	}
	for i := range r.Allowlists {
		if v.allows(&r.Allowlists[i], secret, match) {
			return "", false
		}
	}
	return secret, true
}

var (
	leadRe  = regexp.MustCompile(`^(?i)(?:uncovered|discovered|identified|detected|found)\s+(?:an?\s+)?(?:(?:potential|possible|potentially exposed)\s+)?`)
	whereRe = regexp.MustCompile(`(?i)(?:,|\s+which\s|\s+that\s|\s+posing\s|\s+risking\s|\s+potentially\s|\s+in\s+(?:a|the)\s)`)
)

// SecretTitle shortens a gitleaks description ("Uncovered a GitHub Personal
// Access Token, potentially leading to ...") to its subject ("GitHub
// Personal Access Token"); it falls back to the rule ID.
func SecretTitle(id, desc string) string {
	t := leadRe.ReplaceAllString(strings.TrimSpace(desc), "")
	if loc := whereRe.FindStringIndex(t); loc != nil {
		t = t[:loc[0]]
	}
	t = strings.TrimRight(strings.TrimSpace(t), ".")
	if t == "" || len(t) > 60 || strings.Contains(t, " is ") {
		return id // a description that doesn't start with the finding
	}
	return strings.ToUpper(t[:1]) + t[1:]
}

// Redact keeps a little of a secret for recognition.
func Redact(s string) string {
	r := []rune(s)
	switch {
	case len(r) <= 8:
		return strings.Repeat("*", len(r))
	case len(r) <= 16:
		return string(r[:2]) + strings.Repeat("*", len(r)-2)
	}
	return string(r[:4]) + strings.Repeat("*", 6) + string(r[len(r)-2:]) + fmt.Sprintf(" (%d chars)", len(r))
}

// Fingerprint is a keyed hash of a secret, for correlation without storage.
func Fingerprint(key []byte, s string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(s))
	return hex.EncodeToString(m.Sum(nil))[:16]
}

// SecretsDetector reports secrets in responses and in request URLs.
type SecretsDetector struct {
	Rules   *SecretRules
	HMACKey []byte
}

func (d *SecretsDetector) Name() string { return "secrets" }

func (d *SecretsDetector) report(m *Message, h SecretHit, where string, risk Risk, emit Emit) {
	fp := Fingerprint(d.HMACKey, h.Secret)
	f := Base(d.Name(), m, h.RuleID+":"+fp)
	f.Name = "Secret Exposed: " + SecretTitle(h.RuleID, h.Description)
	f.Risk = risk
	f.Confidence = ConfMedium
	// The catch-all rules match any high-entropy value next to a word like
	// "key"; in bundled JavaScript most of those are not credentials.
	if strings.HasPrefix(h.RuleID, "generic") {
		f.Risk, f.Confidence = min(risk, Low), ConfLow
	}
	f.Evidence = Redact(h.Secret)
	f.Description = fmt.Sprintf("A value matching the gitleaks rule %q (%s) appears in the %s. Anyone who can load this page can read it.", h.RuleID, h.Description, where)
	f.Solution = "Revoke and rotate the credential, then remove it from client-side code and responses. Keep secrets on the server side."
	f.OtherInfo = fmt.Sprintf("Rule: %s\nRedacted value: %s\nFingerprint (HMAC-SHA256, this sidecar's key): %s", h.RuleID, Redact(h.Secret), fp)
	f.CWE, f.WASC = 798, 13
	f.References = []string{"https://cwe.mitre.org/data/definitions/798.html", "https://github.com/gitleaks/gitleaks"}
	f.Data = map[string]any{"rule": h.RuleID, "fingerprint": fp, "where": where}
	emit(f)
}

func (d *SecretsDetector) Inspect(_ context.Context, m *Message, emit Emit) {
	deadline := time.Now().Add(ScanBudget)
	skipped := 0
	found := map[string][]string{} // by rule, in the URL
	for _, p := range urlTexts(m.URL) {
		hits, n := d.Rules.scan(deadline, "", p.text, asciiLower(p.text))
		skipped = max(skipped, n)
		for _, h := range hits {
			m.Hide(h.Secret)
			h.Secret = decode(h.Secret).text
			// The URL is read as it is and decoded, and gives each secret, or
			// a part of it, twice.
			if h.N >= hitsPerRule || slices.ContainsFunc(found[h.RuleID], func(s string) bool { return strings.Contains(s, h.Secret) }) {
				continue
			}
			found[h.RuleID] = append(found[h.RuleID], h.Secret)
			d.report(m, h, p.where+" (kept in logs, history and Referer headers)", Medium, emit)
		}
	}
	if m.IsText() && len(m.RespBody) > 0 {
		hits, n := d.Rules.scan(deadline, m.URL.Path, m.Text(), m.LowerText())
		skipped = max(skipped, n)
		for _, h := range hits {
			m.Hide(h.Secret)
			if h.N < hitsPerRule {
				d.report(m, h, inBody, High, emit)
			}
		}
	}
	if skipped > 0 {
		incomplete(d.Name(), m, "response", skipped, len(d.Rules.rules), emit)
	}
}

// incomplete says that not all rules have looked at a request or a response.
func incomplete(detector string, m *Message, what string, skipped, rules int, emit Emit) {
	f := Base(detector, m, "incomplete")
	f.Name = "Secrets Scan Incomplete"
	f.Risk, f.Confidence = Info, ConfHigh
	f.Description = fmt.Sprintf("The secrets scan of this %s stopped after %s with %d of %d rules not run. The page is unusually costly to scan (many rule keywords and dense key=value text), which can also be deliberate.", what, ScanBudget, skipped, rules)
	f.Solution = fmt.Sprintf("Scan the %s offline if it matters: export it as a HAR file and run zap-sidecar scan-har.", what)
	f.Data = map[string]any{"rules_skipped": skipped}
	emit(f)
}

const inBody = "response body"

// inStrings looks for secrets in what another detector has read from the
// response: strings put together from pieces, or from beyond maxScan. It
// reports those that are new, and returns whether it could finish.
func (d *SecretsDetector) inStrings(m *Message, text string, emit Emit) bool {
	hits, skipped := d.Rules.ScanWithin(ScanBudget, m.URL.Path, text)
	for _, h := range hits {
		if m.Hide(h.Secret) && h.N < hitsPerRule {
			d.report(m, h, inBody, High, emit)
		}
	}
	return skipped == 0
}

type urlText struct{ where, text string }

// urlTexts returns what to look for secrets in: the query decoded, with each
// parameter on a line of its own, and as it is, and the same for the host and
// path.
func urlTexts(u *url.URL) []urlText {
	var texts []urlText
	if u.RawQuery != "" {
		params := splitQuery(u.RawQuery)
		for i := range params {
			params[i] = decode(params[i]).text
		}
		texts = append(texts, urlText{"URL query string", strings.Join(params, "\n")}, urlText{"URL query string", u.RawQuery})
	}
	if path := u.EscapedPath(); len(path) > 1 {
		texts = append(texts, urlText{"URL path", u.Host + decode(path).text})
		if strings.ContainsAny(path, `%\&`) {
			texts = append(texts, urlText{"URL path", u.Host + path})
		}
	}
	return texts
}
