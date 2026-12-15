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
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

type glAllowlist struct {
	Description string   `toml:"description"`
	Condition   string   `toml:"condition"`
	RegexTarget string   `toml:"regexTarget"`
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
	if _, err := toml.Decode(data, &c); err != nil {
		return nil, fmt.Errorf("gitleaks rules: %w", err)
	}
	sr := &SecretRules{}
	for _, a := range append([]glAllowlist{c.Allowlist}, c.Allowlists...) {
		if err := compileAllow(&a); err != nil {
			return nil, fmt.Errorf("gitleaks global allowlist: %w", err)
		}
		sr.global = append(sr.global, a)
	}
	for _, r := range c.Rules {
		var err error
		if r.Regex != "" {
			if r.re, err = regexp.Compile(r.Regex); err != nil {
				return nil, fmt.Errorf("gitleaks rule %s: %w", r.ID, err)
			}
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
	return sr, nil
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

func lineAt(text string, start, end int) string {
	ls := strings.LastIndexByte(text[:start], '\n') + 1
	le := strings.IndexByte(text[end:], '\n')
	if le < 0 {
		le = len(text)
	} else {
		le += end
	}
	if le-ls > 2000 {
		return text[start:end]
	}
	return text[ls:le]
}

// allowed applies one allowlist. With condition AND every configured check
// must hit; otherwise any one does.
func (a *glAllowlist) allowed(path, secret, match, line string) bool {
	target := secret
	switch a.RegexTarget {
	case "match":
		target = match
	case "line":
		target = line
	}
	var checks []bool
	if len(a.paths) > 0 {
		hit := false
		for _, re := range a.paths {
			if re.MatchString(path) {
				hit = true
				break
			}
		}
		checks = append(checks, hit)
	}
	if len(a.regexes) > 0 {
		hit := false
		for _, re := range a.regexes {
			if re.MatchString(target) {
				hit = true
				break
			}
		}
		checks = append(checks, hit)
	}
	if len(a.Stopwords) > 0 {
		hit := false
		ls := strings.ToLower(secret)
		for _, w := range a.Stopwords {
			if strings.Contains(ls, w) {
				hit = true
				break
			}
		}
		checks = append(checks, hit)
	}
	if len(checks) == 0 {
		return false
	}
	if strings.EqualFold(a.Condition, "AND") {
		for _, c := range checks {
			if !c {
				return false
			}
		}
		return true
	}
	for _, c := range checks {
		if c {
			return true
		}
	}
	return false
}

// SecretHit is one secret found in a text.
type SecretHit struct {
	RuleID, Description, Secret, Match string
}

// globalPathAllowed reports whether the global allowlist skips this path
// (library files, lock files, images...).
func (sr *SecretRules) globalPathAllowed(path string) bool {
	for _, a := range sr.global {
		for _, re := range a.paths {
			if re.MatchString(path) {
				return true
			}
		}
	}
	return false
}

// ScanBudget is how long one text may be scanned. A page chooses its own
// text: one that names every rule's keyword and is dense with key=value
// pairs took 36 seconds per MiB here, on the one goroutine that reads ZAP's
// history. Past the budget the remaining rules are skipped for that text.
var ScanBudget = 3 * time.Second

// Scan finds secrets in text served at path.
func (sr *SecretRules) Scan(path, text string) []SecretHit {
	hits, _ := sr.ScanWithin(ScanBudget, path, text)
	return hits
}

// ScanWithin is Scan with a time budget. It reports how many rules it
// skipped because the budget ran out (0: the scan is complete).
func (sr *SecretRules) ScanWithin(budget time.Duration, path, text string) ([]SecretHit, int) {
	if sr.globalPathAllowed(path) {
		return nil, 0
	}
	deadline := time.Now().Add(budget)
	lower := strings.ToLower(text)
	var hits []SecretHit
	for i := range sr.rules {
		r := &sr.rules[i]
		if r.re == nil {
			continue
		}
		if time.Now().After(deadline) {
			return hits, len(sr.rules) - i
		}
		if len(r.Keywords) > 0 {
			ok := false
			for _, k := range r.Keywords {
				if strings.Contains(lower, k) {
					ok = true
					break
				}
			}
			if !ok {
				continue
			}
		}
		for _, loc := range r.re.FindAllStringSubmatchIndex(text, 20) {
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
				continue
			}
			line := lineAt(text, loc[0], loc[1])
			skip := false
			for j := range sr.global {
				g := sr.global[j]
				g.paths = nil // paths were checked above
				if g.allowed(path, secret, match, line) {
					skip = true
					break
				}
			}
			for j := 0; !skip && j < len(r.Allowlists); j++ {
				if r.Allowlists[j].allowed(path, secret, match, line) {
					skip = true
				}
			}
			if !skip {
				hits = append(hits, SecretHit{RuleID: r.ID, Description: r.Description, Secret: secret, Match: match})
			}
		}
	}
	return hits, 0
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
	if q := m.URL.RawQuery; q != "" {
		for _, h := range d.Rules.Scan("", q) {
			m.Sensitive = append(m.Sensitive, h.Secret)
			d.report(m, h, "URL query string (kept in logs, history and Referer headers)", Medium, emit)
		}
	}
	if !m.IsText() || len(m.RespBody) == 0 {
		return
	}
	hits, skipped := d.Rules.ScanWithin(ScanBudget, m.URL.Path, clip(m.RespBody))
	for _, h := range hits {
		m.Sensitive = append(m.Sensitive, h.Secret)
		d.report(m, h, "response body", High, emit)
	}
	if skipped > 0 {
		f := Base(d.Name(), m, "incomplete")
		f.Name = "Secrets Scan Incomplete"
		f.Risk, f.Confidence = Info, ConfHigh
		f.Description = fmt.Sprintf("The secrets scan of this response stopped after %s with %d of %d rules not run. The page is unusually costly to scan (many rule keywords and dense key=value text), which can also be deliberate.", ScanBudget, skipped, len(d.Rules.rules))
		f.Solution = "Scan the response offline if it matters: export it as a HAR file and run zap-sidecar scan-har."
		f.Data = map[string]any{"rules_skipped": skipped}
		emit(f)
	}
}
