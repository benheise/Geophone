// Package detect holds the sidecar's passive detectors. Each one inspects a
// message ZAP recorded (or a record from the egress guard's origins log) and
// emits findings; nothing here sends a request to the site.
package detect

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Risk and Confidence use ZAP's numbering, so findings map straight onto
// alerts.
type Risk int

const (
	Info Risk = iota
	Low
	Medium
	High
)

func (r Risk) String() string { return [...]string{"Informational", "Low", "Medium", "High"}[r] }

type Confidence int

const (
	FalsePositive Confidence = iota
	ConfLow
	ConfMedium
	ConfHigh
)

// Message is one request and response from ZAP's history.
type Message struct {
	ID         int
	Time       time.Time
	Method     string
	URL        *url.URL
	ReqHeader  http.Header
	ReqBody    []byte
	Status     int
	RespHeader http.Header
	RespBody   []byte
	MIME       string // response media type, lower case, no parameters

	// Sensitive collects the secret values detectors found in this message
	// (Hide). They are removed from every finding about it before one is
	// stored or raised (Finding.Scrub): a token in the query string would
	// otherwise be kept in full in each finding's URL.
	Sensitive []string

	// text and lower are the response body as the detectors read it, made
	// once for all of them, from the body that begins at textOf.
	text, lower string
	textOf      *byte
}

// maxScan is how much of a response body the detectors read.
const maxScan = 1 << 20

// Text is the response body, up to maxScan bytes of it.
func (m *Message) Text() string {
	b := m.RespBody[:min(len(m.RespBody), maxScan)]
	if len(b) == 0 {
		return ""
	}
	if m.textOf != &b[0] || len(m.text) != len(b) {
		m.text, m.lower, m.textOf = string(b), "", &b[0]
	}
	return m.text
}

// LowerText is Text with the letters A to Z in lower case. It has the same
// length, so that a position in one is the same place in the other.
func (m *Message) LowerText() string {
	text := m.Text()
	if len(m.lower) != len(text) {
		m.lower = asciiLower(text)
	}
	return m.lower
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// minSecret is the length from which a value can be told from ordinary text.
const minSecret = 6

// Hide records a secret found in the message, for Finding.Scrub.
func (m *Message) Hide(secret string) {
	add := func(s string) {
		if len(s) >= minSecret && !slices.Contains(m.Sensitive, s) {
			m.Sensitive = append(m.Sensitive, s)
		}
	}
	add(secret)
	add(strings.ReplaceAll(secret, "+", " ")) // as url.Values has it
	if m.URL == nil || len(secret) < minSecret {
		return
	}
	// The URL can have it percent-encoded, in whatever way the page chose.
	path := m.URL.EscapedPath()
	parts := strings.Split(path, "/")
	for _, p := range splitQuery(m.URL.RawQuery) {
		if _, v, ok := strings.Cut(p, "="); ok {
			p = v
		}
		parts = append(parts, p)
	}
	encoded := func(raw string) bool {
		return !strings.Contains(raw, secret) && strings.Contains(unescape(raw), secret)
	}
	found := false
	for _, p := range parts {
		if encoded(p) {
			add(p)
			found = true
		}
	}
	if !found && encoded(path) {
		add(path)
	}
}

// splitQuery returns the name=value pairs of a raw query string.
func splitQuery(q string) []string {
	return strings.FieldsFunc(q, func(r rune) bool { return r == '&' || r == ';' })
}

// unescape decodes percent-encoding, and returns s as it is if that is not
// valid. Unlike in a query string, "+" stays: secrets are often base64.
func unescape(s string) string {
	if d, err := url.PathUnescape(s); err == nil {
		return d
	}
	return s
}

// Host is the scheme://host:port key used for per-site deduplication.
func (m *Message) Host() string {
	if m.URL == nil {
		return ""
	}
	port := m.URL.Port()
	if port == "" {
		port = map[string]string{"https": "443", "http": "80"}[m.URL.Scheme]
	}
	return m.URL.Scheme + "://" + strings.ToLower(m.URL.Hostname()) + ":" + port
}

// SafeURL is the message's URL without credentials and without the secret
// values found so far.
func (m *Message) SafeURL() string {
	f := Finding{URL: m.URL.String()}
	f.Scrub(m.Sensitive)
	return f.URL
}

// IsHTML reports whether the response is an HTML document.
func (m *Message) IsHTML() bool {
	return m.MIME == "text/html" || m.MIME == "application/xhtml+xml"
}

// IsJS reports whether the response is JavaScript.
func (m *Message) IsJS() bool {
	switch m.MIME {
	case "application/javascript", "text/javascript", "application/x-javascript", "application/ecmascript", "text/ecmascript":
		return true
	}
	return strings.HasSuffix(strings.ToLower(m.URL.Path), ".js") && (m.MIME == "" || m.MIME == "text/plain" || m.MIME == "application/octet-stream")
}

// IsText reports whether the body is worth reading as text.
func (m *Message) IsText() bool {
	if m.IsHTML() || m.IsJS() {
		return true
	}
	switch {
	case strings.HasPrefix(m.MIME, "text/"),
		strings.HasSuffix(m.MIME, "+json"), strings.HasSuffix(m.MIME, "+xml"),
		m.MIME == "application/json", m.MIME == "application/xml", m.MIME == "application/yaml",
		m.MIME == "application/x-yaml", m.MIME == "application/graphql-response+json":
		return true
	}
	return false
}

// Finding is one detection. Detector, Host and Key identify it for
// deduplication: the same detector reports the same Key on a host once per
// ZAP session.
type Finding struct {
	Detector    string         `json:"detector"`
	Name        string         `json:"name"`
	Risk        Risk           `json:"risk"`
	Confidence  Confidence     `json:"confidence"`
	MessageID   int            `json:"message_id"`
	URL         string         `json:"url"`
	Host        string         `json:"host"`
	Key         string         `json:"key"`
	Param       string         `json:"param,omitempty"`
	Evidence    string         `json:"evidence,omitempty"`
	Description string         `json:"description"`
	Solution    string         `json:"solution,omitempty"`
	OtherInfo   string         `json:"other_info,omitempty"`
	References  []string       `json:"references,omitempty"`
	CWE         int            `json:"cwe,omitempty"`
	WASC        int            `json:"wasc,omitempty"`
	Data        map[string]any `json:"data,omitempty"`
}

// Emit receives findings.
type Emit func(Finding)

// Detector inspects messages.
type Detector interface {
	Name() string
	Inspect(ctx context.Context, m *Message, emit Emit)
}

// Base fills the fields every finding about m shares.
func Base(detector string, m *Message, key string) Finding {
	return Finding{Detector: detector, MessageID: m.ID, URL: m.URL.String(), Host: m.Host(), Key: key, Confidence: ConfMedium}
}

// credentialRe matches the URL parameters whose value is a credential,
// whatever it looks like.
var credentialRe = regexp.MustCompile(`(?i)((?:^|[&;])(?:(?:(?:access|refresh|id|auth|session|api|csrf|xsrf)[_.-]?)?token|jwt|(?:x-)?api[_.-]?key|sig|signature|x-(?:amz|goog)-(?:signature|security-token)|client[_-]?secret|code_verifier|pass(?:word|wd)?|pwd|secret|session[_-]?id|sid|ticket|samlresponse)=)[^&;]+`)

var codeRe = regexp.MustCompile(`((?:^|[&;])code=)[^&;]+`)

// safeURL returns a URL without its user name and password, and without the
// values of parameters that carry credentials.
func safeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	q := credentialRe.ReplaceAllString(u.RawQuery, "${1}"+redacted)
	if isOAuthCallback(u.Query()) {
		q = codeRe.ReplaceAllString(q, "${1}"+redacted)
	}
	if u.User == nil && q == u.RawQuery {
		return raw
	}
	u.User, u.RawQuery = nil, q
	return u.String()
}

// Scrub prepares a finding for storage: it takes the credentials out of the
// URL (safeURL), replaces every secret value with "[redacted]", writes
// control characters as escapes and limits the length of each field (pages
// choose much of this text, and it ends up in logs, terminals and reports).
func (f *Finding) Scrub(secrets []string) {
	f.URL = safeURL(f.URL)
	var hidden []string
	for _, s := range secrets {
		if len(s) < minSecret {
			continue
		}
		hidden = append(hidden, s)
		if e := url.QueryEscape(s); e != s {
			hidden = append(hidden, e)
		}
	}
	// One secret can be part of another, whose rest would stay.
	slices.SortStableFunc(hidden, func(a, b string) int { return len(b) - len(a) })
	clean := func(s string, max int) string { return Truncate(CleanText(redact(s, hidden)), max) }
	f.URL = Truncate(redact(f.URL, hidden), 4000)
	f.Name = CleanText(f.Name)
	f.Param = clean(f.Param, 200)
	f.Evidence = clean(f.Evidence, 1000)
	f.Description = clean(f.Description, 4000)
	f.OtherInfo = clean(f.OtherInfo, 20000)
	if f.Data != nil {
		f.Data = cleanData(f.Data, func(s string) string { return clean(s, 1000) }).(map[string]any)
	}
}

// cleanData returns v with every string in it cleaned.
func cleanData(v any, clean func(string) string) any {
	switch v := v.(type) {
	case string:
		return clean(v)
	case []string:
		out := make([]string, len(v))
		for i, s := range v {
			out[i] = clean(s)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, x := range v {
			out[i] = cleanData(x, clean)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, x := range v {
			out[clean(k)] = cleanData(x, clean)
		}
		return out
	}
	return v // numbers and booleans
}

const redacted = "[redacted]"

// redact replaces the secrets in s, also where Truncate cut one short: what
// is left of it ends at the mark.
func redact(s string, secrets []string) string {
	for _, secret := range secrets {
		s = strings.ReplaceAll(s, secret, redacted)
	}
	for at := 0; len(secrets) > 0; {
		i := strings.Index(s[at:], cutMark)
		if i < 0 {
			break
		}
		i += at
		left := 0 // the longest beginning of a secret that ends here
		for _, secret := range secrets {
			for n := min(len(secret), i); n >= max(minSecret, left+1); n-- {
				if strings.HasSuffix(s[:i], secret[:n]) {
					left = n
					break
				}
			}
		}
		if left > 0 {
			s = s[:i-left] + redacted + s[i:]
			i += len(redacted) - left
		}
		at = i + len(cutMark)
	}
	return s
}

// CleanText writes control characters other than newline and tab, and the
// bidirectional override characters, as visible escapes.
func CleanText(s string) string {
	bad := func(r rune) bool {
		return r < 0x20 && r != '\n' && r != '\t' || r >= 0x7f && r <= 0x9f ||
			r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069
	}
	if strings.IndexFunc(s, bad) < 0 {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if bad(r) {
			fmt.Fprintf(&b, "\\u%04x", r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

const cutMark = "…"

// Truncate shortens s to n bytes, and marks that it did.
func Truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + cutMark
}
