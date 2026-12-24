// Package detect holds the sidecar's passive detectors. Each one inspects a
// message ZAP recorded (or a record from the egress guard's origins log) and
// emits findings; nothing here sends a request to the site.
package detect

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/url"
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

	// hidden are the secret values detectors found in this message (Hide).
	// They are removed from every finding about it before one is stored or
	// raised (Finding.Scrub): a token in the query string would otherwise be
	// kept in full in each finding's URL.
	hidden map[string]bool
	mask   *Mask // made from them; nil: not yet

	// address is URL as a string, made once: a finding needs it, and one
	// message can have thousands of them and a URL of a megabyte.
	address   string
	addressOf *url.URL

	// text and lower are the response body as the detectors read it, made
	// once for all of them, from the body that begins at textOf.
	text, lower string
	textOf      *byte
}

// Address is the message's URL as a string.
func (m *Message) Address() string {
	if m.addressOf != m.URL {
		m.address, m.addressOf = m.URL.String(), m.URL
	}
	return m.address
}

// Size is about how many bytes the message has.
func (m *Message) Size() int {
	n := len(m.Address()) + len(m.ReqBody) + len(m.RespBody)
	for _, h := range []http.Header{m.ReqHeader, m.RespHeader} {
		for name, values := range h {
			for _, v := range values {
				n += len(name) + len(v)
			}
		}
	}
	return n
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

// Hide records a secret found in the message, for Mask. It returns whether
// the secret is new.
func (m *Message) Hide(secret string) bool {
	if len(secret) < minSecret || m.hidden[secret] {
		return false
	}
	if m.hidden == nil {
		m.hidden = map[string]bool{}
	}
	m.hidden[secret], m.mask = true, nil
	return true
}

// Mask takes the secrets found so far out of findings.
func (m *Message) Mask() *Mask {
	if m.mask == nil {
		m.mask = newMask(slices.Collect(maps.Keys(m.hidden)))
	}
	return m.mask
}

// HostMask takes those that are in the name of the message's host out of
// findings about the host that are made without the message. It is nil if
// there are none. What doesn't look like one doesn't count: a page can send the
// name itself as a password.
func (m *Message) HostMask() *Mask {
	host := normal(m.URL.Hostname())
	var in []string
	for s := range m.hidden {
		if isToken(s) && strings.Contains(host, normal(s)) {
			in = append(in, strings.Clone(s)) // it can be a part of the page, and keep all of that in memory
		}
	}
	if len(in) == 0 {
		return nil
	}
	return newMask(in)
}

// maxParams is how many parameters of an address or a form are looked at. Go
// returns none if there are more than 10,000.
const maxParams = 5000

// parseQuery returns the parameters of a query string or a form.
func parseQuery(raw string) url.Values {
	at := -1
	for range maxParams {
		i := strings.IndexByte(raw[at+1:], '&')
		if i < 0 {
			at = len(raw)
			break
		}
		at += 1 + i
	}
	v, _ := url.ParseQuery(raw[:at])
	return v
}

// splitQuery returns the name=value pairs of a raw query string.
func splitQuery(q string) []string {
	return strings.FieldsFunc(q, func(r rune) bool { return r == '&' || r == ';' })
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
	return m.Mask().cleanURL(m.Address())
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
	Source      string         `json:"-"` // the site whose limits it counts towards; "": that of Host
	Name        string         `json:"name"`
	Risk        Risk           `json:"risk"`
	Confidence  Confidence     `json:"confidence"`
	MessageID   int            `json:"message_id"`
	MessageTime time.Time      `json:"message_time"` // it tells the message from one of another history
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

	host, source string // Host and Source before Scrub (Unscrubbed)
}

// Unscrubbed returns Host and Source as they were before Scrub. Findings are
// told apart and counted by them: by what Scrub leaves, two hosts can be the
// same, and a site decides about that, because it can have the names of others
// taken for secrets. They are not for anyone to read.
func (f Finding) Unscrubbed() (host, source string) {
	if f.host == "" {
		return f.Host, f.Source
	}
	return f.host, f.source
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
	return Finding{Detector: detector, MessageID: m.ID, MessageTime: m.Time, URL: m.Address(), Host: m.Host(), Key: key, Confidence: ConfMedium}
}

// How long the texts of a finding can be, in bytes.
const (
	maxURL         = 4000
	maxParam       = 200
	maxEvidence    = 1000
	maxDescription = 4000
	maxOther       = 20000
	maxData        = 1000 // each text in it
	maxKey         = 1000
)

// texts puts every text of a finding through a function that is told how long
// it can be, except for the URL, which has rules of its own.
func (f *Finding) texts(change func(s string, limit int) string) {
	f.Param = change(f.Param, maxParam)
	f.Evidence = change(f.Evidence, maxEvidence)
	f.Description = change(f.Description, maxDescription)
	f.OtherInfo = change(f.OtherInfo, maxOther)
	if f.Data != nil {
		f.Data = cleanData(f.Data, func(s string) string { return change(s, maxData) }).(map[string]any)
	}
}

// Shorten cuts what Scrub won't read. Findings about a message wait for each
// other, and a page chooses how long the texts are that they quote.
func (f *Finding) Shorten() {
	f.texts(func(s string, limit int) string {
		if n := limit + 2*spare; len(s) > n {
			return strings.Clone(s[:n])
		}
		return s
	})
	if len(f.Key) > maxKey {
		f.Key = f.Key[:maxKey-20] + ":" + shortHash(f.Key)
	}
}

// Scrub prepares a finding for storage: it takes the user name and password
// out of the URL, replaces every credential with "[redacted]" (Mask), writes
// control characters as escapes and limits the length of each field (pages
// choose much of this text, and it ends up in logs, terminals and reports).
func (f *Finding) Scrub(k *Mask) {
	f.URL = k.cleanURL(f.URL)
	f.host, f.source = f.Unscrubbed()
	f.Host, f.Source = k.clean(f.Host, maxURL, true), k.clean(f.Source, maxURL, false) // https://<token>.evil.example
	f.Name = CleanText(f.Name)
	f.texts(func(s string, limit int) string { return k.clean(s, limit, false) })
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
