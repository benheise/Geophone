// Package detect holds the sidecar's passive detectors. Each one inspects a
// message ZAP recorded (or a record from the egress guard's origins log) and
// emits findings; nothing here sends a request to the site.
package detect

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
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

	// Sensitive collects secret values detectors found in this message. They
	// are removed from every finding about it before one is stored or
	// raised (Finding.Scrub): a token in the query string would otherwise
	// be kept in full in each finding's URL.
	Sensitive []string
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

// Scrub prepares a finding for storage: it takes the user name and password
// out of the URL, replaces every secret value in the text fields with
// "[redacted]", and writes control characters as escapes (pages choose much of
// this text, and it ends up in logs, terminals and reports).
func (f *Finding) Scrub(secrets []string) {
	if u, err := url.Parse(f.URL); err == nil && u.User != nil {
		u.User = nil
		f.URL = u.String()
	}
	fields := []*string{&f.URL, &f.Param, &f.Evidence, &f.Description, &f.OtherInfo}
	for _, s := range secrets {
		if len(s) < 6 {
			continue // too short to tell from ordinary text
		}
		for _, p := range fields {
			if strings.Contains(*p, s) {
				*p = strings.ReplaceAll(*p, s, "[redacted]")
			}
			if e := url.QueryEscape(s); e != s && strings.Contains(*p, e) {
				*p = strings.ReplaceAll(*p, e, "[redacted]")
			}
		}
	}
	for _, p := range fields[1:] {
		*p = CleanText(*p)
	}
	f.Name = CleanText(f.Name)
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

// Truncate shortens s for evidence fields.
func Truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
