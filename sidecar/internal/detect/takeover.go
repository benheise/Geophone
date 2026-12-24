package detect

// Subdomain takeover: a response carrying an unclaimed-service page ("The
// specified bucket does not exist", ...) from a host whose DNS points at that
// service. Fingerprints come from EdOverflow/can-i-take-over-xyz (CC BY 4.0,
// pinned in data.lock). Only services that list marks vulnerable, with an
// HTTP fingerprint and a CNAME to check, are used: a page alone ("404 Not
// Found") proves nothing, so without a CNAME lookup (SIDECAR_ONLINE=false)
// the check is off. The lookup happens only after a page matched.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
)

type takeoverService struct {
	Service     string   `json:"service"`
	CNAME       []string `json:"cname"`
	Fingerprint string   `json:"fingerprint"`
	NXDomain    bool     `json:"nxdomain"`
	Vulnerable  bool     `json:"vulnerable"`
	Status      string   `json:"status"`
	HTTPStatus  *int     `json:"http_status"` // that the page comes with; nil: not said
	Discussion  string   `json:"discussion"`

	re *litRegexp // fingerprints written as regular expressions
}

// TakeoverDB holds the services whose dangling records can be claimed.
type TakeoverDB struct{ services []takeoverService }

// LoadTakeoverDB reads can-i-take-over-xyz's fingerprints.json.
func LoadTakeoverDB(path string) (*TakeoverDB, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var all []takeoverService
	if err := json.Unmarshal(data, &all); err != nil {
		return nil, fmt.Errorf("takeover fingerprints: %w", err)
	}
	db := &TakeoverDB{}
	for _, s := range all {
		if !s.Vulnerable || s.NXDomain || len(s.CNAME) == 0 || len(s.Fingerprint) < 8 ||
			s.Fingerprint == "NXDOMAIN" || strings.HasPrefix(s.Fingerprint, "HTTP_STATUS=") {
			continue
		}
		// A few fingerprints are regular expressions (".*", "\."), with "|"
		// written as an HTML entity.
		if strings.ContainsAny(s.Fingerprint, `\|`) || strings.Contains(s.Fingerprint, ".*") || strings.Contains(s.Fingerprint, "&#124;") {
			pattern := strings.ReplaceAll(s.Fingerprint, "&#124;", "|")
			re, err := regexp.Compile(pattern)
			if err != nil {
				continue
			}
			s.re = &litRegexp{Regexp: re, lits: requiredLiterals(pattern)}
		}
		db.services = append(db.services, s)
	}
	return db, nil
}

// Services returns how many services are checked.
func (db *TakeoverDB) Services() int { return len(db.services) }

// TakeoverDetector flags unclaimed-service pages on hosts whose CNAME
// points at the service.
type TakeoverDetector struct {
	DB          *TakeoverDB
	LookupCNAME func(ctx context.Context, host string) (string, error) // nil: off
}

func (TakeoverDetector) Name() string { return "takeover" }

func (s *takeoverService) matches(body string) (string, bool) {
	if s.re != nil {
		if loc := s.re.FindStringIndex(body); loc != nil {
			return body[loc[0]:loc[1]], true
		}
		return "", false
	}
	if strings.Contains(body, s.Fingerprint) {
		return s.Fingerprint, true
	}
	return "", false
}

func (d TakeoverDetector) Inspect(ctx context.Context, m *Message, emit Emit) {
	if d.LookupCNAME == nil || len(m.RespBody) == 0 || len(m.RespBody) > 256<<10 || m.Status < 200 {
		return
	}
	body := m.Text()
	host := strings.ToLower(m.URL.Hostname())
	cname := ""
	looked := false
	for i := range d.DB.services {
		s := &d.DB.services[i]
		ev, ok := s.matches(body)
		if !ok || s.HTTPStatus != nil && *s.HTTPStatus != m.Status {
			continue
		}
		if !looked {
			looked = true
			c, err := d.LookupCNAME(ctx, host)
			if err != nil {
				return
			}
			cname = strings.ToLower(strings.TrimSuffix(c, "."))
			if cname == host {
				return // no CNAME
			}
		}
		matched := false
		for _, want := range s.CNAME {
			want = strings.ToLower(strings.TrimPrefix(want, "."))
			if cname == want || strings.HasSuffix(cname, "."+want) {
				matched = true
			}
		}
		if !matched {
			continue
		}
		f := Base(d.Name(), m, s.Service)
		f.Name = "Potential Subdomain Takeover (" + s.Service + ")"
		f.Risk = High
		f.Confidence = ConfMedium
		f.Evidence = Truncate(ev, 120)
		f.Description = fmt.Sprintf("%s is an alias (CNAME) of %s, and %s answers with its page for an unclaimed resource. Anyone who claims that resource on %s can serve content, and set cookies, on this host.", host, cname, s.Service, s.Service)
		f.Solution = "Remove the DNS record, or claim the resource on " + s.Service + " again."
		f.CWE = 350
		f.References = []string{"https://github.com/EdOverflow/can-i-take-over-xyz"}
		f.OtherInfo = "CNAME: " + cname + "\nFingerprints: EdOverflow/can-i-take-over-xyz (CC BY 4.0). " + s.Discussion
		f.Data = map[string]any{"service": s.Service, "cname": cname}
		if s.HTTPStatus == nil && m.Status < 400 {
			// A page that works, and only quotes the message, does too.
			f.Risk, f.Confidence = Medium, ConfLow
			f.Description += fmt.Sprintf(" The page came with status %d, though, and not with an error, so it can also be one that only quotes that message.", m.Status)
		}
		emit(f)
	}
}
