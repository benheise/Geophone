package detect

// Checks on the egress guard's origins log (ZAP_SHARE_DIR/origins.jsonl):
// what each site's real certificate and TLS connection look like, which ZAP
// itself never sees because it re-signs everything, and whether the address
// the guard dialled belongs to a CDN, WAF or cloud provider (IP ranges from
// ProjectDiscovery's cdncheck data, MIT, pinned in data.lock).

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"
)

// OriginCert and Origin mirror the launcher's origins log format.
type OriginCert struct {
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	KeyType   string    `json:"key_type"`
	KeyBits   int       `json:"key_bits"`
	SigAlg    string    `json:"sig_alg"`
	DNSNames  []string  `json:"dns_names,omitempty"`
	SelfSig   bool      `json:"self_signed,omitempty"`
}

type Origin struct {
	Time        time.Time    `json:"time"`
	Scheme      string       `json:"scheme"`
	Host        string       `json:"host"`
	Port        string       `json:"port"`
	IP          string       `json:"ip,omitempty"`
	Error       string       `json:"error,omitempty"`
	Verified    bool         `json:"verified"`
	SkipVerify  bool         `json:"skip_verify,omitempty"`
	TLSVersion  string       `json:"tls_version,omitempty"`
	Cipher      string       `json:"cipher,omitempty"`
	ALPN        string       `json:"alpn,omitempty"`
	OCSPStapled bool         `json:"ocsp_stapled,omitempty"`
	Chain       []OriginCert `json:"chain,omitempty"`
}

// Key is the same scheme://host:port key messages use.
func (o *Origin) Key() string { return o.Scheme + "://" + strings.ToLower(o.Host) + ":" + o.Port }

// OriginDetector inspects origins log records. Findings attach to a message
// ZAP recorded for that site (messageID, url).
type OriginDetector interface {
	Name() string
	InspectOrigin(ctx context.Context, o *Origin, messageID int, url string, emit Emit)
}

func originFinding(det string, o *Origin, id int, url, key string) Finding {
	return Finding{Detector: det, MessageID: id, URL: url, Host: o.Key(), Key: key, Confidence: ConfHigh}
}

// ----------------------------------------------------------- TLS ---------

// TLSDetector reports weaknesses in the certificates and TLS parameters
// sites actually use.
type TLSDetector struct {
	Now func() time.Time // for records without a time; nil: time.Now
}

func (TLSDetector) Name() string { return "tls" }

func (d TLSDetector) InspectOrigin(_ context.Context, o *Origin, id int, url string, emit Emit) {
	// A record can be old (the sidecar was down, or is new next to a ZAP that
	// has been running for weeks), and so is the certificate in it: what
	// counts is how long it had left then.
	at := o.Time
	if at.IsZero() {
		if at = time.Now(); d.Now != nil {
			at = d.Now()
		}
	}
	add := func(key, name string, risk Risk, ev, desc, sol string, cwe int) {
		f := originFinding(d.Name(), o, id, url, key)
		f.Name, f.Risk, f.Evidence, f.Description, f.Solution, f.CWE = name, risk, ev, desc, sol, cwe
		emit(f)
	}
	if strings.HasPrefix(o.Error, "certificate verification failed") {
		add("verify", "Site Certificate Failed Verification", Medium, o.Error,
			"The egress guard refused this site because its certificate did not verify, and the browser was shown an error page instead. The site is misconfigured, or the connection is being intercepted.",
			"Fix the site's certificate. For a lab host you trust, list it in ZAP_TLS_SKIP_VERIFY or add its CA with ZAP_TLS_CA_FILE.", 295)
		return
	}
	if o.Scheme != "https" || len(o.Chain) == 0 {
		return
	}
	if o.SkipVerify {
		add("skip-verify", "Site Certificate Not Verified (Skip List)", Info, "ZAP_TLS_SKIP_VERIFY",
			"This host is in ZAP_TLS_SKIP_VERIFY, so nothing checked its certificate. Anyone on the path could impersonate it.",
			"Prefer adding the host's CA with ZAP_TLS_CA_FILE over skipping verification.", 295)
	}
	leaf := o.Chain[0]
	left := leaf.NotAfter.Sub(at)
	days := fmt.Sprintf("When it was seen on %s, the site's certificate had %.1f days left.", at.Format(time.DateOnly), left.Hours()/24)
	switch {
	case left < 0:
		add("expired", "Site Certificate Expired", Medium, "notAfter "+leaf.NotAfter.Format(time.DateOnly),
			"The site's certificate had expired when it was seen on "+at.Format(time.DateOnly)+".", "Renew the certificate.", 298)
	case left < 7*24*time.Hour:
		add("expiring", "Site Certificate Expires Within 7 Days", Medium, "notAfter "+leaf.NotAfter.Format(time.DateOnly),
			days, "Renew the certificate, and automate renewal.", 298)
	case left < 30*24*time.Hour:
		add("expiring", "Site Certificate Expires Within 30 Days", Low, "notAfter "+leaf.NotAfter.Format(time.DateOnly),
			days, "Renew the certificate, and automate renewal.", 298)
	}
	if life := leaf.NotAfter.Sub(leaf.NotBefore); life > 398*24*time.Hour && o.Verified && !leaf.SelfSig {
		add("lifetime", "Site Certificate Valid Longer Than 398 Days", Info, fmt.Sprintf("%.0f days", life.Hours()/24),
			"Browsers reject publicly trusted certificates valid longer than 398 days. This one chains to a private or locally trusted CA, or browsers will refuse it.",
			"Issue shorter-lived certificates.", 324)
	}
	for i, c := range o.Chain {
		role := "leaf"
		if i > 0 {
			role = "intermediate"
		}
		if c.SelfSig && i > 0 {
			continue // a root sent along with the chain; its signature is not checked
		}
		if c.KeyType == "RSA" && c.KeyBits < 2048 || c.KeyType == "ECDSA" && c.KeyBits < 256 {
			add("weak-key:"+role, "Weak Key in Site Certificate", Medium, fmt.Sprintf("%s %s %d-bit", role, c.KeyType, c.KeyBits),
				fmt.Sprintf("The %s certificate uses a %d-bit %s key.", role, c.KeyBits, c.KeyType), "Use RSA 2048+ or ECDSA P-256+.", 326)
		}
		if a := strings.ToUpper(c.SigAlg); strings.Contains(a, "SHA1") || strings.Contains(a, "MD5") {
			add("weak-sig:"+role, "Weak Signature in Site Certificate", Medium, role+" "+c.SigAlg,
				fmt.Sprintf("The %s certificate is signed with %s.", role, c.SigAlg), "Reissue with a SHA-256 or stronger signature.", 328)
		}
	}
	if o.TLSVersion == "TLS 1.2" && o.Cipher != "" && !strings.Contains(o.Cipher, "ECDHE") && !strings.Contains(o.Cipher, "DHE") {
		add("no-fs", "TLS Without Forward Secrecy", Low, o.Cipher,
			"The site negotiated a TLS 1.2 cipher suite without ephemeral key exchange: anyone who later obtains the server's key can decrypt recorded traffic.",
			"Prefer ECDHE cipher suites, and enable TLS 1.3.", 327)
	}
	if o.TLSVersion == "TLS 1.2" && strings.Contains(o.Cipher, "_CBC_") {
		add("cbc", "TLS Uses a CBC Cipher Suite", Info, o.Cipher,
			"The site negotiated a CBC-mode cipher suite even though a modern client offered AEAD suites.", "Prefer AES-GCM or ChaCha20-Poly1305 suites, and enable TLS 1.3.", 327)
	}
}

// ----------------------------------------------------- CDN / WAF / cloud -

type cidrEntry struct {
	prefix   netip.Prefix
	kind     string
	provider string
}

// CDNRanges is cdncheck's provider data, compiled.
type CDNRanges struct {
	entries  []cidrEntry
	suffixes map[string]string // host suffix -> provider
}

// LoadCDNRanges reads cdncheck's sources_data.json.
func LoadCDNRanges(path string) (*CDNRanges, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var raw map[string]map[string][]string
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("cdncheck data: %w", err)
	}
	r := &CDNRanges{suffixes: map[string]string{}}
	for _, kind := range []string{"waf", "cdn", "cloud"} {
		for provider, cidrs := range raw[kind] {
			for _, c := range cidrs {
				p, err := netip.ParsePrefix(strings.TrimSpace(c))
				if err != nil {
					continue
				}
				r.entries = append(r.entries, cidrEntry{p.Masked(), kind, provider})
			}
		}
	}
	for provider, sfx := range raw["common"] {
		for _, s := range sfx {
			r.suffixes[strings.ToLower(strings.TrimPrefix(s, "."))] = provider
		}
	}
	if len(r.entries) == 0 {
		return nil, fmt.Errorf("cdncheck data: no ranges")
	}
	// Most specific first, so a WAF range inside a cloud range wins.
	sort.SliceStable(r.entries, func(i, j int) bool { return r.entries[i].prefix.Bits() > r.entries[j].prefix.Bits() })
	return r, nil
}

// Lookup returns the kind and provider of an address.
func (r *CDNRanges) Lookup(ip string) (kind, provider string, ok bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return "", "", false
	}
	a = a.Unmap()
	for _, e := range r.entries {
		if e.prefix.Contains(a) {
			return e.kind, e.provider, true
		}
	}
	return "", "", false
}

// Suffix returns the provider whose domain the host name ends with.
func (r *CDNRanges) Suffix(host string) (string, bool) {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	for {
		if p, ok := r.suffixes[h]; ok {
			return p, true
		}
		i := strings.IndexByte(h, '.')
		if i < 0 {
			return "", false
		}
		h = h[i+1:]
	}
}

// CDNDetector names the CDN, WAF or cloud provider in front of each site.
type CDNDetector struct {
	Ranges *CDNRanges
	// LookupCNAME resolves CNAMEs when online; nil skips the CNAME check.
	LookupCNAME func(ctx context.Context, host string) (string, error)
}

func (CDNDetector) Name() string { return "cdn" }

func (d CDNDetector) InspectOrigin(ctx context.Context, o *Origin, id int, url string, emit Emit) {
	if o.IP == "" {
		return
	}
	kind, provider, ok := d.Ranges.Lookup(o.IP)
	via := "address " + o.IP
	if !ok && d.LookupCNAME != nil && net.ParseIP(o.Host) == nil {
		if cname, err := d.LookupCNAME(ctx, o.Host); err == nil && cname != "" && !strings.EqualFold(strings.TrimSuffix(cname, "."), o.Host) {
			if p, found := d.Ranges.Suffix(cname); found {
				kind, provider, ok, via = "cdn", p, true, "CNAME "+strings.TrimSuffix(cname, ".")
			}
		}
	}
	if !ok {
		return
	}
	label := map[string]string{"cdn": "CDN", "waf": "WAF", "cloud": "cloud"}[kind]
	f := originFinding(d.Name(), o, id, url, kind+":"+provider)
	f.Name = "Hosting Provider Identified (" + label + ")"
	f.Risk = Info
	f.Evidence = via
	f.Description = fmt.Sprintf("%s is served from %s (%s), by %s.", o.Host, provider, label, via)
	f.OtherInfo = "Provider ranges: ProjectDiscovery cdncheck (MIT)."
	f.Data = map[string]any{"kind": kind, "provider": provider, "ip": o.IP}
	emit(f)
}
