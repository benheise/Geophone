package detect

// Passive checks ZAP's own rules don't cover: JWT weaknesses, OAuth flow
// weaknesses, CORS origin reflection, F5 BIG-IP persistence cookies that
// reveal internal addresses, and parameters worth testing by hand. All of
// them read only what the browser already sent and received.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

// ---------------------------------------------------------------- JWT ----

var jwtRe = mustLitRegexp(`\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*`)

var sensitiveClaims = regexp.MustCompile(`(?i)^(?:password|passwd|pwd|secret|client_secret|ssn|social_security|credit_?card|card_?number|cvv|private_?key)$`)

// maxTokens is how many tokens of a message are looked at, and at most ten of
// one header or text.
const maxTokens = 50

// JWTDetector inspects JSON Web Tokens wherever the browser saw them.
type JWTDetector struct{}

func (JWTDetector) Name() string { return "jwt" }

func b64url(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

func shortHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:6])
}

func (d JWTDetector) Inspect(_ context.Context, m *Message, emit Emit) {
	type place struct{ where, text string }
	places := []place{{"URL", m.URL.EscapedPath() + "?" + m.URL.RawQuery}}
	for _, v := range m.ReqHeader.Values("Authorization") {
		places = append(places, place{"Authorization header", v})
	}
	for _, v := range m.ReqHeader.Values("Cookie") {
		places = append(places, place{"Cookie header", v})
	}
	for _, v := range m.RespHeader.Values("Set-Cookie") {
		places = append(places, place{"Set-Cookie header", v})
	}
	if m.IsText() {
		places = append(places, place{"response body", m.Text()})
	}
	seen := map[string]bool{}
	for _, p := range places {
		n := 0
		for _, tok := range jwtRe.FindAllString(p.text, -1) {
			m.Hide(tok)
			if seen[tok] || n == 10 || len(seen) == maxTokens {
				continue
			}
			seen[tok] = true
			n++
			d.check(m, tok, p.where, emit)
		}
	}
}

func (d JWTDetector) check(m *Message, tok, where string, emit Emit) {
	parts := strings.Split(tok, ".")
	hb, err1 := b64url(parts[0])
	pb, err2 := b64url(parts[1])
	if err1 != nil || err2 != nil {
		return
	}
	var hdr map[string]any
	var claims map[string]any
	if json.Unmarshal(hb, &hdr) != nil || json.Unmarshal(pb, &claims) != nil {
		return
	}
	alg, _ := hdr["alg"].(string)
	var keys []string
	for k := range claims {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	// A site issues such tokens again and again. One finding is enough for
	// those of a kind: from one issuer, with one header and set of claims.
	kind := shortHash(fmt.Sprintf("%q %q %q %q %s", alg, hdr["typ"], claims["iss"], keys, where))
	evidence := fmt.Sprintf("header %s, claims: %s", string(hb), strings.Join(keys, ", "))
	add := func(name string, risk Risk, desc, sol string, cwe int) {
		f := Base(d.Name(), m, name+":"+kind)
		f.Name = name
		f.Risk = risk
		f.Confidence = ConfHigh
		f.Evidence = Truncate(evidence, 300)
		f.Description = desc + " (seen in the " + where + ")."
		f.Solution = sol
		f.CWE = cwe
		f.References = []string{"https://datatracker.ietf.org/doc/html/rfc8725"}
		f.Data = map[string]any{"alg": alg, "where": where, "token_sha256_12": shortHash(tok)}
		emit(f)
	}
	if strings.EqualFold(alg, "none") {
		add("JWT Accepts No Signature (alg none)", High, "A JSON Web Token declares the \"none\" algorithm, so it carries no signature", "Reject unsigned tokens; pin the accepted algorithms on the server.", 347)
	} else if parts[2] == "" {
		add("JWT Without Signature", Medium, "A JSON Web Token has an empty signature part", "Sign every token and reject unsigned ones.", 347)
	}
	for _, h := range []string{"jku", "x5u", "jwk"} {
		if _, ok := hdr[h]; ok {
			add("JWT Header Names a Key Source ("+h+")", Low, fmt.Sprintf("The token header carries %q, which tells the verifier where to find the key. If the server honours it without an allowlist, anyone can sign tokens", h), "Ignore key references in token headers, or check them against a fixed allowlist.", 347)
		}
	}
	if kid, ok := hdr["kid"].(string); ok && strings.ContainsAny(kid, "/\\'\"|;") {
		add("JWT Key ID Contains Path or Query Characters", Low, fmt.Sprintf("The kid header %q contains characters used in path traversal or injection", Truncate(kid, 60)), "Treat kid as an opaque identifier looked up in a fixed key set.", 20)
	}
	if where == "URL" {
		add("JWT in URL", Medium, "A token travels in the URL, where it is kept in browser history, server and proxy logs and Referer headers", "Send tokens in the Authorization header or an HttpOnly cookie.", 598)
	}
	seen := m.Time
	if seen.IsZero() {
		seen = time.Now()
	}
	exp, hasExp := claims["exp"].(float64)
	iat, hasIat := claims["iat"].(float64)
	left := exp - float64(seen.Unix())
	switch {
	case !hasExp:
		add("JWT Without Expiry", Low, "The token has no exp claim, so it stays valid until the key changes", "Issue short-lived tokens with exp, and refresh them.", 613)
	case hasIat && exp-iat > 30*24*3600:
		add("Long-Lived JWT", Low, fmt.Sprintf("The token is valid for %.0f days", (exp-iat)/86400), "Keep access tokens short-lived (minutes to hours).", 613)
	case !hasIat && left > 30*24*3600:
		add("Long-Lived JWT", Low, fmt.Sprintf("The token stays valid for another %.0f days", left/86400), "Keep access tokens short-lived (minutes to hours).", 613)
	}
	var sens []string
	for _, k := range keys {
		if sensitiveClaims.MatchString(k) {
			sens = append(sens, k)
		}
	}
	if len(sens) > 0 {
		add("Sensitive Data in JWT Claims", Medium, fmt.Sprintf("The token's payload, readable by anyone holding it, has claims named %s", strings.Join(sens, ", ")), "Keep secrets and personal data out of token payloads; they are encoded, not encrypted.", 312)
	}
}

// -------------------------------------------------------------- OAuth ----

// isOAuthCallback reports whether a query is an authorization server's
// answer, which the browser takes to the application: with a code that the
// application trades for tokens.
func isOAuthCallback(q url.Values) bool {
	return q.Has("code") && (q.Has("state") || q.Has("session_state") || q.Has("iss") || q.Has("scope"))
}

// OAuthDetector flags weak OAuth 2.0 / OpenID Connect authorization requests.
type OAuthDetector struct{}

func (OAuthDetector) Name() string { return "oauth" }

func (d OAuthDetector) Inspect(_ context.Context, m *Message, emit Emit) {
	q := m.URL.Query()
	add := func(name string, risk Risk, key, desc, sol string, cwe int) {
		f := Base(d.Name(), m, name+":"+key)
		f.Name = name
		f.Risk = risk
		f.Confidence = ConfMedium
		f.Description = desc
		f.Solution = sol
		f.CWE = cwe
		f.References = []string{"https://datatracker.ietf.org/doc/html/rfc9700"}
		emit(f)
	}
	for _, p := range []string{"access_token", "id_token", "refresh_token"} {
		for _, v := range q[p] {
			m.Hide(v)
		}
		if q.Get(p) != "" {
			f := Base(d.Name(), m, "token-in-url:"+p+":"+m.URL.Path)
			f.Name = "OAuth Token in URL Query"
			f.Risk = Medium
			f.Param = p
			f.Evidence = p + "=" + Redact(q.Get(p))
			f.Description = "An OAuth token is sent in the URL query string, where logs, history and Referer headers keep it."
			f.Solution = "Send tokens in the Authorization header; use response_mode=form_post or the code flow."
			f.CWE = 598
			emit(f)
		}
	}
	rt, cid := q.Get("response_type"), q.Get("client_id")
	if rt == "" || cid == "" {
		return
	}
	key := cid + "@" + m.URL.Path
	types := strings.Fields(rt)
	has := func(s string) bool {
		for _, t := range types {
			if t == s {
				return true
			}
		}
		return false
	}
	if has("token") {
		add("OAuth Implicit Flow", Medium, "implicit:"+key, fmt.Sprintf("Client %q asks for tokens straight from the authorization endpoint (response_type=%s). The implicit flow is deprecated: tokens land in the URL fragment and browser history.", cid, rt), "Use the authorization code flow with PKCE.", 287)
	}
	if q.Get("state") == "" && q.Get("code_challenge") == "" {
		add("OAuth Request Without state or PKCE", Medium, "state:"+key, fmt.Sprintf("Client %q starts an authorization request with neither state nor a PKCE code_challenge, which leaves the redirect open to CSRF and code injection.", cid), "Send an unguessable state value and use PKCE.", 352)
	}
	if has("code") && q.Get("code_challenge") == "" {
		add("OAuth Code Flow Without PKCE", Low, "pkce:"+key, fmt.Sprintf("Client %q uses the code flow without a code_challenge. PKCE is required for public clients and recommended for all.", cid), "Add PKCE (S256) to every authorization request.", 345)
	}
	if strings.EqualFold(q.Get("code_challenge_method"), "plain") {
		add("OAuth PKCE Uses plain", Low, "plain:"+key, "The PKCE challenge method is plain, which gives no protection if the request is observed.", "Use code_challenge_method=S256.", 327)
	}
	if ru, err := url.Parse(q.Get("redirect_uri")); err == nil && ru.Scheme == "http" {
		if h := ru.Hostname(); h != "localhost" && h != "127.0.0.1" && h != "::1" {
			add("OAuth Redirect URI Over HTTP", Medium, "http-redirect:"+key, fmt.Sprintf("Authorization codes or tokens for client %q are sent to %s over plain HTTP.", cid, ru.Host), "Register HTTPS redirect URIs only.", 319)
		}
	}
}

// --------------------------------------------------------------- CORS ----

// CORSDetector flags responses that echo the request's Origin back.
type CORSDetector struct{}

func (CORSDetector) Name() string { return "cors" }

// SiteOf returns the registrable domain a host name belongs to (example.co.uk
// for a.b.example.co.uk), or the host itself when it has none.
func SiteOf(host string) string {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	if net.ParseIP(h) != nil {
		return h
	}
	if s, err := publicsuffix.EffectiveTLDPlusOne(h); err == nil {
		return s
	}
	return h
}

func (d CORSDetector) Inspect(_ context.Context, m *Message, emit Emit) {
	origin := m.ReqHeader.Get("Origin")
	acao := m.RespHeader.Get("Access-Control-Allow-Origin")
	if origin == "" || acao == "" {
		return
	}
	creds := strings.EqualFold(m.RespHeader.Get("Access-Control-Allow-Credentials"), "true")
	f := Base(d.Name(), m, "")
	f.CWE, f.WASC = 942, 14
	f.References = []string{"https://portswigger.net/web-security/cors"}
	f.Solution = "Compare the Origin header against a fixed allowlist of exact origins; never echo it back unchecked, and never allow null with credentials."
	if acao == "null" && creds {
		f.Key = "null-creds:" + m.URL.Path
		f.Name = "CORS Allows the null Origin With Credentials"
		f.Risk = Medium
		f.Evidence = "Access-Control-Allow-Origin: null"
		f.Description = "The response allows the null origin with credentials. Sandboxed iframes and local files send Origin: null, so any page can read this response with the user's cookies."
		emit(f)
		return
	}
	if acao != origin || origin == "null" {
		return
	}
	o, err := url.Parse(origin)
	if err != nil || o.Host == "" || strings.EqualFold(o.Host, m.URL.Host) {
		return
	}
	cross := SiteOf(o.Hostname()) != SiteOf(m.URL.Hostname())
	f.Key = "reflect:" + origin
	f.Evidence = "Origin: " + origin + " -> Access-Control-Allow-Origin: " + acao
	switch {
	case creds && cross:
		f.Name = "CORS Reflects a Cross-Site Origin With Credentials"
		f.Risk = Medium
		f.Confidence = ConfLow // an allowlisted partner origin looks the same
		f.Description = fmt.Sprintf("The request came from %s and the response allowed exactly that origin with credentials. If the server reflects any Origin, every site can read authenticated responses. Confirm by repeating the request with an unrelated Origin.", origin)
	case creds:
		f.Name = "CORS Allows a Related Origin With Credentials"
		f.Risk = Info
		f.Description = fmt.Sprintf("%s may read authenticated responses from this endpoint. That is often intended; check the server validates Origin against an exact allowlist rather than a suffix or regex.", origin)
	default:
		return
	}
	emit(f)
}

// ---------------------------------------------------------- BIG-IP -------

var (
	bigipV4   = regexp.MustCompile(`^(\d{1,10})\.(\d{1,5})\.0000$`)
	bigipRD4  = regexp.MustCompile(`^rd\d+o00000000000000000000ffff([0-9a-f]{8})o(\d{1,5})$`)
	bigipV6   = regexp.MustCompile(`^vi([0-9a-f]{32})\.(\d{1,5})$`)
	bigipRD6  = regexp.MustCompile(`^rd\d+o([0-9a-f]{32})o(\d{1,5})$`)
	bigipName = regexp.MustCompile(`^BIGipServer(.*)$`)
)

// DecodeBigIP returns the pool member address hidden in a BIG-IP
// persistence cookie, or "" if it is encrypted or not recognised.
func DecodeBigIP(v string) string {
	member := func(ip net.IP, port string, swapped bool) string {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return ""
		}
		p := uint16(n)
		if swapped {
			p = p>>8 | p<<8
		}
		return net.JoinHostPort(ip.String(), strconv.Itoa(int(p)))
	}
	if m := bigipV4.FindStringSubmatch(v); m != nil {
		n, err := strconv.ParseUint(m[1], 10, 32)
		if err != nil {
			return ""
		}
		b := make([]byte, 4)
		binary.LittleEndian.PutUint32(b, uint32(n))
		return member(b, m[2], true)
	}
	for _, c := range []struct {
		re      *regexp.Regexp
		swapped bool
	}{{bigipRD4, false}, {bigipV6, true}, {bigipRD6, false}} {
		if m := c.re.FindStringSubmatch(v); m != nil {
			b, err := hex.DecodeString(m[1])
			if err != nil {
				return ""
			}
			return member(b, m[2], c.swapped)
		}
	}
	return ""
}

// BigIPDetector decodes F5 BIG-IP persistence cookies.
type BigIPDetector struct{}

func (BigIPDetector) Name() string { return "bigip" }

func (d BigIPDetector) Inspect(_ context.Context, m *Message, emit Emit) {
	for name, val := range cookieNames(m.RespHeader, m.ReqHeader) {
		pm := bigipName.FindStringSubmatch(name)
		if pm == nil {
			continue
		}
		addr := DecodeBigIP(val)
		if addr == "" {
			continue
		}
		f := Base(d.Name(), m, name+"="+addr)
		f.Name = "Internal Address in F5 BIG-IP Cookie"
		f.Risk = Low
		f.Confidence = ConfHigh
		f.Param = name
		f.Evidence = name + "=" + val
		f.Description = fmt.Sprintf("The BIG-IP persistence cookie for pool %q encodes the back-end server %s.", pm[1], addr)
		f.Solution = "Enable cookie encryption in the BIG-IP persistence profile."
		f.CWE, f.WASC = 200, 13
		f.References = []string{"https://my.f5.com/manage/s/article/K14784"}
		f.Data = map[string]any{"pool": pm[1], "member": addr}
		emit(f)
	}
}

// -------------------------------------------------------- Parameters -----

var paramClasses = []struct {
	class, why string
	re         *regexp.Regexp
}{
	{"Server-side request forgery", "the server may fetch the URL it is given",
		regexp.MustCompile(`(?i)^(?:url|uri|link|src|source|dest|destination|feed|webhook|callback_?url|image_?url|img_?url|proxy|fetch|endpoint|host|domain|site|server)$`)},
	{"Open redirect", "the response may redirect to the value",
		regexp.MustCompile(`(?i)^(?:redirect|redirect_?(?:uri|url|to)|return|return_?(?:to|url|path)|returnurl|next|continue|goto|go|target|forward|rurl|back(?:_?url)?)$`)},
	{"File path / inclusion", "the server may read or include the file named",
		regexp.MustCompile(`(?i)^(?:file|filename|file_?name|path|filepath|template|tpl|include|inc|doc|document|folder|dir|download|page|view|load|read|layout)$`)},
	{"Command or code execution", "the value may reach a shell or interpreter",
		regexp.MustCompile(`(?i)^(?:cmd|command|exec|execute|run|shell|ping|eval|code|query_?cmd|process|daemon)$`)},
}

// maxLeads is how many parameters of one message are reported. Names are told
// apart by upper and lower case, so there can be thousands.
const maxLeads = 250

// ParamsDetector lists request parameters whose names suggest a manual test.
type ParamsDetector struct{}

func (ParamsDetector) Name() string { return "params" }

func (d ParamsDetector) Inspect(_ context.Context, m *Message, emit Emit) {
	query, form := m.URL.Query(), url.Values{}
	if strings.HasPrefix(strings.ToLower(m.ReqHeader.Get("Content-Type")), "application/x-www-form-urlencoded") {
		form, _ = url.ParseQuery(string(m.ReqBody))
	}
	all := maps.Clone(form)
	maps.Copy(all, query)
	if isOAuthCallback(all) || all.Has("grant_type") {
		all.Del("code") // not one that a server runs
	}
	path := m.URL.Path
	if len(path) > maxKey/2 {
		path = path[:maxKey/2] + shortHash(path)
	}
	leads := 0
	for _, name := range slices.Sorted(maps.Keys(all)) {
		for _, c := range paramClasses {
			if !c.re.MatchString(name) {
				continue
			}
			if leads++; leads > maxLeads {
				return
			}
			val := all.Get(name)
			conf := ConfLow
			if strings.Contains(val, "://") || strings.HasPrefix(val, "/") {
				conf = ConfMedium
			}
			f := Base(d.Name(), m, c.class+":"+path+":"+name)
			f.Name = "Parameter Worth Testing: " + c.class
			f.Risk = Info
			f.Confidence = conf
			f.Param = name
			what := "The parameter"
			f.Evidence = name + "=" + Truncate(val, 80)
			if !query.Has(name) {
				// What people type into forms is not copied: the message in
				// ZAP has it, and a code can be one that signs them in.
				what, f.Evidence = "The form field", name+"="
			}
			f.Description = fmt.Sprintf("%s %q on %s is a common carrier for %s issues: %s. This is a lead for manual testing, not a vulnerability.", what, name, Truncate(path, 300), strings.ToLower(c.class), c.why)
			emit(f)
		}
	}
}
