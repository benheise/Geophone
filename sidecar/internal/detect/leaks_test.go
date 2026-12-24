package detect

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// A request of a page, written short: a line with method and address, then
// headers, and after an empty line the body. "< " begins a header of the
// response, and "<< " its body, as JSON.
func request(t *testing.T, text string) *Message {
	t.Helper()
	head, body, _ := strings.Cut(text, "\n\n")
	lines := strings.Split(head, "\n")
	method, address, ok := strings.Cut(strings.TrimSpace(lines[0]), " ")
	if !ok {
		t.Fatalf("no address in %q", text)
	}
	m := msg(t, address, "text/html", nil, "")
	m.Method, m.ReqBody = method, []byte(body)
	for _, line := range lines[1:] {
		line = strings.TrimSpace(line)
		h := m.ReqHeader
		if json, ok := strings.CutPrefix(line, "<< "); ok {
			m.MIME, m.RespBody = "application/json", []byte(json)
			continue
		} else if l, ok := strings.CutPrefix(line, "< "); ok {
			h, line = m.RespHeader, l
		}
		name, value, _ := strings.Cut(line, ": ")
		h.Add(name, value)
	}
	return m
}

// leakRules are the rules of the detectors here, made once: many tests need a
// new detector for each request.
var leakRules struct {
	sync.Once
	rules *SecretRules
}

func newLeaks(t *testing.T) *LeaksDetector {
	t.Helper()
	leakRules.Do(func() { leakRules.rules = fixtureRules(t) })
	return NewLeaksDetector(leakRules.rules, []byte("k"))
}

// leakTest puts requests through a detector and looks at what it says.
type leakTest struct {
	*testing.T
	d       *LeaksDetector
	secrets []string
}

func leaksIn(t *testing.T) *leakTest { return &leakTest{T: t, d: newLeaks(t)} }

// secret returns a value that no finding may give away, and hidden notes that
// for another one.
func (t *leakTest) secret(n int) string { return t.hidden("7a" + randAlnum(t.T, n-2)) }

func (t *leakTest) hidden(s string) string {
	t.secrets = append(t.secrets, s)
	return s
}

// after returns what a new detector says of the last of some requests.
func (t *leakTest) after(requests ...string) string {
	t.Helper()
	t.d = newLeaks(t.T)
	return t.sees(requests...)
}

// sees returns the names of the findings about the last of some requests,
// with where the credential was.
func (t *leakTest) sees(requests ...string) string {
	t.Helper()
	var names []string
	for i, text := range requests {
		m := request(t.T, text)
		var all []Finding
		t.d.Inspect(context.Background(), m, func(f Finding) { all = append(all, f) })
		names = nil
		for _, f := range all {
			f.Shorten()
			f.Scrub(m.Mask())
			names = append(names, fmt.Sprintf("%s (%s, %s)", f.Name, f.Data["where"], f.Risk))
			s := stored(f)
			for _, secret := range t.secrets {
				if part := reveals(s, secret); part != "" {
					t.Errorf("request %d, %.300q: %q of %q is in %s", i+1, text, part, secret, s)
				}
			}
		}
	}
	slices.Sort(names)
	return strings.Join(names, "|")
}

var (
	escapes = regexp.MustCompile(`%[0-9A-Fa-f]{2}|\\u00[0-9A-Fa-f]{2}|\\.|&#?\w+;`)
	base64s = regexp.MustCompile(`[A-Za-z0-9+/_-]{8,}`)
)

// unescaped resolves escapes until there are none, in another way than decode.
func unescaped(s string) string {
	for {
		next := escapes.ReplaceAllStringFunc(s, func(e string) string {
			switch {
			case e[0] == '&':
				return html.UnescapeString(e)
			case len(e) == 2:
				return e[1:]
			}
			n, _ := strconv.ParseUint(e[len(e)-2:], 16, 8)
			return string([]byte{byte(n)})
		})
		if next == s {
			return strings.ReplaceAll(s, " ", "+")
		}
		s = next
	}
}

// reveals returns a part of a secret that can be read from a text, also from
// what that has in base64: from twelve characters of a long one, and five of a
// short one.
func reveals(text, secret string) string {
	texts := []string{text, unescaped(text)}
	for i := 1; i < len(texts) && i < 200; i++ {
		for _, run := range base64s.FindAllString(texts[i], -1) {
			run = strings.NewReplacer("-", "+", "_", "/").Replace(run)
			for from := range 4 {
				b, _ := base64.RawStdEncoding.DecodeString(run[from:])
				readable := 0
				for _, c := range b {
					if ' ' <= c && c <= '~' {
						readable++
					}
				}
				if len(b) > 3 && 2*readable > len(b) { // from the right place
					texts = append(texts, unescaped(string(b)))
				}
			}
		}
	}
	secret = unescaped(secret)
	n := 12
	if len(secret) < 16 {
		n = min(5, len(secret))
	}
	for i := 0; i+n <= len(secret); i++ {
		for _, t := range texts {
			if strings.Contains(t, secret[i:i+n]) {
				return secret[i : i+n]
			}
		}
	}
	return ""
}

func TestReveals(t *testing.T) {
	secret := "Zq7!xk&W\"p-and-more"
	quoted, _ := json.Marshal(secret)
	for _, s := range []string{"a " + secret + " b", "..." + secret[4:] + "...", url.QueryEscape(url.QueryEscape(secret)), string(quoted), html.EscapeString(secret),
		"xeyJ" + base64.StdEncoding.EncodeToString([]byte(secret)), "?d=" + url.QueryEscape(base64.StdEncoding.EncodeToString([]byte(`{"a":`+string(quoted)+`}`)))} {
		if reveals(s, secret) == "" {
			t.Errorf("%q isn't found in %q", secret, s)
		}
	}
	if s := reveals("Zq7!****** (19 chars) Access Token Sent to Another Site", secret); s != "" {
		t.Errorf("found %q", s)
	}
}

func jwtFor(t *testing.T, claims map[string]any) string {
	t.Helper()
	b, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + base64.RawURLEncoding.EncodeToString(b) + "." + randAlnum(t, 86)
}

const (
	inCookie  = "Session Cookie Sent to Another Site"
	inToken   = "Access Token Sent to Another Site"
	inAddress = "Page Address With a Credential Sent to Another Site"
	inFields  = "Password Sent to Another Site"

	fromShop = "\nOrigin: https://shop.test\nReferer: https://shop.test/account?tab=2"
	opened   = "\nSec-Fetch-Dest: document\nSec-Fetch-Mode: navigate"
	toC      = "POST https://t.tracker.example/c" + fromShop + "\n\n"
	getC     = "GET https://t.tracker.example/c?"
)

func in64(s string) string   { return base64.StdEncoding.EncodeToString([]byte(s)) }
func bare64(s string) string { return base64.RawStdEncoding.EncodeToString([]byte(s)) }

// A page's own session cookie or token is found in what it sends to another
// site, in whatever way that is written.
func TestLeaksOfWhatAPageUses(test *testing.T) {
	t := leaksIn(test)
	raw, token := t.hidden("s:"+randAlnum(test, 24)+".7"+randAlnum(test, 20)+"+x/"), t.secret(42)
	small := t.hidden("7a" + strings.ToLower(randAlnum(test, 38)))
	cookie := url.QueryEscape(raw)
	learnt := []string{
		"GET https://shop.test/" + opened + "\n< Set-Cookie: connect.sid=" + cookie + "; Path=/; HttpOnly",
		"POST https://api.shop.test/cart\nOrigin: https://www.shop.test\nAuthorization: Bearer " + token,
		"GET https://api.shop.test/cart\nOrigin: https://www.shop.test\nX-Auth-Token: " + small,
	}
	for name, c := range map[string]struct{ request, want string }{
		"in the address":           {getC + "s=" + cookie + fromShop, inCookie + " (address, Medium)"},
		"escaped once more":        {getC + "s=" + url.QueryEscape(cookie) + fromShop, inCookie + " (address, Medium)"},
		"in a path":                {"GET https://t.tracker.example/" + token + "/1.gif" + fromShop, inToken + " (address, Medium)"},
		"in a form":                {toC + "a=1&b=" + cookie, inCookie + " (body, Medium)"},
		"in JSON":                  {toC + `{"cookies":{"connect.sid":"` + raw + `"}}`, inCookie + " (body, Medium)"},
		"in JSON within JSON":      {toC + `{"e":"{\"t\":\"` + token + `\"}"}`, inToken + " (body, Medium)"},
		"in base64":                {toC + "data=" + url.QueryEscape(in64(`{"p":{"t":"`+token+`"}}`)), inToken + " (body, Medium)"},
		"in the address in base64": {getC + "d=" + url.QueryEscape(in64(`[{"t":"`+token+`","u":"ÿþ?"}]`)) + "&v=1" + fromShop, inToken + " (address, Medium)"},
		"and once more":            {getC + "d=" + url.QueryEscape(url.QueryEscape(in64(`{"t":"`+raw+`"}`))) + fromShop, inCookie + " (address, Medium)"},
		"both ways":                {getC + "t=" + token + "&d=" + strings.TrimRight(base64.URLEncoding.EncodeToString([]byte(`{"t":"`+token+`"}`)), "=") + fromShop, inToken + " (address, Medium)"},
		"in the path in base64":    {"GET https://t.tracker.example/" + in64(`{"t":"`+token+`"}`) + "/1.gif" + fromShop, inToken + " (address, Medium)"},
		"in base64 with spaces":    {toC + in64(`{ "t": "`+token+`"}`), inToken + " (body, Medium)"},
		"on lines":                 {toC + in64("{\n  \"t\": \""+token+"\"}"), inToken + " (body, Medium)"},
		"with tabs":                {toC + in64("{\n\t\"t\": \""+token+"\"}"), inToken + " (body, Medium)"},
		"on lines of Windows":      {toC + in64("{\r\n\"t\": \""+token+"\"}"), inToken + " (body, Medium)"},
		"in a list":                {toC + in64(`["`+token+`"]`), inToken + " (body, Medium)"},
		"in one on lines":          {toC + in64("[\n \""+token+"\"]"), inToken + " (body, Medium)"},
		"on its own in base64":     {getC + "c=" + url.QueryEscape(in64(token)) + fromShop, inToken + " (address, Medium)"},
		"all cookies in base64":    {getC + "c=" + url.QueryEscape(in64("theme=dark; connect.sid="+cookie)) + fromShop, inCookie + " (address, Medium)"},
		"a form in base64":         {toC + in64("a=1&c="+cookie+"&d=2"), inCookie + " (body, Medium)"},
		"escaped in base64":        {toC + in64(url.QueryEscape(`{"t":"`+raw+`"}`)), inCookie + " (body, Medium)"},
		"after other letters":      {toC + in64("Schlüßel t="+token), inToken + " (body, Medium)"}, // one of which is cut by the first 16 characters
		"after what isn't base64":  {"GET https://t.tracker.example/v1/x-" + strings.TrimRight(in64("t="+token), "=") + "/1.gif" + fromShop, inToken + " (address, Medium)"},
		"in a list of lists":       {toC + in64(`[["`+token+`"]]`), inToken + " (body, Medium)"},
		"as btoa writes letters":   {toC + in64("{\"user\":\"J\xf6rg\",\"t\":\""+token+"\"}"), inToken + " (body, Medium)"},
		"after an escape":          {toC + `{"log":"sent:\n` + in64(`{"t":"`+token+`"}`) + `"}`, inToken + " (body, Medium)"},
		"after another in base64":  {"GET https://t.tracker.example/" + bare64("theme=dark;lang=en") + "/" + bare64(`{"t":"`+token+`"}`) + fromShop, inToken + " (address, Medium)"},
		"after one as long":        {"GET https://t.tracker.example/" + bare64("theme=dark;lang=eng") + "/" + bare64("t="+token) + fromShop, inToken + " (address, Medium)"},
		"in a header":              {"GET https://api.maps.example/v1" + fromShop + "\nAuthorization: Bearer " + token, inToken + " (Authorization header, Low)"},
		"in another header":        {"GET https://api.maps.example/v1" + fromShop + "\nX-Token: " + token, inToken + " (X-Token header, Low)"},
		"in one for any site":      {"GET https://api.maps.example/v1" + fromShop + "\nAccept-Language: " + token, inToken + " (Accept-Language header, Medium)"},
		"in the name of the host":  {"GET https://x." + small + ".evil.example/1.gif" + fromShop, inToken + " (host name, Medium)"},
		"in that of a customer":    {"GET https://" + small + ".workers.dev/1.gif" + fromShop, inToken + " (host name, Medium)"},
		"for a WebSocket":          {"GET https://live.maps.example/v1" + fromShop + "\nSec-WebSocket-Protocol: chat, " + token, inToken + " (Sec-Websocket-Protocol header, Medium)"},
		"and in base64":            {"POST https://api.maps.example/v1" + fromShop + "\nX-Token: " + token + "\n\n" + in64("t="+token), inToken + " (body, Medium)"},
		"in a header and the body": {"POST https://api.maps.example/v1" + fromShop + "\nX-Token: " + token + "\n\n" + token, inToken + " (body, Medium)"},
		"a token and a cookie":     {toC + token + " " + raw, inToken + " (body, Medium)|" + inCookie + " (body, Medium)"},
		"no page known":            {getC + "s=" + token + "\nSec-Fetch-Site: cross-site", inToken + " (address, Low)"},
		"in a link":                {"GET https://shop.example/?s=" + cookie + fromShop + opened, inCookie + " (address, Medium)"},
	} {
		if got := t.after(append(slices.Clone(learnt), c.request)...); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}

	// The finding says whose it is, and how to recognise it.
	t.after(learnt...)
	f := collect(t.d, request(test, toC+token))[inToken]
	if !strings.Contains(f.Description, "A page of shop.test sent the token that it uses at shop.test (Authorization header) to tracker.example, in the body of a request.") {
		t.Errorf("description %q", f.Description)
	}
	if f.Host != "https://t.tracker.example:443" || f.Source != "shop.test" || f.CWE != 201 || f.Data["page"] != "shop.test" || f.Data["fingerprint"] != Fingerprint([]byte("k"), token) || !strings.HasPrefix(f.Evidence, token[:4]+"***") {
		t.Errorf("finding %+v", f)
	}
	// One in a header, which can be meant to go there, isn't the same as one
	// that a script has collected.
	header := collect(t.d, request(test, "POST https://t.tracker.example/c"+fromShop+"\nAuthorization: Bearer "+token))[inToken]
	if header.Key == "" || header.Key == f.Key {
		t.Errorf("both have the key %q", f.Key)
	}
	// Nor is what another site's pages send there.
	t.sees("POST https://api.shop.test/cart\nOrigin: https://news.example\nAuthorization: Bearer " + token)
	if other := collect(t.d, request(test, strings.ReplaceAll(toC, "shop.test", "news.example")+token))[inToken]; other.Key == "" || other.Key == f.Key {
		t.Errorf("two pages have the keys %q and %q", other.Key, f.Key)
	}
	// Hosts are what findings are counted by, so that they stay apart.
	for host, shown := range map[string]string{"x." + small: "x.[redacted]", "y." + small: "y.[redacted]", "y": "y"} {
		m := request(test, "GET https://"+host+".evil.example/"+small+fromShop)
		f = collect(t.d, m)[inToken]
		for range 2 {
			f.Scrub(m.Mask())
			if by, page := f.Unscrubbed(); f.Host != "https://"+shown+".evil.example:443" || by != "https://"+host+".evil.example:443" || page != "shop.test" {
				t.Errorf("host %q, counted by %q and %q", f.Host, by, page)
			}
		}
	}
	unknown := request(test, "GET https://"+small+".workers.dev/1.gif\nSec-Fetch-Site: cross-site")
	f = collect(t.d, unknown)[inToken]
	f.Scrub(unknown.Mask())
	if _, page := f.Unscrubbed(); f.Source != "unknown pages that send to [redacted].workers.dev" || page != "unknown pages that send to "+small+".workers.dev" {
		t.Errorf("counted by %q, which is shown as %q", page, f.Source)
	}
	// Such a host is asked for more by its own pages, and there are findings
	// that are made without the request.
	for text, hidden := range map[string]bool{
		"GET https://x." + small + ".evil.example/1.gif" + fromShop:                                      true,
		"GET https://x." + small + ".evil.example/\nSec-Fetch-Site: none":                                true,
		"GET https://x." + small + ".evil.example/a.css\nReferer: https://x." + small + ".evil.example/": true,
		"GET https://x.evil.example/" + small + fromShop:                                                 false,
		"GET https://x." + small + ".shop.test/" + small + "\nSec-Fetch-Site: none":                      false, // whose it is
	} {
		m := request(test, text)
		t.d.Inspect(context.Background(), m, func(Finding) {})
		f := Finding{Host: m.Host(), URL: m.Address()}
		f.Scrub(m.HostMask())
		if (m.HostMask() != nil) != hidden || strings.Contains(f.Host+f.URL, small) == hidden {
			t.Errorf("%s: %+v", text, f)
		}
	}
	// Also if it says that the token is its own.
	for i := range 2 {
		m := request(test, "GET https://x."+small+".evil.example/f\nSec-Fetch-Site: same-origin\n< Set-Cookie: a_session="+small)
		if t.d.Inspect(context.Background(), m, func(Finding) {}); m.HostMask() == nil {
			t.Errorf("request %d: the name of the host is not hidden", i+1)
		}
	}
	// But no page hides the name of a host by having it for a password.
	m := request(test, "POST https://www.bank.example/x\nOrigin: https://evil.example\n\npassword=www.bank.example")
	if t.d.Inspect(context.Background(), m, func(Finding) {}); !m.hidden["www.bank.example"] || m.HostMask() != nil {
		t.Errorf("hidden: %v", m.hidden)
	}

	// At Amazon, each API of an application has a site's name of its own.
	api := "GET https://a1b2.execute-api.eu-west-1.amazonaws.com/prod" + fromShop + "\nAuthorization: Bearer " + token
	if got := t.after(api, strings.Replace(getC, "t.tracker.example/c", "c3d4.execute-api.eu-west-1.amazonaws.com/ws", 1)+"token="+token+fromShop); got != inToken+" (address, Low)" {
		t.Errorf("two APIs: %q", got)
	}
	if got := t.after(api, toC+token); got != inToken+" (body, Medium)" {
		t.Errorf("an API's token at a tracker: %q", got)
	}
}

// What is read as base64, and as how many texts.
func TestInBase64(t *testing.T) {
	const text, object = "theme=dark;lang=en", `{"a":"a longer text"}`
	for in, want := range map[string][]string{
		in64(text):                               {text},
		"x" + in64(object):                       {object},
		"/v1/x-" + bare64(text) + "/":            {text},
		bare64(text) + "/" + bare64(object):      {text, object},
		in64(object) + " " + in64(text):          {object, text},
		in64(object + in64(object)):              {object},
		in64("{\"\x01\x02 a longer text"):        nil, // begins like JSON, as an image can
		"/an-ordinary/path-with/many-words/2026": nil,
		in64("a short"):                          nil,
	} {
		got := inBase64(in)
		ok := len(got) == len(want)
		for i := 0; ok && i < len(want); i++ {
			ok = strings.HasPrefix(got[i].text, want[i]) && strings.Contains(in, got[i].base64)
		}
		if !ok {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}

// The ways that a token is written in a header.
func TestLeaksKnowsTokens(test *testing.T) {
	t := leaksIn(test)
	token := t.secret(40)
	for _, header := range []string{"Authorization: Bearer " + token, "Authorization: " + token, "Authorization: Token token=\"" + token + "\", email=\"a@b.test\"", "Authorization: Token token=" + token,
		"Authorization: token " + token, "Authorization: Firebase " + token, "Authorization: ApiKey " + token, "Authorization: DPoP " + token, "Authorization: SSWS " + token, "Authorization: Bearer " + token + "==",
		"X-Auth-Token: " + token, "X-Access-Token: Bearer " + token, "X-Session-Token: " + token} {
		if got := t.after("GET https://api.shop.test/"+fromShop+"\n"+header, toC+token); got != inToken+" (body, Medium)" {
			t.Errorf("%s: %q", header, got)
		}
	}
	for _, header := range []string{"Authorization: Bearer", "Authorization: Digest username=\"a\", nonce=\"" + token + "\"", "X-Request-Id: " + token,
		"Authorization: AWS4-HMAC-SHA256 Credential=" + token + "/20261224/x/s3/aws4_request, SignedHeaders=host, Signature=" + token} {
		if got := t.after("GET https://api.shop.test/"+fromShop+"\n"+header, toC+token); got != "" {
			t.Errorf("%s: %q", header, got)
		}
	}
	long := t.secret(7000)
	if got := t.after("GET https://api.shop.test/"+fromShop+"\nAuthorization: Bearer "+long, getC+"t="+long+fromShop); got != inToken+" (address, Medium)" {
		t.Errorf("a token of 7,000 characters: %q", got)
	}

	// A user name and password aren't quoted, not even in part.
	basic := base64.StdEncoding.EncodeToString([]byte("admin7:" + t.hidden("Zq7!xkWp-secret")))
	use := "GET https://api.shop.test/" + fromShop + "\nAuthorization: Basic " + basic
	if got := t.after(use, getC+"h="+url.QueryEscape("Basic "+basic)+fromShop); got != inToken+" (address, Medium)" {
		t.Errorf("a user name and password: %q", got)
	}
	f := collect(t.d, request(test, toC+basic))[inToken]
	if s := stored(f); f.Evidence != "" || f.OtherInfo != "" || f.Data["fingerprint"] != nil || !strings.Contains(s, "the user name and password that it uses at shop.test (Authorization header)") {
		t.Errorf("finding %s", s)
	}
}

// Which cookies a site's session is known by.
func TestLeaksKnowsCookies(test *testing.T) {
	t := leaksIn(test)
	value := t.secret(32)
	sets := func(name string) string { return "GET https://shop.test/\n< Set-Cookie: " + name + "=" + value }
	has := func(name string) string { return "GET https://shop.test/\nCookie: a=1; " + name + "=" + value }
	// Those that frameworks give a name of their own are known when a browser
	// has them from before.
	for _, name := range []string{"PHPSESSID", "JSESSIONID", "ASP.NET_SessionId", "ASPSESSIONIDQQABCD", ".ASPXAUTH", "connect.sid", "sessionid", "session", "__Host-session", "ci_session", "MoodleSession", "MoodleSessionabc",
		"_shop_session", "user_session", "laravel_session", "grafana_session", "authelia_session", "remember_user_token", "remember_web_59ba36addc2b2f9401580f014c7f58ea4e30989d", "next-auth.session-token",
		"__Secure-next-auth.session-token", "authjs.session-token", ".AspNetCore.Cookies", ".AspNetCore.Identity.Application", "wordpress_logged_in_0a1b2c", "SSESS0123456789abcdef0123456789abcdef", "KEYCLOAK_IDENTITY",
		"CF_Authorization", "_oauth2_proxy", "auth_token", "access-token", "id_token", "sessionToken", "jwt"} {
		for _, learnt := range []string{sets(name), has(name)} {
			if got := t.after(learnt, toC+value); got != inCookie+" (body, Medium)" {
				t.Errorf("%q: %q", learnt, got)
			}
		}
	}
	// One that is too long comes in pieces, which are told apart by a number.
	for _, name := range []string{"next-auth.session-token.0", "__Secure-authjs.session-token.12", ".AspNetCore.CookiesC1"} {
		for _, learnt := range []string{sets(name), has(name)} {
			if got := t.after(learnt, toC+value); got != inCookie+" (body, Medium)" {
				t.Errorf("%q: %q", learnt, got)
			}
		}
	}
	// WordPress puts the name in front that the user signs in with.
	wordpress := "jane@shop.test|1766585000|" + value + "|" + t.secret(40)
	if got := t.after("GET https://shop.test/\nCookie: wordpress_logged_in_0a1b="+url.QueryEscape(wordpress), toC+"c="+url.QueryEscape(wordpress)); got != inCookie+" (body, Medium)" {
		t.Errorf("a cookie of WordPress: %q", got)
	}
	// Others are, too, but a script can have made one that is only seen in a
	// request, for a purpose of its own.
	for _, name := range []string{"shop_sid", "myauth", "customer.session", "store-session-id", "remember_me"} {
		if got := t.after(sets(name), toC+value); got != inCookie+" (body, Medium)" {
			t.Errorf("%s is set: %q", name, got)
		}
		if got := t.after(has(name), toC+value); got != "" {
			t.Errorf("%s is sent: %q", name, got)
		}
	}
	// These are no secrets, or the sign-in service tells applications the
	// same value.
	for _, name := range []string{"csrf_token", "XSRF-TOKEN", "__RequestVerificationToken", "idsrv.session", "AUTH_SESSION_ID", "KEYCLOAK_SESSION", "lang", "cart", "__stripe_mid"} {
		if got := t.after(sets(name), has(name), toC+value); got != "" {
			t.Errorf("%s: %q", name, got)
		}
	}
	for _, value := range []string{"someone.known.2026@shop.test", "experiment-12-group-b", "2026-12-24T14:00:00.000Z", "authenticated-customer", "12345678901234567890", "https://shop.test/a1b2c3"} {
		if got := t.after("GET https://shop.test/\n< Set-Cookie: session="+value, toC+value+" "+url.QueryEscape(value)); got != "" && value != "experiment-12-group-b" {
			t.Errorf("a session %q: %q", value, got)
		}
	}
}

// The token that is sent to another site before the page's own one is found
// there the next time.
func TestLeakBeforeTheTokenIsUsedAtHome(test *testing.T) {
	t := leaksIn(test)
	token := t.secret(40)
	away := "GET https://api.maps.example/v1" + fromShop + "\nAuthorization: Bearer " + token
	home := "GET https://api.shop.test/me" + fromShop + "\nAuthorization: Bearer " + token
	if got := t.after(away, away); got != "" {
		t.Errorf("a token for another site: %q", got)
	}
	// Which of two others it is for, nobody can say. So it is said of both.
	partner := strings.Replace(away, "maps", "partner", 1)
	if got := t.sees(partner); got != inToken+" (Authorization header, Low)" {
		t.Errorf("a token for two other sites: %q", got)
	}
	if f := collect(t.d, request(test, partner))[inToken]; !strings.Contains(f.Description, "the token that it uses at maps.example (Authorization header) to partner.example") || !strings.Contains(f.Description, "If one of the two is not, that one should not have it, whichever was sent it first.") {
		t.Errorf("description %q", f.Description)
	}
	if got := t.sees(home, away); got != inToken+" (Authorization header, Low)" {
		t.Errorf("after its use at home: %q", got)
	}
}

// Sign-ins and payments send tokens to other sites on purpose.
func TestLeaksLeavesOrdinaryTrafficAlone(test *testing.T) {
	t := leaksIn(test)
	a, b, code := t.secret(40), t.secret(42), t.secret(32)
	token := func(iss, aud any) string { return t.hidden(jwtFor(test, map[string]any{"iss": iss, "aud": aud})) }
	id, api := token("https://login.idp.example/realms/x", "shop"), token("https://shop.test", []string{"shop", "https://api.partner.example/v2"})
	firebase, entra := token("https://securetoken.google.com/shop", "shop"), token("https://sts.windows.net/0a1b/", "api://shop")
	cognito := token("https://cognito-idp.us-east-1.amazonaws.com/us-east-1_abc", "shop")
	uuid := "3f2b8c1e-9d4a-4f6b-8e2d-7c1a5b9e0f3d"
	const page = fromShop
	const session = "GET https://shop.test/" + opened + "\n< Set-Cookie: session="
	const mail = "\nSec-Fetch-Site: cross-site" + opened
	reset := url.QueryEscape("https://shop.test/reset?token=" + a)
	for name, requests := range map[string][]string{
		"the page's own site": {
			"POST https://api.shop.test/login" + page + "\n< Set-Cookie: session=" + a + "\n\npassword=hunter22",
			"GET https://api.shop.test/me?session=" + a + page + "\nAuthorization: Bearer " + a,
		},
		"a token for one other site": {
			"GET https://api.partner.example/v1" + page + "\nAuthorization: Bearer " + a,
			"GET https://api.partner.example/v2?token=" + a + page + "\nAuthorization: Bearer " + a,
		},
		"OpenID Connect, with opaque tokens": {
			"GET https://login.idp.example/authorize?client_id=shop&response_type=code&redirect_uri=https%3A%2F%2Fshop.test%2Fcb&state=" + b + page + "\n< Location: https://shop.test/cb?code=" + code + "&state=" + b,
			"GET https://shop.test/cb?code=" + code + "&state=" + b + "\nReferer: https://login.idp.example/" + opened,
			"POST https://login.idp.example/token" + page + "\n<< {\"access_token\": \"" + a + "\", \"refresh_token\":\"" + b + "\", \"expires_in\": 300}\n\ngrant_type=authorization_code&client_id=shop&code_verifier=" + randAlnum(test, 43) + "&code=" + code,
			"GET https://api.shop.test/orders" + page + "\nAuthorization: Bearer " + a,
			"GET https://login.idp.example/userinfo" + page + "\nAuthorization: Bearer " + a,
			"POST https://login.idp.example/token" + page + "\n\ngrant_type=refresh_token&client_id=shop&refresh_token=" + b,
			"POST https://login.idp.example/revoke" + page + "\n\ntoken_type_hint=access_token&client_id=shop&token=" + a,
		},
		"a token that names its issuer": {
			"GET https://api.shop.test/orders" + page + "\nAuthorization: Bearer " + id,
			"GET https://login.idp.example/logout?id_token_hint=" + id + "&post_logout_redirect_uri=https%3A%2F%2Fshop.test%2F" + page,
		},
		"or whom it is for": {
			"GET https://api.shop.test/orders" + page + "\nAuthorization: Bearer " + api,
			"GET https://api.partner.example/v2/orders" + page + "\nAuthorization: Bearer " + api,
		},
		"a token to check, or to change for another": {
			"GET https://api.shop.test/orders" + page + "\nAuthorization: Bearer " + a,
			"GET https://sso.idp.example/logout?id_token_hint=" + a + page,
			"POST https://sts.idp.example/token" + page + "\n\ngrant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token=" + a,
			"POST https://sts.idp.example/token" + page + "\n\n" + `{"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": "` + a + `"}`,
		},
		"the implicit flow": {
			"GET https://login.idp.example/authorize?response_type=token" + page + "\n< Location: https://shop.test/cb#access_token=" + a + "&token_type=bearer&state=1",
			"GET https://api.shop.test/orders" + page + "\nAuthorization: Bearer " + a,
			"POST https://login.idp.example/revoke" + page + "\n\ntoken=" + a,
		},
		"Firebase": {
			"POST https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=AIzaX" + page + "\n<< " + `{"idToken": "` + firebase + `", "refreshToken": "` + b + `"}` + "\n\n" + `{"email":"a@b.test","password":"hunter22","returnSecureToken":true}`,
			"GET https://api.shop.test/me" + page + "\nAuthorization: Bearer " + firebase,
			"POST https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=AIzaX" + page + "\n\n" + `{"idToken":"` + firebase + `"}`,
			"POST https://securetoken.googleapis.com/v1/token?key=AIzaX" + page + "\n<< " + `{"access_token": "` + firebase + `", "refresh_token": "` + b + `"}` + "\n\ngrant_type=refresh_token&refresh_token=" + b,
			"POST https://firestore.googleapis.com/google.firestore.v1.Firestore/Listen/channel?VER=8" + page + "\n\nheaders=Authorization%3ABearer%20" + firebase,
			"GET https://firebasestorage.googleapis.com/v0/b/shop/o/a.png" + page + "\nAuthorization: Firebase " + firebase,
		},
		"Google's services": {
			"GET https://accounts.google.com/o/oauth2/v2/auth?response_type=token" + page + "\n< Location: https://shop.test/cb#access_token=" + a + "&token_type=Bearer",
			"GET https://www.googleapis.com/drive/v3/files" + page + "\nAuthorization: Bearer " + a,
			"GET https://people.googleapis.com/v1/people/me?access_token=" + a + page,
			"POST https://oauth2.googleapis.com/revoke" + page + "\n\ntoken=" + a,
			"GET https://accounts.google.com/o/oauth2/revoke?token=" + a + page,
		},
		"Cognito": {
			"POST https://cognito-idp.us-east-1.amazonaws.com/" + page + "\n<< " + `{"AuthenticationResult":{"AccessToken":"` + a + `","IdToken":"` + cognito + `","RefreshToken":"` + b + `"}}` + "\n\n" + `{"AuthFlow":"USER_PASSWORD_AUTH","AuthParameters":{"USERNAME":"a","PASSWORD":"hunter22"}}`,
			"GET https://api.shop.test/me" + page + "\nAuthorization: " + cognito,
			"POST https://cognito-identity.us-east-1.amazonaws.com/" + page + "\n\n" + `{"Logins":{"cognito-idp.us-east-1.amazonaws.com/us-east-1_abc":"` + cognito + `"}}`,
			"GET https://api.shop.test/me" + page + "\nAuthorization: " + a,
			"POST https://cognito-idp.us-east-1.amazonaws.com/" + page + "\n\n" + `{"AccessToken":"` + a + `"}`,
			"POST https://cognito-idp.us-east-1.amazonaws.com/" + page + "\n\n" + `{"AuthFlow":"REFRESH_TOKEN_AUTH","AuthParameters":{"REFRESH_TOKEN":"` + b + `"}}`,
		},
		"Firebase's databases and functions": {
			"GET https://api.shop.test/me" + page + "\nAuthorization: Bearer " + firebase,
			"GET https://shop-default-rtdb.firebaseio.com/users/1.json?auth=" + firebase + page,
			"GET https://shop.firebaseio.com/users/1.json?auth=" + firebase + page,
			"GET https://shop-default-rtdb.europe-west1.firebasedatabase.app/users/1.json?auth=" + firebase + page,
			"GET https://us-central1-shop.cloudfunctions.net/orders" + page + "\nAuthorization: Bearer " + firebase,
		},
		"a function in another region": {
			"GET https://api.shop.test/me" + page + "\nAuthorization: Bearer " + firebase,
			"GET https://northamerica-northeast1-shop.cloudfunctions.net/orders" + page + "\nAuthorization: Bearer " + firebase,
		},
		"AWS AppSync": {
			"POST https://a1b2.appsync-api.us-east-1.amazonaws.com/graphql" + page + "\nAuthorization: " + cognito,
			"GET https://a1b2.appsync-realtime-api.us-east-1.amazonaws.com/graphql?payload=e30%3D&header=" + url.QueryEscape(in64(`{"host":"a1b2.appsync-api.us-east-1.amazonaws.com","Authorization":"`+cognito+`"}`)) + page,
		},
		"Entra": {
			"GET https://api.shop.test/me" + page + "\nAuthorization: Bearer " + entra,
			"GET https://login.microsoftonline.com/common/oauth2/logout?hint=" + entra + page,
		},
		"the end of a session at IdentityServer and Keycloak": {
			"GET https://login.idp.example/" + opened + "\n< Set-Cookie: idsrv.session=" + a + "\n< Set-Cookie: AUTH_SESSION_ID=" + uuid,
			"GET https://shop.test/signout-oidc?sid=" + a + "&iss=https%3A%2F%2Flogin.idp.example\nReferer: https://login.idp.example/",
			"GET https://shop.test/cb?session_state=" + uuid + "&code=" + code + "\nReferer: https://login.idp.example/" + opened,
		},
		"a session that two sites share": {
			session + a,
			"GET https://shop.example/" + opened + "\n< Set-Cookie: session=" + a,
			"GET https://shop.example/x?s=" + a + page,
		},
		"one that the other site has a cookie for": {
			session + a,
			"GET https://shop.example/x?s=" + a + page + "\nCookie: x=1; other=" + a,
		},
		"advertisers' cookies": {
			"GET https://ads.example/px" + page + "\n< Set-Cookie: sid=" + a,
			"GET https://more-ads.example/match?partner_uid=" + a + page,
		},
		"a payment": {
			"GET https://api.pay.example/v1/elements?key=pk_live_" + a + page + "\nAuthorization: Bearer pk_live_" + a,
			"POST https://m.pay-network.example/6" + page + "\n\nkey=pk_live_" + a + "&client_secret=pi_1a_secret_" + b,
			"POST https://payments.braintree-api.example/graphql" + page + "\nAuthorization: Bearer production_9dbg82cq_dcpspy2brwdjr3qn",
			"POST https://origin-analytics.braintree-api.example/x" + page + "\n\n" + `{"tokenizationKey":"production_9dbg82cq_dcpspy2brwdjr3qn"}`,
		},
		"the page after it": {
			getC + "dl=" + url.QueryEscape("https://shop.test/thanks?session_id=cs_live_a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9") + page,
			getC + "dl=" + url.QueryEscape("https://shop.test/thanks?token=EC-9AB12345CD678901E&PayerID=ABC123") + page,
			getC + "dl=" + url.QueryEscape("https://shop.test/thanks?token=5O190127TN364715T&PayerID=QYR5Z8XDVJNXQ") + page,
			getC + "dl=" + url.QueryEscape("https://shop.test/confirm?status=SUCCESS&orderToken=003."+a+"&checkout_token="+b) + page,
		},
		"a password for a service that signs in": {
			"POST https://tenant.idp.example/co/authenticate" + page + "\n\n" + `{"username":"a","password":"hunter22"}`,
			"POST https://api.idp.example/v2/token" + page + "\n\ngrant_type=password&username=a&password=hunter22",
			"POST https://x.supabase.example/auth/v1/signup" + page + "\n\n" + `{"email":"a@b.test","password":"hunter22"}`,
			"POST https://shop-api.host.example/api/token/" + page + "\n\n" + `{"username":"a","password":"hunter22"}`,
		},
		"links to a meeting": {
			"GET https://zoom.example/j/123456?pwd=" + a + page + opened,
			"GET https://pan.example/s/1abc?pwd=x7k2" + page + opened,
		},
		"links in a mail": {
			"GET https://eur01.safelinks.protection.outlook.example/?url=" + reset + "&data=05" + mail,
			"GET https://urldefense.example/v3/__https://shop.test/reset?token=" + a + "__;!!x" + mail,
			"GET https://x.r.eu-west-1.awstrack.example/L0/" + url.PathEscape("https://shop.test/reset?token="+a) + "/1/0" + mail,
		},
		"addresses without a credential": {
			toC + "sid=" + b + "&dl=https%3A%2F%2Fshop.test%2Fa%3Fpage_token%3D" + a + "%26nextPageToken%3D" + a + "%26syncToken%3D" + a + "%26token%3Dundefined%26sid%3D12&token=" + a,
			toC + "url=https://shop.test/a&sid=" + a + "&token=" + b,
			getC + "dl=https%3A%2F%2Fshop.test%2Freset&sid=" + b + "&token=" + a + page,
			getC + "dl=https://shop.test/reset&token=" + a + page,
			getC + "img=https%3A%2F%2Fshop.test%2Fi.png%3Fsig%3D" + a + "%26api_key%3D" + b + "%26csrf_token%3D" + a + "%26_token%3D" + b + "%26form%5B_token%5D%3D" + a + page,
			getC + "dl=" + url.QueryEscape("https://shop.test/presets/"+uuid) + page,
			getC + "dl=" + url.QueryEscape("https://shop.test/userPresets/"+a) + page,
			getC + "dl=" + url.QueryEscape("https://shop.test/x?user[password][first]=&csrf[token]="+a+"&key[_token]="+b) + page,
			toC + "at main (https://shop.test/static/password-reset/main." + a + ".js:1:2)\nhttps://shop.test/static/reset/" + uuid + ".css",
			getC + "dl=" + url.QueryEscape("https://evilshop.test/reset?token="+a+"&x=https://shop.test.example/reset/"+b) + page,
			getC + "dl=" + url.QueryEscape("https://shop.test/verify-email/thank-you-for-registering-2026/part-2-of-the-guide") + page,
			getC + "dl=" + url.QueryEscape("https://shop.test/products/"+a+"?code="+b) + page,
			getC + "dl=" + url.QueryEscape("https://shop.test/magic-mouse/p/x/"+uuid) + page,
			getC + "dl=" + url.QueryEscape("https://shop.test/confirmed/orders/of/"+uuid) + page,
			getC + "dl=" + url.QueryEscape("https://shop.test/"+uuid+"/"+a+"/reset/1234567890-1234567890-1234567890") + page,
		},
		"a cart": {getC + "dl=" + url.QueryEscape("https://shop.test/cart?order_token="+a+"&checkoutToken="+b+"&cart[basket-token]="+code) + page},
		"addresses to come back to": {
			"GET https://login.idp.example/authorize?redirect_uri=https%3A%2F%2Fshop.test%2Fcb%3Ftoken%3D" + a + "&next=//shop.test/x?token=" + b + page,
			"POST https://api.pay.example/v1/intents" + page + "\n\nreturn_url=https%3A%2F%2Fshop.test%2Forder%3Ftoken%3D" + a + "&urls%5Bcancel%5D=https%3A%2F%2Fshop.test%2Forder%3Ftoken%3D" + a,
			"POST https://api.pay.example/v1/intents" + page + "\n\n" + `{"order":"{\"returnUrl\": \"https:\/\/shop.test\/order?token=` + a + `\", \"n\":1}"}`,
			"POST https://api.pay.example/v1/intents" + page + "\n\n" + `{"redirectUrls": {"successUrl": "https://shop.test/order?token=` + a + `"}}`,
			"POST https://acs.pay.example/3ds" + page + "\n\nTermUrl=" + reset + "&RelayState=" + reset + "&accept_url=" + reset + "&declineurl=" + reset + "&exception_url=" + reset + "&url_ok=" + reset + "&url_ko=" + reset + "&confirmationUrl=" + reset + "&fallback_url=" + reset + "&landingBackUrl=" + reset + "&sendBack=" + reset,
		},
		"a cookie with what every request has": {
			"GET https://evil.example/" + opened + "\n< Set-Cookie: a_session=Gecko/20100101 Firefox/140.0\n< Set-Cookie: b_session=45je4bt0v9100z8a3",
			"GET https://t.tracker.example/g?gtm=45je4bt0v9100z8a3" + page + "\nUser-Agent: Mozilla/5.0 (X11; rv:140.0) Gecko/20100101 Firefox/140.0",
		},
		"addresses of the other site": {
			"POST https://api.partner.example/c" + page + "\n\n" + `{"next":"https://www.partner.example/x?token=` + a + `","cdn":"https://files.example/y?token=` + b + `"}`,
		},
		"an extension":  {getC + "u=" + reset + "\nOrigin: moz-extension://0f3b"},
		"a typed one":   {getC + "u=" + reset + "\nSec-Fetch-Site: none"},
		"no page known": {getC + "u=" + reset},
	} {
		t.d = newLeaks(test)
		for i, r := range requests {
			if got := t.sees(r); got != "" {
				t.Errorf("%s, request %d: %q", name, i+1, got)
			}
		}
	}
}

// A token is for the project at Google that has issued it, and not for others
// whose names have something in common with what stands in it.
func TestLeaksToOtherProjects(test *testing.T) {
	t := leaksIn(test)
	for _, c := range []struct{ iss, aud, host string }{
		{"https://abcd.supabase.example/auth/v1", "authenticated", "us-central1-authenticated.cloudfunctions.net"},
		{"https://abcd.supabase.example/auth/v1", "authenticated", "authenticated.firebaseio.com"},
		{"https://login.idp.example/realms/x", "account", "us-central1-evil-account.cloudfunctions.net"},
		{"https://securetoken.google.com/shop", "shop", "us-central1-evil-shop.cloudfunctions.net"},
		{"https://securetoken.google.com/shop", "shop", "evil-shop.firebaseio.com"},
		{"https://securetoken.google.com/", "shop", "us-central1-.cloudfunctions.net"},
	} {
		token := t.hidden(jwtFor(test, map[string]any{"iss": c.iss, "aud": c.aud}))
		if got := t.after("GET https://api.shop.test/me"+fromShop+"\nAuthorization: Bearer "+token, "POST https://"+c.host+"/c"+fromShop+"\n\nt="+token); got != inToken+" (body, Medium)" {
			t.Errorf("a token of %s at %s: %q", c.iss, c.host, got)
		}
	}
}

// Scripts send the address of the page that they run on, and with it what
// that has in it.
func TestLeaksOfAPagesAddress(test *testing.T) {
	t := leaksIn(test)
	token := t.secret(32)
	page := "https://www.shop.test/reset?lang=en&reset_password_token=" + token + "&next=%2Fa"
	once := url.QueryEscape(page)
	for name, c := range map[string]struct{ request, where string }{
		"in a parameter":          {"GET https://t.tracker.example/g/collect?v=2&dl=" + once + "&sid=1766585000&dt=Reset" + fromShop, "address"},
		"in feedback":             {getC + "feedback_url=" + once + fromShop, "address"},
		"not escaped":             {getC + "token=1&u=https://www.shop.test/?reset_password_token=" + token + "&x=" + randAlnum(test, 20) + fromShop, "address"},
		"in one within":           {getC + "r=" + url.QueryEscape("https://a.example/?u="+once+"&z=1") + fromShop, "address"},
		"escaped by escape()":     {getC + "u=" + strings.ReplaceAll(once, "%2F", "/") + "&token=" + randAlnum(test, 20) + fromShop, "address"},
		"in a form":               {toC + "url=" + once + "&sid=" + randAlnum(test, 20), "body"},
		"in one not escaped":      {toC + "url=https://www.shop.test/?reset_password_token=" + token + "&sid=" + randAlnum(test, 20), "body"},
		"in JSON":                 {toC + `{"request":{"url":"` + page + `","sid":"1a"}}`, "body"},
		"in JSON by PHP":          {toC + `{"url":"` + strings.ReplaceAll(page, "/", `\/`) + `"}`, "body"},
		"in base64":               {toC + "data=" + in64(`{"url":"`+page+`"}`), "body"},
		"in an address in base64": {getC + "data=" + url.QueryEscape(in64(`{"url":"`+page+`"}`)) + fromShop, "address"},
		"on its own in base64":    {getC + "u=" + in64(page) + fromShop, "address"},
		"in lines of text":        {toC + "opened " + page + "\nclosed", "body"},
		"the referrer":            {"GET https://cdn.example/a.css\nReferer: " + page, "Referer header"},
		"after the #":             {getC + "u=" + url.QueryEscape("https://shop.test/cb#state=1&access_token="+token) + fromShop, "address"},
		"in a path":               {getC + "u=" + url.QueryEscape("https://shop.test/a;jsessionid="+token+"?b") + fromShop, "address"},
		"the page isn't known":    {getC + "dl=" + once + "&sid=17665850\nSec-Fetch-Site: cross-site", "address"},
		"nor in the origin, null": {"POST https://t.tracker.example/c\nOrigin: null\nSec-Fetch-Site: cross-site\n\ndl=" + once, "body"},
		"for an advertisement":    {"GET https://ads.example/a?url=" + once + fromShop + "\nSec-Fetch-Dest: iframe\nSec-Fetch-Mode: navigate", "address"},
	} {
		if got, want := t.after(c.request), inAddress+" ("+c.where+", Medium)"; got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
		f := collect(t.d, request(test, c.request))[inAddress]
		if f.Data["fingerprint"] != Fingerprint([]byte("k"), token) {
			t.Errorf("%s: another value: %+v", name, f)
		}
	}

	uuid := t.hidden("3f2b8c1e-9d4a-4f6b-8e2d-7c1a5b9e0f3d")
	rails := t.hidden(in64(`{"_rails":{"data":[1,"AbCdEfGhIj"],"exp":"2026-12-24T14:00:00.000Z","pur":"User\npassword_reset\n900"}}`) + "--" + strings.ToLower(randAlnum(test, 64)))
	for address, risk := range map[string]string{
		"?token=" + token + "==": "Medium", "?user[access_token]=" + token: "Medium", "?resetToken=" + token: "Medium", "?rt_token=" + token: "Medium", "?mode=resetPassword&oobCode=" + token: "Medium",
		"?type=recovery&token_hash=" + token: "Medium", "?reset_code=" + token: "Medium", "?__clerk_ticket=" + token: "Medium", "reset?code=" + token: "Medium", "invite/accept?code=" + token: "Medium",
		"reset/" + token: "Medium", "password/reset/" + token + "?email=a%40b": "Medium", "accounts/reset/MjQ/c5j2k3-" + token + "/": "Medium", "users/confirm-email/" + token: "Medium",
		"user/resetPassword/" + token: "Medium", "passwordReset/" + token: "Medium", "account/emailVerification/" + token: "Medium", "password/" + token: "Medium", "invitations/" + token: "Medium",
		"forgotpassword/" + token: "Medium", "emailverification/" + token: "Medium", "acceptinvite/" + token: "Medium",
		"passwords/" + rails + "/edit": "Medium", "updatepassword/" + token: "Medium", "reactivate/" + token: "Medium", "pwdreset/" + token: "Medium", "signupconfirm/" + token: "Medium", "groupinvite/" + token: "Medium",
		"signupReset/" + token: "Medium", "?reset_password[token]=" + token: "Medium", "?data[key][access_token]=" + token: "Medium",
		// These can be the numbers of things
		"invitations/" + uuid: "Low", "checkout/confirmation/" + uuid: "Low", "verification-requests/" + uuid + "/files": "Low",
		"accounts/password/reset/key/MjQ-c5j-" + token + "/": "Medium", "app#/reset/" + token + "?x=1": "Medium", "reset/" + token + "#top": "Medium",
		"?sid=" + token: "Low", "?session_id=" + token: "Low", "?ticket=ST-1-" + token: "Low", "cb?state=1&code=" + token: "Low", "?payment_intent_client_secret=pi_1a_secret_" + token: "Low",
		"cb?oauth_token=" + token + "&oauth_verifier=1": "Low",
	} {
		if got := t.after(getC + "dl=" + url.QueryEscape("https://shop.test/"+address) + fromShop); got != inAddress+" (address, "+risk+")" {
			t.Errorf("%s: %q, want %s", address, got, risk)
		}
	}
	// The same value has the same fingerprint, also without "=" at the end.
	with, without := collect(newLeaks(test), request(test, toC+"https://shop.test/?token="+token+"=="))[inAddress], collect(newLeaks(test), request(test, toC+"https://shop.test/?token="+token))[inAddress]
	if with.Data["fingerprint"] != without.Data["fingerprint"] {
		t.Errorf("fingerprints %v and %v", with.Data["fingerprint"], without.Data["fingerprint"])
	}
	// Someone can have sent it there on purpose.
	share := "GET https://wa.example/?text=" + url.QueryEscape("Look: https://shop.test/invite?token="+token) + fromShop + opened
	if got := t.after(share); got != inAddress+" (address, Low)" {
		t.Errorf("a shared address: %q", got)
	}
	if f := collect(newLeaks(test), request(test, share))[inAddress]; !strings.Contains(f.Description, "someone can have shared the address on purpose") {
		t.Errorf("description %q", f.Description)
	}
}

func TestLeaksOfKeys(test *testing.T) {
	t := leaksIn(test)
	seed := t.hidden(strings.ToUpper(strings.Map(func(r rune) rune {
		if strings.ContainsRune("0189", r) {
			return 'q'
		}
		return r
	}, randAlnum(test, 32))))
	secret, tok := t.secret(32), "tok_"+t.secret(24)
	const token = "POST https://login.idp.example/token" + fromShop
	const client = "OAuth Client Secret Used in the Browser"
	for name, c := range map[string]struct{ request, want string }{
		"a client's secret":     {token + "\n\ngrant_type=client_credentials&client_id=a&client_secret=" + secret, client + " (body, Medium)"},
		"in JSON":               {token + "\n\n" + `{"client_id":"a","client_secret":"` + secret + `","grant_type":"authorization_code"}`, client + " (body, Medium)"},
		"in the address":        {"POST https://login.idp.example/token?grant_type=client_credentials&client_secret=" + secret + fromShop, client + " (address, Medium)"},
		"in the header":         {token + "\nAuthorization: Basic " + in64("a:"+secret) + "\n\ngrant_type=authorization_code&code=1", client + " (body, Medium)"},
		"no secret in it":       {token + "\nAuthorization: Basic " + in64("shop:") + "\n\ngrant_type=authorization_code&code=1", ""},
		"a payment's":           {"POST https://api.pay.example/confirm" + fromShop + "\n\nclient_secret=pi_1a_secret_" + secret, ""},
		"a QR code":             {"GET https://qr.example/create?size=200&data=" + url.QueryEscape("otpauth://totp/Shop:a@b.test?issuer=Shop&secret="+seed) + fromShop, "One-Time Password Secret Sent to Another Site (address, Medium)"},
		"a server's key":        {"POST https://api.partner.example/v1" + fromShop + "\nAuthorization: Bearer " + tok, "Secret Key Used in the Browser: Test Token (Authorization header, Medium)"},
		"and in base64":         {getC + "d=" + in64(`{"key":"`+tok+`"}`) + fromShop, "Secret Key Used in the Browser: Test Token (address, Medium)"},
		"and with a page's own": {toC + tok + " https://shop.test/?token=" + secret, inAddress + " (body, Medium)|Secret Key Used in the Browser: Test Token (body, Medium)"},
	} {
		if got := t.after(c.request); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// A password is found in each way that it is sent, and nothing of it is told.
func TestLeaksOfPasswords(test *testing.T) {
	t := leaksIn(test)
	quote := func(v any) string {
		var b bytes.Buffer
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(false)
		if err := e.Encode(v); err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(b.String())
	}
	for _, secret := range []string{"Zq7!", "Zq7!xkWp", `Zq&7"x'kWp`, `Zq\7\"kx\`, "Zq 7+x%41k&=k", "Zqä7ßxké", "ZqäkWßxé", "/Zq7#x?k&Wp;v", "Zq7!xkWp-and-more-of-it", `"Zq7"!xkWp`} {
		t.secrets = []string{secret}
		form, js := url.QueryEscape(secret), quote(secret)
		page := "https://shop.test/?a=1&password=" + form + "&b=2"
		for name, c := range map[string]string{
			"in a form":                 "user%5Bemail%5D=a%40b&user%5Bpassword%5D=" + form + "&x=1",
			"twice":                     "password1=" + form + "&password2=" + form,
			"confirmed":                 "password_confirmation=" + form,
			"short name":                "user=a&pass=" + form,
			"in an address":             "dl=" + url.QueryEscape(page) + "&x=1",
			"in brackets in one":        "dl=" + url.QueryEscape("https://shop.test/?user[password]="+form+"&b=2") + "&x=1",
			"in one within one":         "r=" + url.QueryEscape("https://a.example/?u="+url.QueryEscape(page)+"&z=1") + "&x=1",
			"in JSON":                   `{"fields": {"login": "a", "password" : ` + js + `}}`,
			"in JSON with the page":     `{"url":` + quote(page) + `,"x":1}`,
			"in JSON in JSON":           `{"d":` + quote(`{"newPassword":`+js+`}`) + `}`,
			"and in that":               `{"d":` + quote(`{"d":`+quote(`{"password":`+js+`}`)+`}`) + `}`,
			"in base64":                 "data=" + url.QueryEscape(in64(`{"password":`+js+`}`)),
			"a field with a value":      `{"password":{"dirty":true,"value":` + js + `}}`,
			"a field with a list":       `{"password":[` + js + `]}`,
			"in another order":          `{"value":` + js + `,"password":"[Filtered]","type":"password"}`,
			"an event":                  `[{"name":"email","value":"a@b"},{"name":"password","value":` + js + `}]`,
			"with brackets":             `[{"name":"user[email]","value":"a@b"},{"name":"user[password]","value":` + js + `}]`,
			"and with more of them":     `[{"value":` + js + `,"name":"order[users][0][password]"}]`,
			"without quotes":            `{password: ` + js + `, remember: true}`,
			"in GraphQL":                `{"query":` + quote(`mutation { signin(email: "a@b", password: `+js+`) { id } }`) + `}`,
			"an event, the other way":   `{"a":{"b":1},"c":{"value":` + js + `,"id":"user-password"}}`,
			"an event with its element": `{"target":{"tag":"input","type":"password"},"value":` + js + `}`,
			"an event in JSON":          `{"d":` + quote(`{"type":"password","value":`+js+`}`) + `}`,
			"camel case":                `{"userPass":` + js + `}`,
			"in quotes":                 "a=1 password=" + js,
			"entered twice":             "user%5BplainPassword%5D%5Bfirst%5D=" + form + "&user%5BplainPassword%5D%5Bsecond%5D=" + form,
			"twice, in JSON":            `{"plainPassword":{"first":` + js + `}}`,
			"twice, as an event":        `{"name":"user[plainPassword][first]","value":` + js + `}`,
			"in a list of a form":       "password[]=" + form,
		} {
			for where, text := range map[string]string{"body": toC + c, "address": getC + "x=" + url.QueryEscape(c) + "&v=1" + fromShop} {
				if got := t.after(text); got != inFields+" ("+where+", Medium)" {
					t.Errorf("%q %s, %s: %q", secret, name, where, got)
				}
			}
		}
		for name, text := range map[string]string{
			"in parts":              toC + "--b\r\nContent-Disposition: form-data; name=\"pwd\"\r\n\r\n" + secret + "\r\n--b--",
			"in parts with a type":  toC + "--b\r\nContent-Disposition: form-data; name=\"user[password]\"\r\nContent-Type: text/plain\r\n\r\n" + secret + "\r\n--b--",
			"in parts, twice":       toC + "--b\r\nContent-Disposition: form-data; name=\"user[plainPassword][first]\"\r\n\r\n" + secret + "\r\n--b--",
			"in the form's address": getC + "a=1&password=" + form + "&b=1" + fromShop,
			"in the page's address": getC + "a=1&u=" + page + fromShop,
			"in an element":         toC + quote(`<input type="password" name="p" value="`+html.EscapeString(secret)+`">`),
		} {
			if got := t.after(text); !strings.HasPrefix(got, inFields+" (") || strings.Contains(got, "|") {
				t.Errorf("%q %s: %q", secret, name, got)
			}
		}
	}

	// One in words, where a ticket's kind could be, too
	for _, phrase := range []string{"pass=correct+horse+battery+staple", `{"pass":"correct horse battery staple"}`} {
		if got := t.after(toC + phrase); got != inFields+" (body, Medium)" {
			t.Errorf("%s: %q", phrase, got)
		}
	}

	// Not even by its length or a fingerprint.
	f := collect(newLeaks(test), request(test, toC+"password=hunter22-and-more"))[inFields]
	if s := stored(f); strings.Contains(s, "hu") || f.Evidence != "" || f.OtherInfo != "" || f.Data["fingerprint"] != nil {
		t.Errorf("the finding tells of the password: %s", s)
	}
}

// Where a password may go, and where it can.
func TestLeaksOfPasswordsByAddress(test *testing.T) {
	t := leaksIn(test)
	for address, risk := range map[string]string{
		"login.partner.example/": "", "partner.example/api/login": "", "partner.example/users/sign_in": "", "partner.example/v1/accounts:signInWithPassword": "", "partner.example/signUp": "", "partner.example/api/register": "",
		"partner.example/oauth2/x": "", "auth.partner.example/": "", "partner.example/api/v1/authn": "", "partner.example/idp/idx/identify": "", "sso.partner.example/": "", "partner.example/password/change": "",
		"partner.example/token": "", "partner.example/api/token/": "", "partner.example/sessions": "", "partner.example/v1/session": "", "partner.example/token/pair": "", "partner.example/session/create": "",
		"partner.example/api/users": "Low", "partner.example/v1/accounts": "Low", "partner.example/graphql": "Low", "partner.example/customers/1": "Low", "customer.partner.example/x": "Low",
		"partner.example/sessions.json": "Low", "partner.example/session.php": "Low", "partner.example/v1/sessions/email": "Low", "partner.example/v1/session/start": "Low",
		"r.recorder.example/rec/bundle": "Medium", "r.recorder.example/token/1/event": "Medium", "partner.example/lessons": "Medium", "partner.example/authors": "Medium", "obsessions.example/": "Medium", "partner.example/catalog/in": "Medium",
		"partner.example/designing": "Medium", "partner.example/blogin": "Medium", "passwort.example/": "Medium", "accountant.example/": "Medium",
	} {
		want := ""
		if risk != "" {
			want = inFields + " (body, " + risk + ")"
		}
		if got := t.after("POST https://" + address + fromShop + "\n\n" + `{"password":"hunter22"}`); got != want {
			t.Errorf("%s: %q, want %q", address, got, want)
		}
	}
}

// What a page says about passwords isn't one.
func TestLeaksOfWordsAboutPasswords(test *testing.T) {
	t := leaksIn(test)
	for _, text := range []string{
		`{"password":"Your password","pwd":"Passwort","a":{"password":"required","newPassword":"********","password":"[Filtered]","password":"true"},"password_hint":"the usual one","type":"password"}`,
		`{"password":"•••••••"}`, `{"password":"########"}`, `{"password":"[hidden by us]"}`, `{"password":"{{password1}}"}`, `{"password":"<removed 1>"}`, `{"password":"%PASSWORD1%"}`, `{"password":"***REDACTED1***"}`,
		`{"errors":{"password":["La contraseña debe tener 8 caracteres"]}}`, `{"errors":{"password":["Das ist zu kurz", "Es fehlt 1 Ziffer"]}}`, `{"labels":{"password":"Hasło","pwd":"Contraseña nueva"}}`,
		"errors[password][]=La+contraseña+debe+tener+8+caracteres", "errors[password][0]=Das+ist+zu+kurz", "fields[password][time]=1523415234&fields[password][type]=password&fields[password][id]=input_12",
		`{"event":"select","pass":"Annual Gold 2026"}`, "event=select&pass=Day+3", "pass=weekend+with+camping", `{"pass":"Two days with a tent"}`, `{"password":"Пароль","pwd":"パスワード"}`, `{"password":"CONTRASEÑA"}`, "password=Nouveau+mot+de+passe+sécurisé",
		`{"errors":{"password":"Must be at least 8 characters"}}`, `{"password":"must contain 1 digit"}`, `{"password":"Please enter 8 or more"}`, `{"password":"The 2 entries don't match"}`, `{"password":"This field is required 1"}`,
		`{"password":"valid","passwd":"weak","pwd":"Changed"}`, `{"password":"/account/reset-1"}`, `{"password":"https://shop.test/p1"}`, `{"password":"abc"}`, `{"password":""}`, `{"password":null}`, `{"password":true}`,
		"forgot_password=page1234&reset_password=page1234&showPassword=page1234&has_password=page1234&is-password=page1234&password_reset=page1234", "bypass=page1234&compass=page1234&COMPASS=page1234&passenger=page1234&passport=C01X00T47",
		`{"name":"password","value":"changed the field"}`, `{"event":"password","value":"page1234"}`, `{"action":"focus","id":"password"},{"value":"page1234"}`, `{"value":"page1234"},{"id":"password"}`,
		`{"type":"password"}`, `{"name":"password","label":"Kennwort 1"}`, `<input type="password" name="p"><input value="page1234">`, "pwd=/home/user1&password=1",
		"password", "password=", "password:", `"password`, `"password":`, `"password":"`, `"password":{`, `name="password"`, "name=\"password\"\r\n", "name=\"password\"\r\n\r\n",
	} {
		for _, request := range []string{toC + text, getC + "x=" + url.QueryEscape(text) + fromShop} {
			if got := t.after(request); got != "" {
				t.Errorf("%s: %q", text, got)
			}
		}
	}
}

// Which of gitleaks' rules count for requests (SIDECAR_TESTDATA).
func TestLeaksServerKeys(test *testing.T) {
	all, err := LoadSecretRules(realData(test, "gitleaks.toml"))
	if err != nil {
		test.Fatal(err)
	}
	t := &leakTest{T: test, d: NewLeaksDetector(all, []byte("k"))}
	if n := len(t.d.rules.rules); n < 80 || n > 120 {
		t.Errorf("%d of %d rules", n, all.Rules())
	}
	for _, r := range t.d.rules.rules {
		if strings.HasPrefix(r.ID, "generic") || strings.HasSuffix(r.ID, "-id") || r.ID == "gcp-api-key" || r.ID == "datadog-access-token" {
			t.Errorf("rule %s", r.ID)
		}
	}
	// Made here, because GitHub refuses a push that has one.
	for key, want := range map[string]bool{
		"sk_" + "live_" + t.secret(24): true, "ghp_" + t.secret(36): true, "xoxb-" + "123456789012-1234567890123-" + t.secret(24): true,
		"pk_" + "live_" + t.secret(24): false, "gho_" + t.secret(36): false, "AIza" + t.secret(35): false, jwtFor(test, map[string]any{"sub": "1"}): false,
	} {
		for _, text := range []string{"\nAuthorization: Bearer " + key, "\nX-Api-Key: " + key, "\n\n{\"key\":\"" + key + "\"}", "\n\nkey=" + key + "&a=1"} {
			if got := t.sees("POST https://api.partner.example/v1" + fromShop + text); strings.HasPrefix(got, "Secret Key Used in the Browser: ") != want || strings.Contains(got, "|") {
				t.Errorf("%.12s in %.20q: %q", key, text, got)
			}
		}
	}
}

// What is remembered has bounds. What a site's pages use stays, and no site can
// push out what is known of others.
func TestLeaksMemory(test *testing.T) {
	t := leaksIn(test)
	first := t.secret(32)
	page := func(host, headers string) string { return "GET https://" + host + "/" + opened + headers }
	leak := "GET https://t.tracker.example/" + first + "\nReferer: https://quiet.example/"
	t.sees(page("quiet.example", "\n< Set-Cookie: my_session="+first))
	var many strings.Builder
	for i := range 200 {
		fmt.Fprintf(&many, "\n< Set-Cookie: s%d_session=%d%s", i, i, randAlnum(test, 30))
	}
	for range 5 {
		t.sees(page("loud.example", many.String()))
	}
	if n := len(t.d.keys.all); n != 1+maxOfSite {
		t.Errorf("%d credentials of two sites are kept", n)
	}
	// More hostile sites than there is room for
	for i := range maxKnown/maxOfSite + 10 {
		var set strings.Builder
		for j := range maxOfSite {
			fmt.Fprintf(&set, "\n< Set-Cookie: s%d_session=%d%s", j, j, randAlnum(test, 30))
		}
		t.sees(page(fmt.Sprintf("www.loud%d.example", i), set.String()))
	}
	if got := t.sees(leak); got != inCookie+" (address, Medium)" {
		t.Errorf("the quiet site's cookie after many of others: %q", got)
	}

	// Many sites with one cookie each: the one that is in use stays.
	t.d = newLeaks(test)
	t.sees(page("quiet.example", "\n< Set-Cookie: my_session="+first))
	unused := t.secret(32)
	t.sees(page("unused.example", "\n< Set-Cookie: my_session="+unused))
	for i := range maxKnown {
		t.sees(page(fmt.Sprintf("www.site%d.example", i), fmt.Sprintf("\n< Set-Cookie: session=%d%s", i, randAlnum(test, 30))))
		if i%100 == 0 {
			t.sees(page("quiet.example", "\nCookie: my_session="+first))
		}
	}
	if got := t.sees(leak); got != inCookie+" (address, Medium)" {
		t.Errorf("a cookie in use: %q", got)
	}
	if got := t.sees("GET https://t.tracker.example/" + unused + "\nReferer: https://unused.example/"); got != "" {
		t.Errorf("a cookie that wasn't used for long: %q", got)
	}
	// Credentials that nobody was seen to use go first. Any page can make a site
	// give out many, with images whose addresses that sends on.
	token := t.secret(40)
	used := []string{page("quiet.example", "\n< Set-Cookie: my_session="+first), "GET https://api.quiet.example/\nOrigin: https://quiet.example\nAuthorization: Bearer " + token}
	t.after(used...)
	var gone, back strings.Builder
	for i := range 2 * maxOfSite {
		if i > 0 && i%20 == 0 { // as many as a message is read for
			t.sees("GET https://www.quiet.example/?" + gone.String() + "\nReferer: https://hostile.example/\nSec-Fetch-Site: cross-site\n< Location: /x?" + gone.String())
			t.sees("GET https://www.quiet.example/\nReferer: https://hostile.example/\nSec-Fetch-Site: cross-site\n< Location: /x?" + back.String())
			gone.Reset()
			back.Reset()
		}
		fmt.Fprintf(&gone, "&token=7b%s", randAlnum(test, 30))
		fmt.Fprintf(&back, "&token=7c%s", randAlnum(test, 30))
	}
	given := map[string]int{}
	for _, c := range t.d.keys.all {
		given[c.value[:2]]++
	}
	if given["7b"] != 0 || given["7c"] != maxOfSite-2 {
		t.Errorf("credentials that were given out: %v", given)
	}
	if got := t.sees("POST https://t.tracker.example/c\nOrigin: https://quiet.example\n\n" + first + " " + token); got != inToken+" (body, Medium)|"+inCookie+" (body, Medium)" {
		t.Errorf("after many that were given out: %q", got)
	}
	// So do tokens that other sites' pages send there.
	t.after(used...)
	for _, from := range []string{"\nOrigin: https://hostile.example", "\nSec-Fetch-Site: cross-site"} {
		for range maxOfSite {
			t.sees("GET https://api.quiet.example/" + from + "\nAuthorization: Bearer 7d" + randAlnum(test, 40))
		}
		if got := t.sees("POST https://t.tracker.example/c\nOrigin: https://quiet.example\n\n" + first + " " + token); got != inToken+" (body, Medium)|"+inCookie+" (body, Medium)" {
			t.Errorf("after many of others (%s): %q", from, got)
		}
	}
	// A token that is in use stays, too.
	t.d = newLeaks(test)
	use := "GET https://api.quiet.example/\nOrigin: https://quiet.example\nAuthorization: Bearer " + first
	t.sees(use)
	for i := range maxOfSite + 10 {
		t.sees("GET https://api.quiet.example/\nOrigin: https://quiet.example\nAuthorization: Bearer "+strconv.Itoa(i)+randAlnum(test, 40), use)
	}
	if got := t.sees(leak); got != inToken+" (address, Medium)" {
		t.Errorf("a token in use: %q", got)
	}
	tails := 0
	for _, c := range t.d.keys.byTail {
		tails += len(c)
	}
	if n := len(t.d.keys.all); n != maxOfSite || tails != n {
		t.Errorf("%d credentials are kept, and found by %d ends", n, tails)
	}
}

// Any site can have cookies that are like parts of most pages. That doesn't
// keep others from being found.
func TestLeaksAmongLookalikes(test *testing.T) {
	t := leaksIn(test)
	secret, token := t.secret(42), t.secret(40)
	for s := range maxKnown / maxOfSite {
		var set strings.Builder
		for i := range maxOfSite {
			fmt.Fprintf(&set, "\n< Set-Cookie: s%d_session=7b%s%s", i, randAlnum(test, 40), strings.Repeat("%20", 24))
		}
		t.sees(fmt.Sprintf("GET https://h%d.example/x.gif\nReferer: https://h%d.example/frame\nSec-Fetch-Site: same-origin%s", s, s, set.String()))
	}
	t.sees("GET https://shop.test/"+opened+"\n< Set-Cookie: my_session="+secret, "GET https://api.shop.test/"+fromShop+"\nAuthorization: Bearer "+token)
	var page strings.Builder
	for i := 0; page.Len() < 100<<10; i++ {
		fmt.Fprintf(&page, "\n%s<div class=\"c%d\"><span>text %d</span></div>", strings.Repeat(" ", 4+2*(i%12)), i, i)
	}
	if got := t.sees(toC + page.String() + secret); got != inCookie+" (body, Medium)" {
		t.Errorf("a cookie after %d KB of HTML: %q", page.Len()>>10, got)
	}
	// Nor does a token that a request has many times: findings have its address.
	if got := t.sees("POST https://t.tracker.example/c?d=" + url.QueryEscape(in64(`{"t":"`+token+`"}`)) + fromShop + "\n\n" + strings.Repeat(token+" ", 20000)); got != inToken+" (address, Medium)" {
		t.Errorf("a token that is there many times: %q", got)
	}
	if got := t.sees(getC + "d=" + url.QueryEscape(in64(`{"t":"`+token+`"}`)) + "&x=" + strings.Repeat(token+".", 1700) + fromShop); got != inToken+" (address, Medium)" {
		t.Errorf("many times, and in base64: %q", got)
	}
}

// Scripts put forms, JSON, addresses and base64 into one another. Whatever a
// secret is in, it is found, and no part of it can be read in the findings.
func TestLeaksNested(test *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	one := func(of ...string) string { return of[r.IntN(len(of))] }
	random := func(n int, of string) string {
		letters, s := []rune(of), make([]rune, n)
		for i := range s {
			s[i] = letters[r.IntN(len(letters))]
		}
		return string(s)
	}
	component := func(s string) string { // like the function of JavaScript
		return strings.NewReplacer("+", "%20", "%21", "!", "%27", "'", "%28", "(", "%29", ")", "%2A", "*").Replace(url.QueryEscape(s))
	}
	param := func(s string) string { return one(component(s), url.QueryEscape(s)) }
	quote := func(s string) string {
		var b strings.Builder
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(r.IntN(2) == 0)
		if err := e.Encode(s); err != nil {
			test.Fatal(err)
		}
		return strings.TrimSpace(b.String())
	}
	for range fewer(1000) {
		t := leaksIn(test)
		// Up to three secrets next to each other
		inForm, inJSON, inEvents := "a=1", `{"a":"1"`, `[{"a":"1"}`
		add := func(name, value string) {
			inForm += "&" + one(name, param(name)) + "=" + param(value)
			inJSON += "," + quote(name) + ":" + quote(value)
			if name = quote(name); !strings.HasPrefix(value, "8b") { // which isn't known there
				inEvents += one(`,{"value":`+quote(value)+`,"type":`+name+`}`, `,{"id":`+name+`,"value":`+quote(value)+`}`)
			}
		}
		token, address, password := "", "", ""
		if r.IntN(3) == 0 {
			token = t.hidden("7a" + random(30, "abcdefghijklmnopqrstuvwxyz0123456789"))
			add(one("x", "session"), token)
		}
		if r.IntN(3) == 0 {
			address = t.hidden("8b" + random(30, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"))
			add(one("reset_token", "access_token", "oobCode"), address)
		}
		if token+address == "" || r.IntN(3) == 0 {
			// Also with a special character at the beginning. In brackets, it
			// could be a placeholder.
			const special = "\"'\\&=%+/?#;,.-_~éß*|$@^`"
			password = t.hidden(random(r.IntN(2), special) + "Zq" + random(5+r.IntN(12), special+"ab7Zq! {}[]<>"))
			add(one("password", "newPassword", "user_pwd", "user[password]"), password)
		}
		// What they are in, and what that is in
		s := one(inForm+"&z=2", inJSON+`,"z":2}`, inEvents+"]", "https://www.shop.test/p?"+inForm+"&z=2")
		if !strings.HasPrefix(s, "https:") {
			address = "" // a name says little elsewhere
		}
		coded := false // and in base64 only once
		for range r.IntN(4) {
			forms := []string{"b=1&d=" + param(s) + "&y=2", "https://www.shop.test/q?b=1&d=" + param(s) + "&y=2", `{"b":"1","d":` + quote(s) + `,"y":2}`, `[{"d":` + quote(s) + `}]`}
			if !coded {
				coding := []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding}[r.IntN(4)]
				forms = append(forms, coding.EncodeToString([]byte(s)))
			}
			i := r.IntN(len(forms))
			s, coded = forms[i], coded || i == 4
		}
		got := t.after(
			"GET https://api.shop.test/"+fromShop+"\nAuthorization: Bearer "+cmp.Or(token, "none"),
			one(toC+s, getC+"v=1&x="+param(s)+"&w=1"+fromShop, "GET https://t.tracker.example/c/"+component(s)+"/1.gif"+fromShop))
		for value, name := range map[string]string{token: "Access Token Sent to", address: "Page Address With a Credential Sent to", password: "Password Sent to"} {
			if value != "" && !strings.Contains(got, name) {
				t.Errorf("%q isn't found in %s, only %q", value, s, got)
			}
		}
	}
}

// fewer returns n, or an eighth of it under the race detector, with which
// everything takes ten times as long.
func fewer(n int) int {
	if info, ok := debug.ReadBuildInfo(); ok && slices.Contains(info.Settings, debug.BuildSetting{Key: "-race", Value: "true"}) {
		return n / 8
	}
	return n
}

// A page can make requests that are slow to look at.
func TestLeaksHostile(t *testing.T) {
	d := newLeaks(t)
	// Values that are like the text up to where they begin
	const part = "aB3dE5gH7jK9mN1p"
	pattern := strings.Repeat(part, maxToken/len(part)-1)
	for site := range maxKnown / maxOfSite {
		var set strings.Builder
		for i := range maxOfSite {
			fmt.Fprintf(&set, "\n< Set-Cookie: s%d_session=%02d%s", i, site, pattern[8*i:])
		}
		d.Inspect(context.Background(), request(t, fmt.Sprintf("GET https://site%d.example/%s%s", site, opened, set.String())), func(Finding) {})
	}
	if len(d.keys.all) != maxKnown {
		t.Fatalf("%d credentials", len(d.keys.all))
	}
	size := fewer(maxScan) - 1000 // with room for what comes after it
	fill := func(s string) string { return strings.Repeat(s, size/len(s)) }
	var tokens strings.Builder
	for i := uint64(1); tokens.Len() < size; i++ {
		fmt.Fprintf(&tokens, "&token=7a%016xzq", i*0x9E3779B97F4A7C15)
	}
	const known = "a1b2c3d4e5f6a7b8c9d0" // it is at the end of each text
	// All of them take about a second at most. What this is to catch, work
	// that grows with the square of the text, takes a minute.
	const limit = 30 * time.Second
	for name, text := range map[string]string{
		"nearly cookies":         fill(part),
		"addresses in addresses": fill("https://shop.test/?u="),
		"and of others":          fill("//a.example"),
		"escaped again":          "u=" + strings.Repeat("%2525252F", size/9),
		"ampersands":             "https%3A%2F%2Fshop.test%2F%3F" + strings.Repeat("%26", size/3),
		"question marks":         "https://shop.test/" + fill("?"),
		"and names":              "https://shop.test/" + fill("?a="),
		"numbers":                "https://shop.test/" + fill("#token"),
		"paths":                  "https://shop.test" + fill("/reset"),
		"names of paths":         "https://shop.test/" + fill("reset-"),
		"passwords":              fill(`"password":"`),
		"passwords in passwords": fill("password="),
		"in objects":             fill(`"password":{`),
		"and more of those":      fill(`"password":{"a":1,`),
		"in parts":               fill("name=\"password\"\r\na:\r\n"),
		"events":                 fill(`"type":"password",`),
		"events before":          fill(`"value":"a","type":"password",`),
		"one long password":      `{"password":"` + fill("a1"),
		"backslashes":            `{"password":"` + fill(`\`),
		"names of nothing":       fill("pass"),
		"a long name":            fill("a") + "password=hunter22",
		"passwords with escapes": fill("password%3Dhunter22%26"),
		"codes":                  fill("otpauth://a?secret="),
		"base64":                 fill("eyJhIjoiYSJ9eyJhIjoiYSJ9 "),
		"base64 in one":          fill("eyJhIjoiYSJ9"),
		"credentials":            fill("https://shop.test/?token=" + known + "&sid=9a8b7c6d5e4f3a2b1c0d "),
		"a known one":            fill(known + `","`),
		"many":                   "https://shop.test/?" + tokens.String(),
	} {
		text += " " + known
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for where, r := range map[string]string{
				"body":    toC + text,
				"base64":  toC + in64(`["`+text+`"]`),
				"address": getC + "x=" + url.QueryEscape(text) + fromShop,
				"path":    "POST https://t.tracker.example/" + url.PathEscape(text) + fromShop + "\n\n" + strings.Repeat("password=hunter22&", 2*maxFields),
				// A detector knows what redirects lead to
				"answer": "GET https://t.tracker.example/c?x=" + url.QueryEscape(text) + fromShop + "\n< Location: " + strings.NewReplacer("\r", "", "\n", "").Replace(text),
			} {
				d := newLeaks(t)
				d.Inspect(context.Background(), request(t, "GET https://api.shop.test/"+fromShop+"\nAuthorization: "+known), func(Finding) {})
				start := time.Now()
				n, found := 0, false
				m := request(t, r)
				d.Inspect(context.Background(), m, func(f Finding) { f.Shorten(); f.Scrub(m.Mask()); n++; found = found || f.Name == inToken })
				if !found && where != "answer" && where != "base64" { // the last is longer than what is read of a body
					t.Errorf("%s: the token at its end isn't found", where)
				}
				if took := time.Since(start); took > limit || n > maxLeaks+1 {
					t.Errorf("%s: %s, %d findings", where, took, n)
				} else {
					t.Logf("%s: %s, %d findings", where, took.Round(time.Millisecond), n)
				}
			}
		})
	}
	t.Run("known", func(t *testing.T) {
		start := time.Now()
		d.Inspect(context.Background(), request(t, toC+fill(part)), func(Finding) {})
		if took := time.Since(start); took > limit {
			t.Errorf("text like the known credentials: %s", took)
		}
	})
}

// There are only so many findings about one request, and those about addresses
// leave room for others.
func TestLeaksLimitPerRequest(test *testing.T) {
	t := leaksIn(test)
	var addresses, keys strings.Builder
	for i := range 100 {
		fmt.Fprintf(&addresses, "https://shop.test/?a%d_token=7a%s ", i, randAlnum(test, 30))
		fmt.Fprintf(&keys, "\n< Set-Cookie: s%d_session=7a%s", i, randAlnum(test, 30))
	}
	token := t.secret(40)
	use := "GET https://api.shop.test/" + fromShop + "\nAuthorization: Bearer " + token
	got := t.after(use, toC+addresses.String()+`{"password":"hunter22","t":"`+token+`"}`)
	if n := strings.Count(got, inAddress); n != maxLeakAddresses || !strings.Contains(got, inToken) || !strings.Contains(got, inFields) {
		t.Errorf("%d findings about addresses: %s", n, got)
	}
	// All kinds together: the names of 50 cookies are told apart
	page := request(test, "GET https://shop.test/"+opened+keys.String())
	d := newLeaks(test)
	d.Inspect(context.Background(), page, func(Finding) {})
	all := ""
	for _, c := range d.keys.all {
		all += c.value + " "
	}
	n := 0
	d.Inspect(context.Background(), request(test, toC+all), func(Finding) { n++ })
	if len(d.keys.all) != maxLearnt || n != maxLeaks {
		t.Errorf("%d findings about %d cookies", n, len(d.keys.all))
	}
}

// Messages are looked at at the same time (with -race).
func TestLeaksAtTheSameTime(t *testing.T) {
	d := newLeaks(t)
	var all sync.WaitGroup
	for i := range 8 {
		token := "7a" + randAlnum(t, 40)
		all.Go(func() {
			for range 50 {
				for _, text := range []string{"GET https://shop.test/\n< Set-Cookie: session=" + token, toC + token, fmt.Sprintf("GET https://s%d.example/\nCookie: session=%s", i, token)} {
					d.Inspect(context.Background(), request(t, text), func(Finding) {})
				}
			}
		})
	}
	all.Wait()
	if len(d.keys.all) != 8 {
		t.Errorf("%d credentials", len(d.keys.all))
	}
}

// Requests that detectors have to live with.
func TestLeaksOddRequests(test *testing.T) {
	t := leaksIn(test)
	var zipped strings.Builder
	w := gzip.NewWriter(&zipped)
	fmt.Fprint(w, strings.Repeat(`{"password":"hunter22"}`, 20))
	w.Close()
	token := randAlnum(test, 40)
	for _, text := range []string{
		"GET /relative", "GET https:///x\nReferer: https://", "POST https://a.example\nOrigin: https://[::1]:8443\n\n" + zipped.String(),
		"GET https://10.0.0.1/?u=//\nReferer: http://192.168.1.2/", "GET https://a.example/?u=//shop.test\nReferer: https://shop.test:8443/\nAuthorization:",
		"GET https://a.example/%25zz?u=%\nReferer: https://shop.test\nAuthorization: Bearer\n< Location: %\n< Set-Cookie: session=\"\"",
		"GET http://./\nAuthorization: Bearer " + token + "\n< Set-Cookie: session=" + token + "\n< Location: /?token=" + token, "GET http://a.example/?" + token + "\nOrigin: http://.",
	} {
		// The second time, with what is known from the first
		if got := t.after(text, text); got != "" {
			t.Errorf("%q: %q", text, got)
		}
		for range 2 * maxOfSite {
			t.sees("GET https://shop.test/\n< Set-Cookie: session=7" + randAlnum(test, 30))
		}
	}
	d := newLeaks(test)
	d.Inspect(context.Background(), &Message{URL: &url.URL{}, ReqHeader: http.Header{}, RespHeader: http.Header{}}, func(f Finding) { t.Errorf("an empty message: %+v", f) })
}

func BenchmarkLeaks(b *testing.B) {
	raw, err := os.ReadFile("testdata/secrets.toml")
	if dir := os.Getenv("SIDECAR_TESTDATA"); dir != "" {
		raw, err = os.ReadFile(dir + "/gitleaks.toml")
	}
	if err != nil {
		b.Fatal(err)
	}
	rules, err := ParseSecretRules(string(raw))
	if err != nil {
		b.Fatal(err)
	}
	t := &testing.T{}
	d := NewLeaksDetector(rules, []byte("k"))
	for i := range maxKnown {
		d.Inspect(context.Background(), request(t, fmt.Sprintf("GET https://s%d.example/\nSec-Fetch-Dest: document\n< Set-Cookie: session=%d%s", i, i, randAlnum(t, 40))), func(Finding) {})
	}
	head := "\nOrigin: https://shop.test\nReferer: https://shop.test/a/b\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0\nAccept: */*\nAccept-Language: en-US,en;q=0.5\nContent-Type: application/json\nSec-Fetch-Site: "
	event := `{"event":"click","t":1766585000123,"props":{"url":"https://shop.test/a/b?utm_source=x","el":"button.primary","text":"Add to cart"},"user":"` + randAlnum(t, 22) + `"},`
	for name, text := range map[string]string{
		"SameSite":  "GET https://shop.test/i.png" + head + "same-origin\nCookie: _ga=GA1.1.1234567890.1766585000; session=" + randAlnum(t, 40) + "; theme=dark; consent=" + randAlnum(t, 200),
		"Beacon":    "GET https://t.tracker.example/g/collect?v=2&tid=G-ABC&dl=https%3A%2F%2Fshop.test%2Fa%2Fb%3Futm_source%3Dx&dt=Shop&sid=1766585000&en=page_view" + head + "cross-site",
		"Body20KB":  "POST https://t.tracker.example/c" + head + "cross-site\n\n[" + strings.Repeat(event, 20<<10/len(event)) + "0]",
		"Body500KB": "POST https://t.tracker.example/c" + head + "cross-site\n\n[" + strings.Repeat(event, 500<<10/len(event)) + "0]",
	} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for range b.N {
				d.Inspect(context.Background(), request(t, text), func(f Finding) { b.Fatalf("%+v", f) })
			}
		})
	}
}
