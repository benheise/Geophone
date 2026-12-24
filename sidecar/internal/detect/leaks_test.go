package detect

import (
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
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

func newLeaks(t *testing.T) *LeaksDetector {
	t.Helper()
	return NewLeaksDetector(fixtureRules(t), []byte("k"))
}

// sees returns the names of the findings about the last of some requests,
// with where the credential was. Nothing in them may give it away.
func sees(t *testing.T, d *LeaksDetector, requests ...string) []string {
	t.Helper()
	var names []string
	for i, text := range requests {
		m := request(t, text)
		names = nil
		var all []Finding
		d.Inspect(context.Background(), m, func(f Finding) { all = append(all, f) })
		for _, f := range all {
			f.Shorten()
			f.Scrub(m.Mask())
			names = append(names, fmt.Sprintf("%s (%s, %s)", f.Name, f.Data["where"], f.Risk))
			for secret := range m.hidden {
				if len(secret) >= 12 && leaks(stored(f), secret) {
					t.Errorf("request %d: %q is in %s", i, secret, stored(f))
				}
			}
		}
	}
	slices.Sort(names)
	return names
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
)

// A page's own session cookie or token is found in what it sends to another
// site, in whatever way that is written.
func TestLeaksOfWhatAPageUses(t *testing.T) {
	cookie, token := "s%3A"+randAlnum(t, 24)+".7"+randAlnum(t, 20)+"%2Bx%2F", "7a"+randAlnum(t, 40)
	raw, _ := url.QueryUnescape(cookie)
	learnt := []string{
		"GET https://shop.test/\nSec-Fetch-Dest: document\n< Set-Cookie: connect.sid=" + cookie + "; Path=/; HttpOnly",
		"POST https://api.shop.test/cart\nOrigin: https://www.shop.test\nAuthorization: Bearer " + token,
	}
	const to = "POST https://t.tracker.example/collect\nOrigin: https://www.shop.test\n\n"
	for name, c := range map[string]struct{ request, want string }{
		"in the address":           {"GET https://t.tracker.example/p?s=" + cookie + "\nReferer: https://www.shop.test/", inCookie + " (address, Medium)"},
		"escaped once more":        {"GET https://t.tracker.example/p?s=" + url.QueryEscape(cookie) + "\nReferer: https://www.shop.test/", inCookie + " (address, Medium)"},
		"no referrer":              {"GET https://t.tracker.example/p?s=" + token + "\nSec-Fetch-Site: cross-site", inToken + " (address, Medium)"},
		"in a path":                {"GET https://t.tracker.example/" + token + "/1.gif\nReferer: https://www.shop.test/", inToken + " (address, Medium)"},
		"in a form":                {to + "a=1&b=" + url.QueryEscape(raw), inCookie + " (body, Medium)"},
		"in JSON":                  {to + `{"cookies":{"connect.sid":"` + raw + `"}}`, inCookie + " (body, Medium)"},
		"in JSON within JSON":      {to + `{"e":"{\"t\":\"` + token + `\"}"}`, inToken + " (body, Medium)"},
		"in JSON in base64":        {to + "data=" + url.QueryEscape(base64.StdEncoding.EncodeToString([]byte(`{"p":{"t":"`+token+`"}}`))), inToken + " (body, Medium)"},
		"and that for addresses":   {"GET https://t.tracker.example/p?d=" + base64.RawURLEncoding.EncodeToString([]byte(`[{"t":"`+token+`","u":"ÿþ?"}]`)) + "\nReferer: https://www.shop.test/", inToken + " (address, Medium)"},
		"in a header":              {"GET https://api.maps.example/v1\nOrigin: https://www.shop.test\nAuthorization: Bearer " + token, inToken + " (Authorization header, Low)"},
		"in another header":        {"GET https://api.maps.example/v1\nOrigin: https://www.shop.test\nX-Token: " + token, inToken + " (X-Token header, Low)"},
		"for a WebSocket":          {"GET https://live.maps.example/v1\nOrigin: https://www.shop.test\nSec-WebSocket-Protocol: chat, " + token, inToken + " (Sec-Websocket-Protocol header, Medium)"},
		"in a header and the body": {"POST https://api.maps.example/v1\nOrigin: https://www.shop.test\nX-Token: " + token + "\n\n" + token, inToken + " (body, Medium)"},
		"both":                     {to + token + " " + raw, inToken + " (body, Medium)|" + inCookie + " (body, Medium)"},
	} {
		if got := strings.Join(sees(t, newLeaks(t), append(slices.Clone(learnt), c.request)...), "|"); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}

	// The finding says whose it is, and how to recognise it.
	d := newLeaks(t)
	sees(t, d, learnt...)
	f := collect(d, request(t, to+token))[inToken]
	if !strings.Contains(f.Description, "A page of shop.test sent the token that it uses at shop.test (Authorization header) to tracker.example, in the body of a request.") {
		t.Errorf("description %q", f.Description)
	}
	if f.Host != "https://t.tracker.example:443" || f.CWE != 201 || f.Data["page"] != "shop.test" || f.Data["fingerprint"] != Fingerprint([]byte("k"), token) || !strings.HasPrefix(f.Evidence, token[:4]+"***") {
		t.Errorf("finding %+v", f)
	}
}

// The token that is sent to another site before the page's own one is found
// there the next time.
func TestLeakBeforeTheTokenIsUsedAtHome(t *testing.T) {
	token := "7a" + randAlnum(t, 40)
	away := "GET https://api.maps.example/v1\nOrigin: https://shop.test\nAuthorization: Bearer " + token
	home := "GET https://api.shop.test/me\nOrigin: https://shop.test\nAuthorization: Bearer " + token
	d := newLeaks(t)
	if got := sees(t, d, away, away); got != nil {
		t.Errorf("a token for another site: %q", got)
	}
	if got := sees(t, d, home, away); len(got) != 1 || !strings.HasPrefix(got[0], inToken) {
		t.Errorf("after its use at home: %q", got)
	}
}

// Sign-ins and payments send tokens to other sites on purpose.
func TestLeaksLeavesOrdinaryTrafficAlone(t *testing.T) {
	a, b, code := "9b"+randAlnum(t, 40), "4c"+randAlnum(t, 40), "3d"+randAlnum(t, 30)
	id := jwtFor(t, map[string]any{"iss": "https://login.idp.example/realms/x", "aud": "shop"})
	api := jwtFor(t, map[string]any{"iss": "https://shop.test", "aud": []string{"shop", "https://api.partner.example/v2"}})
	const page = "\nOrigin: https://shop.test\nReferer: https://shop.test/account?tab=2"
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
			"GET https://shop.test/cb?code=" + code + "&state=" + b + "\nReferer: https://login.idp.example/\nSec-Fetch-Dest: document",
			"POST https://login.idp.example/token" + page + "\n<< {\"access_token\": \"" + a + "\", \"refresh_token\":\"" + b + "\", \"expires_in\": 300}\n\ngrant_type=authorization_code&client_id=shop&code_verifier=" + randAlnum(t, 43) + "&code=" + code,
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
		"the implicit flow": {
			"GET https://login.idp.example/authorize?response_type=token" + page + "\n< Location: https://shop.test/cb#access_token=" + a + "&token_type=bearer&state=1",
			"GET https://api.shop.test/orders" + page + "\nAuthorization: Bearer " + a,
			"POST https://login.idp.example/revoke" + page + "\n\ntoken=" + a,
		},
		"a session that two sites share": {
			"GET https://shop.test/\nSec-Fetch-Dest: document\n< Set-Cookie: session=" + a,
			"GET https://shop.example/\nSec-Fetch-Dest: document\n< Set-Cookie: session=" + a,
			"GET https://shop.example/x?s=" + a + page,
		},
		"one that the other site has a cookie for": {
			"GET https://shop.test/\nSec-Fetch-Dest: document\n< Set-Cookie: session=" + a,
			"GET https://shop.example/x?s=" + a + page + "\nCookie: x=1; other=" + a,
		},
		"advertisers' cookies": {
			"GET https://ads.example/px" + page + "\n< Set-Cookie: sid=" + a,
			"GET https://more-ads.example/match?partner_uid=" + a + page,
		},
		"cookies that scripts set": {
			"GET https://shop.test/\nCookie: intercom-session-x1=" + a + "; _hjSessionUser_1=" + b + "\nSec-Fetch-Dest: document",
			"POST https://api.intercom.example/ping" + page + "\n\nsession=" + a + "&u=" + b,
		},
		"cookies that are no credentials": {
			"GET https://shop.test/\nSec-Fetch-Dest: document\n< Set-Cookie: csrf_token=" + a + "\n< Set-Cookie: login_variant=experiment-12-group-b\n< Set-Cookie: session=2026-12-24T14:00:00.000Z" +
				"\n< Set-Cookie: auth=authenticated-customer\n< Set-Cookie: sid=12345678901234567890",
			"POST https://t.tracker.example/c" + page + "\n\n" + a + " experiment-12-group-b 2026-12-24T14:00:00.000Z authenticated-customer 12345678901234567890",
		},
		"a payment": {
			"GET https://api.pay.example/v1/elements?key=pk_live_" + a + page + "\nAuthorization: Bearer pk_live_" + a,
			"POST https://m.pay-network.example/6" + page + "\n\nkey=pk_live_" + a + "&client_secret=pi_1a_secret_" + b,
		},
		"a password for a service that signs in": {
			"POST https://identitytoolkit.googleapis.example/v1/accounts:signInWithPassword?key=AIzaX" + page + "\n\n" + `{"email":"a@b.test","password":"hunter22","returnSecureToken":true}`,
			"POST https://tenant.idp.example/co/authenticate" + page + "\n\n" + `{"username":"a","password":"hunter22"}`,
		},
		"words about passwords": {
			"POST https://t.tracker.example/c" + page + "\n\n" + `{"password":"Your password","pwd":"Passwort","a":{"password":"required","newPassword":"********","password":"[Filtered]","password":"true"},"password_hint":"the usual one","type":"password"}`,
		},
		"addresses without a credential": {
			"POST https://t.tracker.example/c" + page + "\n\n" + "sid=" + b + "&dl=https%3A%2F%2Fshop.test%2Fa%3Fpage_token%3D" + a + "%26token%3Dundefined%26sid%3D12&token=" + a,
			"GET https://t.tracker.example/c?dl=https%3A%2F%2Fshop.test%2Freset&sid=" + b + "&token=" + a + page,
			"GET https://t.tracker.example/c?dl=https://shop.test/reset&token=" + a + page,
			"GET https://t.tracker.example/c?img=https%3A%2F%2Fshop.test%2Fi.png%3Fsig%3D" + a + "%26api_key%3D" + b + page,
		},
		"addresses to come back to": {
			"GET https://login.idp.example/authorize?redirect_uri=https%3A%2F%2Fshop.test%2Fcb%3Ftoken%3D" + a + "&next=//shop.test/x?token=" + b + page,
			"POST https://api.pay.example/v1/intents" + page + "\n\nreturn_url=https%3A%2F%2Fshop.test%2Forder%3Ftoken%3D" + a + "&urls%5Bcancel%5D=https%3A%2F%2Fshop.test%2Forder%3Ftoken%3D" + a,
			"POST https://api.pay.example/v1/intents" + page + "\n\n" + `{"redirectUrls": {"successUrl": "https://shop.test/order?token=` + a + `"}}`,
		},
		"a cookie with what every request has": {
			"GET https://evil.example/\nSec-Fetch-Dest: document\n< Set-Cookie: a_session=Gecko/20100101 Firefox/140.0\n< Set-Cookie: b_session=45je4bt0v9100z8a3",
			"GET https://t.tracker.example/g?gtm=45je4bt0v9100z8a3" + page + "\nUser-Agent: Mozilla/5.0 (X11; rv:140.0) Gecko/20100101 Firefox/140.0",
		},
		"addresses of the other site": {
			"POST https://api.partner.example/c" + page + "\n\n" + `{"next":"https://www.partner.example/x?token=` + a + `","cdn":"https://files.example/y?token=` + b + `"}`,
		},
		"an extension":  {"GET https://t.tracker.example/c?u=https%3A%2F%2Fshop.test%2Fx%3Ftoken%3D" + a + "\nOrigin: moz-extension://0f3b"},
		"a typed one":   {"GET https://t.tracker.example/c?u=https%3A%2F%2Fshop.test%2Fx%3Ftoken%3D" + a + "\nSec-Fetch-Site: none"},
		"no page known": {"GET https://t.tracker.example/c?u=https%3A%2F%2Fshop.test%2Fx%3Ftoken%3D" + a},
	} {
		d := newLeaks(t)
		for i := range requests {
			if got := sees(t, d, requests[i]); got != nil {
				t.Errorf("%s, request %d: %q", name, i+1, got)
			}
		}
	}
}

// Scripts send the address of the page that they run on, and with it what
// that has in it.
func TestLeaksOfAPagesAddress(t *testing.T) {
	token := "x9" + randAlnum(t, 30)
	const from = "\nOrigin: https://shop.test"
	page := "https://www.shop.test/reset?lang=en&reset_password_token=" + token + "&next=%2Fa"
	once := url.QueryEscape(page)
	for name, c := range map[string]struct{ request, where string }{
		"in a parameter":          {"GET https://t.tracker.example/g/collect?v=2&dl=" + once + "&sid=1766585000&dt=Reset" + from, "address"},
		"not escaped":             {"GET https://t.tracker.example/c?token=1&u=https://www.shop.test/?reset_password_token=" + token + "&x=" + randAlnum(t, 20) + from, "address"},
		"in one within":           {"GET https://t.tracker.example/c?r=" + url.QueryEscape("https://a.example/?u="+once+"&z=1") + from, "address"},
		"escaped by escape()":     {"GET https://t.tracker.example/c?u=" + strings.ReplaceAll(once, "%2F", "/") + "&token=" + randAlnum(t, 20) + from, "address"},
		"in a form":               {"POST https://t.tracker.example/c" + from + "\n\nurl=" + once + "&sid=" + randAlnum(t, 20), "body"},
		"in JSON":                 {"POST https://t.tracker.example/c" + from + "\n\n" + `{"request":{"url":"` + page + `","sid":"1a"}}`, "body"},
		"in JSON by PHP":          {"POST https://t.tracker.example/c" + from + "\n\n" + `{"url":"` + strings.ReplaceAll(page, "/", `\/`) + `"}`, "body"},
		"in JSON in base64":       {"POST https://t.tracker.example/c" + from + "\n\ndata=" + base64.StdEncoding.EncodeToString([]byte(`{"url":"`+page+`"}`)), "body"},
		"in lines of text":        {"POST https://t.tracker.example/c" + from + "\n\nopened " + page + "\nclosed", "body"},
		"the referrer":            {"GET https://cdn.example/a.css\nReferer: " + page, "Referer header"},
		"after the #":             {"GET https://t.tracker.example/c?u=" + url.QueryEscape("https://shop.test/cb#state=1&access_token="+token) + from, "address"},
		"in a path":               {"GET https://t.tracker.example/c?u=" + url.QueryEscape("https://shop.test/a;jsessionid="+token+"?b") + from, "address"},
		"the page isn't known":    {"GET https://t.tracker.example/c?dl=" + once + "&sid=17665850\nSec-Fetch-Site: cross-site", "address"},
		"nor in the origin, null": {"POST https://t.tracker.example/c\nOrigin: null\nSec-Fetch-Site: cross-site\n\ndl=" + once, "body"},
	} {
		want := []string{inAddress + " (" + c.where + ", Medium)"}
		d := newLeaks(t)
		if got := sees(t, d, c.request); !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
		f := collect(d, request(t, c.request))[inAddress]
		if f.Data["fingerprint"] != Fingerprint([]byte("k"), token) {
			t.Errorf("%s: another value: %+v", name, f)
		}
	}
	code := "GET https://t.tracker.example/c?dl=" + url.QueryEscape("https://shop.test/cb?code="+token+"&state=1") + from
	if got := sees(t, newLeaks(t), code); !slices.Equal(got, []string{inAddress + " (address, Low)"}) {
		t.Errorf("the code of a sign-in: %q", got)
	}
}

func TestLeaksOfPasswordsAndKeys(t *testing.T) {
	const from = "\nOrigin: https://shop.test"
	seed := strings.ToUpper(strings.Map(func(r rune) rune {
		if strings.ContainsRune("0189", r) {
			return 'q'
		}
		return r
	}, randAlnum(t, 32)))
	for name, c := range map[string]struct{ request, want string }{
		"in a form":     {"POST https://t.tracker.example/c" + from + "\n\nuser%5Bemail%5D=a%40b&user%5Bpassword%5D=Password1%21", inFields + " (body, Medium)"},
		"in JSON":       {"POST https://t.tracker.example/c" + from + "\n\n" + `{"fields": {"login": "a", "password" : "hunter22"}}`, inFields + " (body, Medium)"},
		"in more JSON":  {"POST https://t.tracker.example/c" + from + "\n\n" + `{"d":"{\"newPassword\":\"hunter22\"}"}`, inFields + " (body, Medium)"},
		"in parts":      {"POST https://t.tracker.example/c" + from + "\n\n--b\r\nContent-Disposition: form-data; name=\"pwd\"\r\n\r\nhunter22\r\n--b--", inFields + " (body, Medium)"},
		"in an address": {"GET https://t.tracker.example/c?dl=https%3A%2F%2Fshop.test%2F%3Fpassword%3Dhunter22" + from, inFields + " (address, Medium)"},
		"a client's secret": {"POST https://login.idp.example/token" + from + "\n\ngrant_type=client_credentials&client_id=a&client_secret=" + randAlnum(t, 32),
			"OAuth Client Secret Used in the Browser (body, Medium)"},
		"a QR code": {"GET https://qr.example/create?size=200&data=" + url.QueryEscape("otpauth://totp/Shop:a@b.test?issuer=Shop&secret="+seed) + from,
			"One-Time Password Secret Sent to Another Site (address, Medium)"},
		"a server's key": {"POST https://api.partner.example/v1" + from + "\nAuthorization: Bearer tok_" + randAlnum(t, 24),
			"Secret Key Used in the Browser: Test Token (Authorization header, Medium)"},
	} {
		if got := strings.Join(sees(t, newLeaks(t), c.request), "|"); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	// A password isn't quoted, not even in part, nor told by a fingerprint.
	m := request(t, "POST https://t.tracker.example/c"+from+"\n\npassword=hunter22-and-more")
	f := collect(newLeaks(t), m)[inFields]
	if s := stored(f); strings.Contains(s, "hu") || f.Evidence != "" || f.Data["fingerprint"] != nil {
		t.Errorf("the finding tells of the password: %s", s)
	}
}

// Which of gitleaks' rules count for requests (SIDECAR_TESTDATA).
func TestLeaksServerKeys(t *testing.T) {
	all, err := LoadSecretRules(realData(t, "gitleaks.toml"))
	if err != nil {
		t.Fatal(err)
	}
	d := NewLeaksDetector(all, []byte("k"))
	if n := len(d.rules.rules); n < 80 || n > 120 {
		t.Errorf("%d of %d rules", n, all.Rules())
	}
	for _, r := range d.rules.rules {
		if strings.HasPrefix(r.ID, "generic") || strings.HasSuffix(r.ID, "-id") || r.ID == "gcp-api-key" || r.ID == "datadog-access-token" {
			t.Errorf("rule %s", r.ID)
		}
	}
	// Made here, because GitHub refuses a push that has one.
	for key, want := range map[string]bool{
		"sk_" + "live_" + randAlnum(t, 24): true, "ghp_" + randAlnum(t, 36): true, "xoxb-" + "123456789012-1234567890123-" + randAlnum(t, 24): true,
		"pk_" + "live_" + randAlnum(t, 24): false, "gho_" + randAlnum(t, 36): false, "AIza" + randAlnum(t, 35): false, jwtFor(t, map[string]any{"sub": "1"}): false,
	} {
		for _, text := range []string{"\nAuthorization: Bearer " + key, "\nX-Api-Key: " + key, "\n\n{\"key\":\"" + key + "\"}", "\n\nkey=" + key + "&a=1"} {
			if got := sees(t, d, "POST https://api.partner.example/v1\nOrigin: https://shop.test"+text); (len(got) == 1) != want {
				t.Errorf("%.12s in %.20q: %q", key, text, got)
			}
		}
	}
}

// What is remembered has bounds, and a site can only push out its own.
func TestLeaksMemory(t *testing.T) {
	d := newLeaks(t)
	first := "a1" + randAlnum(t, 30)
	page := func(host, cookies string) string {
		return "GET https://" + host + "/\nSec-Fetch-Dest: document" + cookies
	}
	sees(t, d, page("quiet.example", "\n< Set-Cookie: session="+first))
	var many strings.Builder
	for i := range 200 {
		fmt.Fprintf(&many, "\n< Set-Cookie: s%d_session=%d%s", i, i, randAlnum(t, 30))
	}
	for range 5 {
		sees(t, d, page("loud.example", many.String()))
	}
	if n := len(d.keys.all); n != 1+maxOfSite {
		t.Errorf("%d credentials of two sites are kept", n)
	}
	if got := sees(t, d, "GET https://t.tracker.example/"+first+"\nReferer: https://quiet.example/"); len(got) != 1 {
		t.Errorf("the quiet site's cookie: %q", got)
	}
	for i := range maxKnown {
		sees(t, d, page(fmt.Sprintf("www.site%d.example", i), fmt.Sprintf("\n< Set-Cookie: session=%d%s", i, randAlnum(t, 30))))
	}
	tails := 0
	for _, c := range d.keys.byTail {
		tails += len(c)
	}
	if n := len(d.keys.all); n != maxKnown || tails != n {
		t.Errorf("%d credentials are kept, and found by %d ends", n, tails)
	}
}

// A page can make requests that are slow to look at.
func TestLeaksHostile(t *testing.T) {
	d := newLeaks(t)
	// Values that differ from the text only just before their end
	const part = "aB3dE5gH7jK9mN1p"
	pattern := strings.Repeat(part, 255)
	for site := range 40 {
		var set strings.Builder
		for i := range maxOfSite {
			fmt.Fprintf(&set, "\n< Set-Cookie: s%d_session=%s%02d%s", i, pattern[:len(pattern)-8*i], site, part[8:])
		}
		sees(t, d, fmt.Sprintf("GET https://site%d.example/\nSec-Fetch-Dest: document%s", site, set.String()))
	}
	if len(d.keys.all) != 40*maxOfSite {
		t.Fatalf("%d credentials", len(d.keys.all))
	}
	fill := func(s string) string { return strings.Repeat(s, maxScan/len(s)) }
	// All of them take well under a second, but 20 times that under the race
	// detector. What this is to catch, work that grows with the square of the
	// body, takes minutes.
	const limit = 30 * time.Second
	for name, body := range map[string]string{
		"nearly cookies":         fill(part),
		"addresses in addresses": fill("https://shop.test/?u="),
		"and of others":          fill("//a.example"),
		"escaped again":          "u=" + strings.Repeat("%2525252F", maxScan/9),
		"ampersands":             "https%3A%2F%2Fshop.test%2F%3F" + strings.Repeat("%26", maxScan/3),
		"passwords":              fill(`"password":"`),
		"codes":                  fill("otpauth://a?secret="),
		"base64":                 fill("eyJhIjoiYSJ9eyJhIjoiYSJ9 "),
		"credentials":            fill("https://shop.test/?token=a1b2c3d4e5f6a7b8c9d0&sid=9a8b7c6d5e4f3a2b1c0d "),
	} {
		start := time.Now()
		n := 0
		d.Inspect(context.Background(), request(t, "POST https://t.tracker.example/c\nOrigin: https://shop.test\n\n"+body), func(Finding) { n++ })
		if took := time.Since(start); took > limit || n > maxLeaks+1 {
			t.Errorf("%s: %s, %d findings", name, took, n)
		} else {
			t.Logf("%s: %s, %d findings", name, took.Round(time.Millisecond), n)
		}
	}
}

// Requests that detectors have to live with.
func TestLeaksOddRequests(t *testing.T) {
	var zipped strings.Builder
	w := gzip.NewWriter(&zipped)
	fmt.Fprint(w, strings.Repeat(`{"password":"hunter22"}`, 20))
	w.Close()
	for _, text := range []string{
		"GET /relative", "GET https:///x\nReferer: https://", "POST https://a.example\nOrigin: https://[::1]:8443\n\n" + zipped.String(),
		"GET https://10.0.0.1/?u=//\nReferer: http://192.168.1.2/", "GET https://a.example/?u=//shop.test\nReferer: https://shop.test:8443/\nAuthorization:",
		"GET https://a.example/%25zz?u=%\nReferer: https://shop.test\nAuthorization: Bearer\n< Location: %\n< Set-Cookie: session=\"\"",
	} {
		if got := sees(t, newLeaks(t), text); got != nil {
			t.Errorf("%q: %q", text, got)
		}
	}
	d := newLeaks(t)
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
		"SameSite":  "GET https://shop.test/i.png" + head + "same-origin",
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
