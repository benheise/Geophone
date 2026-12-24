package detect

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// collect runs a detector and returns its findings by name.
func collect(d Detector, m *Message) map[string]Finding {
	out := map[string]Finding{}
	d.Inspect(context.Background(), m, func(f Finding) { out[f.Name] = f })
	return out
}

func randAlnum(t *testing.T, n int) string {
	t.Helper()
	const set = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, n)
	for i := range b {
		k, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
		if err != nil {
			t.Fatal(err)
		}
		b[i] = set[k.Int64()]
	}
	return string(b)
}

// realData returns a path in SIDECAR_TESTDATA (the pinned upstream data
// files, set by the image build), or skips the test.
func realData(t *testing.T, name string) string {
	t.Helper()
	dir := os.Getenv("SIDECAR_TESTDATA")
	if dir == "" {
		t.Skip("SIDECAR_TESTDATA not set")
	}
	return filepath.Join(dir, name)
}

// ------------------------------------------------------------ secrets ----

func TestSecretsFixture(t *testing.T) {
	raw, _ := os.ReadFile("testdata/secrets.toml")
	sr, err := ParseSecretRules(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	tok := "tok_" + randAlnum(t, 24)
	d := &SecretsDetector{Rules: sr, HMACKey: []byte("k")}

	m := msg(t, "https://app.test/main.js", "application/javascript", nil, `var a="`+tok+`";`)
	got := collect(d, m)
	f, ok := got["Secret Exposed: Test Token"]
	if !ok || f.Risk != High {
		t.Fatalf("token in body: %+v", got)
	}
	if strings.Contains(f.Evidence+f.OtherInfo+f.Description, tok) {
		t.Fatal("raw secret leaked into the finding")
	}
	if f.Data["fingerprint"] != Fingerprint([]byte("k"), tok) {
		t.Fatal("fingerprint mismatch")
	}

	cases := []struct {
		name, url, body string
		want            bool
	}{
		{"path allowlist", "https://app.test/vendor.min.js", `"` + tok + `"`, false},
		{"rule allowlist on line", "https://app.test/a.js", `x="` + tok + `" // FAKE-FOR-DOCS`, false},
		{"global stopword", "https://app.test/a.js", `api_secret = "example-value-123"`, false},
		{"low entropy", "https://app.test/a.js", `"tok_aaaaaaaaaaaaaaaaaaaaaaaa"`, false},
		{"assignment", "https://app.test/a.js", `api_secret = "` + randAlnum(t, 20) + `"`, true},
	}
	for _, c := range cases {
		got := collect(d, msg(t, c.url, "application/javascript", nil, c.body))
		if (len(got) > 0) != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}

	m = msg(t, "https://app.test/cb?key="+tok, "text/html", nil, "<p>ok</p>")
	if f := collect(d, m)["Secret Exposed: Test Token"]; f.Risk != Medium {
		t.Errorf("token in query: %+v", f)
	}
}

func TestSecretsGitleaksRules(t *testing.T) {
	sr, err := LoadSecretRules(realData(t, "gitleaks.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if sr.Rules() < 150 {
		t.Fatalf("only %d rules loaded", sr.Rules())
	}
	// Generated at run time: GitHub push protection blocks committed tokens.
	pat := "ghp_" + randAlnum(t, 36)
	hits := sr.Scan("/static/app.js", `const t = "`+pat+`";`)
	ok := false
	for _, h := range hits {
		if h.RuleID == "github-pat" && h.Secret == pat {
			ok = true
		}
	}
	if !ok {
		t.Fatalf("github-pat not found: %+v", hits)
	}
	if hits := sr.Scan("/static/app.js", `const t = "ghp_EXAMPLE";`); len(hits) != 0 {
		t.Fatalf("false positive: %+v", hits)
	}
}

func TestSecretTitle(t *testing.T) {
	for desc, want := range map[string]string{
		"Uncovered a GitHub Personal Access Token, potentially leading to unauthorized repository access.": "GitHub Personal Access Token",
		"Identified a potential Adafruit API Key, which could lead to unauthorized access.":                "Adafruit API Key",
		"Found a Mailgun private API token, risking unauthorized email service operations.":                "Mailgun private API token",
		"Discovered a potential basic authorization token provided in a curl command, which could ...":     "Basic authorization token provided",
		"Detected an AWS Access Key ID": "AWS Access Key ID",
		"":                              "rule-id",
	} {
		if got := SecretTitle("rule-id", desc); got != want {
			t.Errorf("%q -> %q, want %q", desc, got, want)
		}
	}
}

func TestRedact(t *testing.T) {
	r := Redact("ghp_abcdefghijklmnopqrstuvwxyz0123456789")
	if !strings.HasPrefix(r, "ghp_******") || strings.Contains(r, "abcdef") {
		t.Fatal(r)
	}
	if Redact("short") != "*****" {
		t.Fatal(Redact("short"))
	}
}

// ---------------------------------------------------------------- JWT ----

func jwt(header, payload map[string]any, sig string) string {
	h, _ := json.Marshal(header)
	p, _ := json.Marshal(payload)
	return base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p) + "." + sig
}

func TestJWT(t *testing.T) {
	none := jwt(map[string]any{"alg": "none", "typ": "JWT"}, map[string]any{"sub": "u1", "exp": time.Now().Add(time.Hour).Unix()}, "")
	m := msg(t, "https://api.test/me", "application/json", nil, `{"ok":true}`)
	m.ReqHeader.Set("Authorization", "Bearer "+none)
	got := collect(JWTDetector{}, m)
	var high bool
	for _, f := range got {
		if f.Risk == High && strings.Contains(f.Name, "none") {
			high = true
		}
	}
	if !high {
		t.Fatalf("alg none not reported High: %v", names(got))
	}

	long := jwt(map[string]any{"alg": "HS256", "kid": "../../keys/k"}, map[string]any{"sub": "u1", "password": "x"}, "c2ln")
	m = msg(t, "https://api.test/cb?token="+long, "text/html", nil, "")
	got = collect(JWTDetector{}, m)
	for _, want := range []string{"URL", "Key ID", "Expiry", "Sensitive"} {
		hit := false
		for n := range got {
			if strings.Contains(n, want) {
				hit = true
			}
		}
		if !hit {
			t.Errorf("no finding mentioning %q: %v", want, names(got))
		}
	}
}

// A site issues tokens of one kind all day: they are one finding, until
// something about them changes.
func TestJWTOneFindingPerKind(t *testing.T) {
	keys := func(header, claims map[string]any, where string) string {
		claims["jti"] = randAlnum(t, 12)
		m := msg(t, "https://api.test/me", "application/json", nil, "{}")
		m.ReqHeader.Set(where, "Bearer "+jwt(header, claims, randAlnum(t, 43)))
		f, ok := collect(JWTDetector{}, m)["JWT Without Expiry"]
		if !ok {
			t.Fatalf("%v %v: no finding", header, claims)
		}
		return f.Key
	}
	header := func() map[string]any { return map[string]any{"alg": "HS256", "kid": "k1"} }
	claims := func() map[string]any { return map[string]any{"sub": "u1", "iss": "https://idp.test"} }
	first := keys(header(), claims(), "Authorization")
	if again := keys(header(), claims(), "Authorization"); again != first {
		t.Error("two tokens that differ in jti and signature are two findings")
	}
	other := claims()
	other["iss"] = "https://idp2.test"
	more := claims()
	more["role"] = "admin"
	for name, key := range map[string]string{
		"another issuer":    keys(header(), other, "Authorization"),
		"another claim":     keys(header(), more, "Authorization"),
		"another algorithm": keys(map[string]any{"alg": "RS256"}, claims(), "Authorization"),
		"another place":     keys(header(), claims(), "Cookie"),
	} {
		if key == first {
			t.Errorf("%s: same finding", name)
		}
	}
}

// How long a token is valid counts from when it was seen, which for a HAR
// file, or after a time offline, is not now.
func TestJWTLifetime(t *testing.T) {
	seen := time.Now().Add(-45 * 24 * time.Hour)
	for days, long := range map[int]bool{60: true, 20: false} {
		m := msg(t, "https://api.test/me", "application/json", nil, "{}")
		m.Time = seen
		m.ReqHeader.Set("Authorization", "Bearer "+jwt(map[string]any{"alg": "HS256"}, map[string]any{"exp": seen.Add(time.Duration(days) * 24 * time.Hour).Unix()}, "c2ln"))
		if _, ok := collect(JWTDetector{}, m)["Long-Lived JWT"]; ok != long {
			t.Errorf("valid for %d days when seen: reported %v", days, ok)
		}
	}
}

func names(m map[string]Finding) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// -------------------------------------------------------------- OAuth ----

func TestOAuth(t *testing.T) {
	got := collect(OAuthDetector{}, msg(t, "https://idp.test/authorize?response_type=token&client_id=c&redirect_uri=https%3A%2F%2Fapp.test%2Fcb", "text/html", nil, ""))
	if !hasRisk(got, Medium, "mplicit") {
		t.Errorf("implicit flow: %v", names(got))
	}
	got = collect(OAuthDetector{}, msg(t, "https://idp.test/authorize?response_type=code&client_id=c&redirect_uri=http%3A%2F%2Fapp.test%2Fcb", "text/html", nil, ""))
	if !hasRisk(got, Medium, "state") || !hasRisk(got, Medium, "HTTP") {
		t.Errorf("code flow, no state/PKCE, http redirect: %v", names(got))
	}
	got = collect(OAuthDetector{}, msg(t, "https://idp.test/authorize?response_type=code&client_id=c&state=s&code_challenge=abc&code_challenge_method=S256&redirect_uri=https%3A%2F%2Fapp.test%2Fcb", "text/html", nil, ""))
	if len(got) != 0 {
		t.Errorf("well-formed request flagged: %v", names(got))
	}
	got = collect(OAuthDetector{}, msg(t, "https://app.test/cb?access_token=abcdefghijklmnopqrstuvwxyz", "text/html", nil, ""))
	if f, ok := got["OAuth Token in URL Query"]; !ok || strings.Contains(f.Evidence, "ghijklmnop") {
		t.Errorf("token in URL: %+v", got)
	}
}

func hasRisk(got map[string]Finding, r Risk, nameHas string) bool {
	for n, f := range got {
		if f.Risk == r && strings.Contains(n, nameHas) {
			return true
		}
	}
	return false
}

// --------------------------------------------------------------- CORS ----

func corsMsg(t *testing.T, target, origin, acao, creds string) *Message {
	m := msg(t, target, "application/json", map[string]string{"Access-Control-Allow-Origin": acao}, "{}")
	if creds != "" {
		m.RespHeader.Set("Access-Control-Allow-Credentials", creds)
	}
	m.ReqHeader.Set("Origin", origin)
	return m
}

func TestCORS(t *testing.T) {
	cases := []struct {
		name                 string
		target, origin, acao string
		creds                string
		risk                 Risk
		want                 bool
	}{
		{"cross-site reflection", "https://api.bank.test/x", "https://evil.test", "https://evil.test", "true", Medium, true},
		{"null with creds", "https://api.bank.test/x", "null", "null", "true", Medium, true},
		{"same site", "https://api.bank.test/x", "https://www.bank.test", "https://www.bank.test", "true", Info, true},
		{"public suffix is not a site", "https://a.example.co.uk/x", "https://b.other.co.uk", "https://b.other.co.uk", "true", Medium, true},
		{"no credentials", "https://api.bank.test/x", "https://evil.test", "https://evil.test", "", Info, false},
		{"wildcard", "https://api.bank.test/x", "https://evil.test", "*", "", Info, false},
	}
	for _, c := range cases {
		got := collect(CORSDetector{}, corsMsg(t, c.target, c.origin, c.acao, c.creds))
		if !c.want {
			if len(got) != 0 {
				t.Errorf("%s: %v", c.name, names(got))
			}
			continue
		}
		if len(got) != 1 {
			t.Errorf("%s: %v", c.name, names(got))
			continue
		}
		for _, f := range got {
			if f.Risk != c.risk {
				t.Errorf("%s: risk %v", c.name, f.Risk)
			}
		}
	}
}

// ------------------------------------------------------------- BIG-IP ----

func TestBigIP(t *testing.T) {
	cases := map[string]string{
		"1677787402.20480.0000":                    "10.1.1.100:80",
		"rd5o00000000000000000000ffffc0000201o80":  "192.0.2.1:80",
		"vi20010db8000000000000000000000001.20480": "[2001:db8::1]:80",
		"rd3o20010db8000000000000000000000002o443": "[2001:db8::2]:443",
		"!Zm9vYmFyYmF6cXV4cXV1eA==":                "",
		// No port has such a number.
		"1677787402.99999.0000":                      "",
		"rd5o00000000000000000000ffffc0000201o99999": "",
		"vi20010db8000000000000000000000001.65536":   "",
	}
	for in, want := range cases {
		if got := DecodeBigIP(in); got != want {
			t.Errorf("DecodeBigIP(%q) = %q, want %q", in, got, want)
		}
	}
	m := msg(t, "https://lb.test/", "text/html", map[string]string{"Set-Cookie": "BIGipServerweb_pool=1677787402.20480.0000; path=/"}, "")
	f, ok := collect(BigIPDetector{}, m)["Internal Address in F5 BIG-IP Cookie"]
	if !ok || f.Data["member"] != "10.1.1.100:80" || f.Data["pool"] != "web_pool" {
		t.Fatalf("%+v", f)
	}
}

// ----------------------------------------------------------- exposure ----

func TestExposure(t *testing.T) {
	cases := []struct {
		url, mime, body, want string
	}{
		{"https/s/openapi.json", "application/json", `{"openapi":"3.0.1","info":{"title":"Pets"},"paths":{"/pets":{}}}`, "API Specification Exposed"},
		{"https/s/v2/api-docs", "application/yaml", "swagger: \"2.0\"\ninfo:\n  title: x\n", "API Specification Exposed"},
		{"https/s/graphql", "application/json", `{"data":{"__schema":{"types":[{"name":"Query"}]}}}`, "GraphQL Introspection Enabled"},
		{"https/s/app.js.map", "application/json", `{"version":3,"sources":["webpack:///src/a.ts"],"mappings":"AAAA"}`, "Source Map Exposed"},
		{"https/s/info.php", "text/html", `<title>PHP 8.3.1 - phpinfo()</title>`, "phpinfo() Page Exposed"},
		{"https/s/boom", "text/html", `<title>Error // Werkzeug Debugger</title>`, "Werkzeug Debugger Exposed"},
		{"https/s/actuator/env", "application/json", `{"activeProfiles":["prod"],"propertySources":[]}`, "Spring Boot Actuator Exposed"},
		{"https/s/actuator", "application/json", `{"_links":{"self":{"href":"https://s/actuator"},"env":{"href":"https://s/actuator/env"}}}`, "Spring Boot Actuator Exposed"},
		{"https/s/.git/config", "text/plain", "[core]\n\trepositoryformatversion = 0\n", "Git Repository Exposed"},
		{"https/s/.env", "text/plain", "APP_NAME=x\nAPP_ENV=prod\nDB_PASSWORD=hunter2\n", "Environment File Exposed"},
		{"https/s/server-status", "text/html", "<title>Apache Status</title>", "Server Status Page Exposed"},
		{"https/s/nginx_status", "text/plain", "Active connections: 2 \nserver accepts handled requests\n 1 1 1\n", "nginx stub_status Exposed"},
		{"https/s/metrics", "text/plain", "# HELP up x\n# TYPE up gauge\nup 1\n", "Metrics Endpoint Exposed"},
		{"https/s/config.php.bak", "application/octet-stream", "<?php $db='x';", "Backup or Editor File Served"},
	}
	for _, c := range cases {
		u := strings.Replace(c.url, "https/s", "https://s.test", 1)
		got := collect(ExposureDetector{}, msg(t, u, c.mime, nil, c.body))
		if _, ok := got[c.want]; !ok {
			t.Errorf("%s: want %q, got %v", u, c.want, names(got))
		}
	}
	// Ordinary pages stay quiet.
	for _, c := range []struct{ url, mime, body string }{
		{"https://s.test/", "text/html", "<html><body>.env files and phpinfo() explained</body></html>"},
		{"https://s.test/.env", "text/html", "<html>Not found</html>"},
		{"https://s.test/data.json", "application/json", `{"version":3,"name":"x"}`},
		// Symfony's and Laravel's page with debugging off.
		{"https://s.test/checkout", "text/html", "<title>Whoops, looks like something went wrong.</title><h1>Whoops, looks like something went wrong.</h1>"},
	} {
		if got := collect(ExposureDetector{}, msg(t, c.url, c.mime, nil, c.body)); len(got) != 0 {
			t.Errorf("%s: false positive %v", c.url, names(got))
		}
	}
	js := "console.log(1);\n//# sourceMappingURL=app.js.map\n"
	if _, ok := collect(ExposureDetector{}, msg(t, "https://s.test/app.js", "application/javascript", nil, js))["Source Map Referenced"]; !ok {
		t.Error("source map reference")
	}
}

// --------------------------------------------------------- references ----

func TestReferences(t *testing.T) {
	sas := "https://acct01.blob.core.windows.net/c/f.txt?sv=2022-11-02&se=2030-01-01&sp=r&sig=" + randAlnum(t, 40)
	body := `fetch("https://assets-prod.s3.us-east-1.amazonaws.com/a.png");
		img = "https://storage.googleapis.com/my-gcs-bucket/x.png";
		api = "http://billing.corp:8080/v1"; dl = "` + sas + `"`
	got := map[string][]Finding{}
	ReferencesDetector{}.Inspect(context.Background(), msg(t, "https://s.test/app.js", "application/javascript", nil, body), func(f Finding) {
		got[f.Name] = append(got[f.Name], f)
	})
	buckets := map[string]bool{}
	for _, f := range got["Cloud Storage Referenced"] {
		buckets[f.Data["bucket"].(string)] = true
	}
	for _, b := range []string{"assets-prod", "my-gcs-bucket", "acct01"} {
		if !buckets[b] {
			t.Errorf("bucket %s not found: %v", b, buckets)
		}
	}
	if len(buckets) != 3 {
		t.Errorf("buckets %v, want 3", buckets)
	}
	if len(got["Internal Hostname Referenced"]) != 1 {
		t.Errorf("internal host: %+v", got["Internal Hostname Referenced"])
	}
	s := got["Azure SAS Token in Page"]
	if len(s) != 1 || strings.Contains(s[0].Evidence, sas[len(sas)-30:]) {
		t.Errorf("SAS: %+v", s)
	}

	// One token many times is one of the five that are reported.
	n := 0
	body = strings.Repeat(sas+" ", 20) + strings.ReplaceAll(sas, "f.txt", "backup.zip")
	ReferencesDetector{}.Inspect(context.Background(), msg(t, "https://s.test/", "text/html", nil, body), func(f Finding) {
		if f.Name == "Azure SAS Token in Page" {
			n++
		}
	})
	if n != 2 {
		t.Errorf("%d findings for two tokens", n)
	}
}

func TestReferencedNames(t *testing.T) {
	refs := func(body string) (names []string) {
		ReferencesDetector{}.Inspect(context.Background(), msg(t, "https://s.test/", "text/html", nil, body), func(f Finding) {
			if b, ok := f.Data["bucket"].(string); ok {
				names = append(names, b)
			} else {
				names = append(names, f.Key)
			}
		})
		slices.Sort(names)
		return names
	}
	for body, want := range map[string]string{
		// The first part of a key is not a bucket.
		`https://assets.s3.amazonaws.com/images/logo.png https://media.storage.googleapis.com/static/x.png`: "[assets media]",
		`https://s3.amazonaws.com/assets/images/logo.png //storage.googleapis.com/media/x.png`:              "[assets media]",
		`https://pics.nyc3.cdn.digitaloceanspaces.com/a.png https://docs.ams3.digitaloceanspaces.com/b`:     "[docs pics]",
		// A security policy can name all that is below a bucket, and a storage
		// account has a second address for reading.
		`img-src https://*.pics.s3.amazonaws.com https://acct01-secondary.blob.core.windows.net`: "[acct01 pics]",
		// A public name can have a part called local or internal.
		`https://www.local.gov.uk/x https://my.corp.example.com/ https://docs.internal.example.org/ https://a.lan-party.example/`: "[]",
		`https://user@db.corp:5432/x wss://chat.internal. http://nas.home.arpa http://a.b.local`:                                  "[internal:a.b.local internal:chat.internal internal:db.corp internal:nas.home.arpa]",
		// The same name many times is one of twenty, not all of them.
		strings.Repeat(`https://assets.s3.amazonaws.com/a.png http://a.corp/ `, 50) + `https://backups.s3.amazonaws.com/ http://b.corp/`: "[assets backups internal:a.corp internal:b.corp]",
	} {
		if got := fmt.Sprint(refs(body)); got != want {
			t.Errorf("%.120s\n got %s\nwant %s", body, got, want)
		}
	}
	var many strings.Builder
	for i := range 3 * maxNames {
		fmt.Fprintf(&many, "https://bucket-%d.s3.amazonaws.com/ http://host-%d.corp/ ", i, i)
	}
	if got := refs(many.String()); len(got) != 2*maxNames {
		t.Errorf("%d findings, want %d", len(got), 2*maxNames)
	}
}

// -------------------------------------------------------- JS endpoints ---

func TestJSEndpoints(t *testing.T) {
	src := `
		const base = "/api/v2";
		fetch("/api/v1/users?active=1");
		axios.get("/api/items/" + id);
		fetch(` + "`/api/orders/${id}/lines/${n}`" + `);
		const ext = "https://partner.example.com/hook";
		const style = css` + "`color: red`" + `;
		var x = "logo.png", y = "/img/logo.png", z = "text/html", w = "hello world";
	`
	eps := ExtractEndpoints([]byte(src))
	have := map[string]bool{}
	for _, e := range eps {
		have[e] = true
	}
	for _, want := range []string{"/api/v2", "/api/v1/users?active=1", "/api/items/{var}", "/api/orders/{var}/lines/{var}", "https://partner.example.com/hook"} {
		if !have[want] {
			t.Errorf("missing %q in %v", want, eps)
		}
	}
	for _, not := range []string{"/img/logo.png", "text/html", "logo.png", "color: red"} {
		if have[not] {
			t.Errorf("unexpected %q", not)
		}
	}
}

func TestJSEndpointShapes(t *testing.T) {
	for src, want := range map[string]string{
		`f("/api/orders/" + id + "/lines")`:                           "[/api/orders/{var}/lines]",
		`f(base + "/api/things"); f(base + "/api/x/" + id)`:           "[/api/things /api/x/{var}]",
		`f("https://" + host + "/api/y")`:                             "[/api/y]",
		`f(a + b + ("/api/z/" + (id + 1)) + "?n=" + n)`:               "[/api/z/{var}?n={var}]",
		`f("/api/a/" + g("/api/b/" + id) + "/c")`:                     "[/api/a/{var}/c /api/b/{var}]",
		`f(on ? "/api/on" : "/api/off")`:                              "[/api/off /api/on]",
		"f(root + `/api/${v}/t` + \"/u\" + `${h('/api/w')}`)":         "[/api/w /api/{var}/t/u{var}]",
		`f("/api/v1" + " is gone")`:                                   "[/api/v1]",
		`f("/api/a" + "\n" + "/api/b/" + id + "\n" + "/api" + "/c")`:  "[/api/a /api/b/{var} /api/c]",
		`f('<a href=' + '/x/a' + '>a</a> <a href="' + u + '/x/b"')`:   "[/x/a /x/b]",
		`var p = "\/api\/e", q = "\x2fapi\u002Ff", r = '/a\u{70}i/g'`: "[/api/e /api/f /api/g]",
		`var s = "/api/a\nb", u = 1 + 2 + x`:                          "[]",
		// What the parser refuses is read as text.
		`f("/api/v1/users"); function (`:                     "[/api/v1/users]",
		`var mode = 0644; f("\/api\/v2\/users")`:             "[/api/v2/users]",
		`{"next":"/api/v3/items","ok":true}`:                 "[/api/v3/items]",
		"var s = " + strings.Repeat("a+", 5000) + `"/api/k"`: "[/api/k]",
	} {
		if got := fmt.Sprint(ExtractEndpoints([]byte(src))); got != want {
			t.Errorf("%.120s\n got %s\nwant %s", src, got, want)
		}
	}
}

// ------------------------------------------------------------ favicon ----

func TestFaviconHash(t *testing.T) {
	// Reference values from Python's mmh3 (mmh3.hash), the library Shodan uses.
	for in, want := range map[string]int32{"foo": -156908512, "hello": 613153351, "abc": -1277324294} {
		if got := int32(murmur3([]byte(in), 0)); got != want {
			t.Errorf("murmur3(%q) = %d, want %d", in, got, want)
		}
	}
	data, _ := os.ReadFile("testdata/favicon.bin")
	if got := FaviconHash(data); got != -1959936275 {
		t.Errorf("FaviconHash = %d", got)
	}
	m := msg(t, "https://s.test/favicon.ico", "image/x-icon", nil, string(data))
	if f := collect(FaviconDetector{}, m)["Favicon Hash"]; f.Evidence != "-1959936275" {
		t.Errorf("%+v", f)
	}
	for _, mime := range []string{"text/html", "image/x-icon"} {
		m := msg(t, "https://s.test/favicon.ico", mime, nil, "<!doctype html><html><body>the application</body></html>")
		if got := collect(FaviconDetector{}, m); len(got) != 0 {
			t.Errorf("a page (%s) was hashed as an icon", mime)
		}
	}
	for body, want := range map[string]int{
		`<!-- Copyright --> <!-- 2026 --> <svg xmlns="http://www.w3.org/2000/svg"/>`: 1,
		`<!-- a page --> <!DOCTYPE html><title>x</title>`:                            0,
		`<!-- no end <svg>`: 0,
	} {
		if got := collect(FaviconDetector{}, msg(t, "https://s.test/favicon.svg", "image/svg+xml", nil, body)); len(got) != want {
			t.Errorf("%s: %d findings, want %d", body, len(got), want)
		}
	}
}

// ------------------------------------------------------------ origins ----

func collectOrigin(d OriginDetector, o *Origin) map[string]Finding {
	out := map[string]Finding{}
	d.InspectOrigin(context.Background(), o, 5, "https://"+o.Host+"/", func(f Finding) { out[f.Name] = f })
	return out
}

func TestTLS(t *testing.T) {
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	d := TLSDetector{Now: func() time.Time { return now }}
	o := &Origin{Scheme: "https", Host: "old.test", Port: "443", Verified: true, TLSVersion: "TLS 1.2", Cipher: "TLS_RSA_WITH_AES_128_CBC_SHA",
		Chain: []OriginCert{
			{Subject: "CN=old.test", NotBefore: now.AddDate(-2, 0, 0), NotAfter: now.Add(5 * 24 * time.Hour), KeyType: "RSA", KeyBits: 1024, SigAlg: "SHA1-RSA"},
			{Subject: "CN=CA", NotAfter: now.AddDate(5, 0, 0), KeyType: "RSA", KeyBits: 4096, SigAlg: "SHA256-RSA"},
		}}
	got := collectOrigin(d, o)
	for name, risk := range map[string]Risk{
		"Site Certificate Expires Within 7 Days":      Medium,
		"Weak Key in Site Certificate":                Medium,
		"Weak Signature in Site Certificate":          Medium,
		"TLS Without Forward Secrecy":                 Low,
		"TLS Uses a CBC Cipher Suite":                 Info,
		"Site Certificate Valid Longer Than 398 Days": Info,
	} {
		if f, ok := got[name]; !ok || f.Risk != risk || f.MessageID != 5 {
			t.Errorf("%s: %+v", name, f)
		}
	}

	good := &Origin{Scheme: "https", Host: "ok.test", Port: "443", Verified: true, TLSVersion: "TLS 1.3", Cipher: "TLS_AES_128_GCM_SHA256",
		Chain: []OriginCert{{NotBefore: now.AddDate(0, -1, 0), NotAfter: now.AddDate(0, 2, 0), KeyType: "ECDSA", KeyBits: 256, SigAlg: "ECDSA-SHA256"}}}
	if got := collectOrigin(d, good); len(got) != 0 {
		t.Errorf("good site flagged: %v", names(got))
	}
	// A record from weeks ago is about the certificate of that time, which
	// has been renewed since.
	old := *good
	old.Time = now.AddDate(0, -3, 0)
	old.Chain = []OriginCert{{NotBefore: now.AddDate(0, -4, 0), NotAfter: now.AddDate(0, -1, 0), KeyType: "ECDSA", KeyBits: 256, SigAlg: "ECDSA-SHA256"}}
	if got := collectOrigin(d, &old); len(got) != 0 {
		t.Errorf("a certificate that was good when it was seen: %v", names(got))
	}
	old.Time = now.AddDate(0, -1, -3)
	if f := collectOrigin(d, &old)["Site Certificate Expires Within 7 Days"]; !strings.Contains(f.Description, "on 2026-11-08, the site's certificate had 3.0 days left") {
		t.Errorf("a certificate that was about to expire: %+v", f)
	}
	bad := &Origin{Scheme: "https", Host: "mitm.test", Port: "443", Error: "certificate verification failed: x509: certificate signed by unknown authority"}
	if f := collectOrigin(d, bad)["Site Certificate Failed Verification"]; f.Risk != Medium {
		t.Errorf("verify failure: %+v", f)
	}
}

func TestCDN(t *testing.T) {
	r, err := LoadCDNRanges("testdata/cdn.json")
	if err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]string{
		"198.51.100.200":      "waf/examplewaf", // most specific range wins
		"198.51.100.5":        "cdn/examplecdn",
		"198.51.7.7":          "cloud/examplecloud",
		"2001:db8:aa::1":      "waf/examplewaf",
		"::ffff:198.51.100.5": "cdn/examplecdn",
	} {
		k, p, ok := r.Lookup(ip)
		if !ok || k+"/"+p != want {
			t.Errorf("Lookup(%s) = %s/%s", ip, k, p)
		}
	}
	if _, _, ok := r.Lookup("192.0.2.1"); ok {
		t.Error("unexpected match")
	}
	d := CDNDetector{Ranges: r, LookupCNAME: func(_ context.Context, h string) (string, error) { return "a1.edge.example.net.", nil }}
	got := collectOrigin(d, &Origin{Scheme: "https", Host: "www.shop.test", Port: "443", IP: "192.0.2.10"})
	if f := got["Hosting Provider Identified (CDN)"]; f.Data["provider"] != "examplecdn" || !strings.Contains(f.Evidence, "CNAME") {
		t.Errorf("CNAME attribution: %+v", got)
	}
}

func TestCDNRealData(t *testing.T) {
	r, err := LoadCDNRanges(realData(t, "sources_data.json"))
	if err != nil {
		t.Fatal(err)
	}
	if k, p, ok := r.Lookup("104.16.0.1"); !ok || p != "cloudflare" {
		t.Errorf("104.16.0.1: %s %s %v", k, p, ok)
	}
}

// ----------------------------------------------------------- takeover ----

func TestTakeover(t *testing.T) {
	db, err := LoadTakeoverDB("testdata/takeover.json")
	if err != nil {
		t.Fatal(err)
	}
	if db.Services() != 3 { // the not-vulnerable, NXDOMAIN and no-CNAME entries are left out
		t.Fatalf("services = %d", db.Services())
	}
	page := "<h1>404</h1><p>There is no site configured at this address.</p>"
	mk := func(body string) *Message {
		m := msg(t, "https://docs.shop.test/", "text/html", nil, body)
		m.Status = 404
		return m
	}
	cname := func(c string) func(context.Context, string) (string, error) {
		return func(context.Context, string) (string, error) { return c, nil }
	}

	d := TakeoverDetector{DB: db, LookupCNAME: cname("shop.pages.example.org.")}
	if f := collect(d, mk(page))["Potential Subdomain Takeover (Example Pages)"]; f.Risk != High || f.Data["cname"] != "shop.pages.example.org" {
		t.Errorf("CNAME match: %+v", f)
	}
	if f := collect(d, mk("Error: no app here (code 17)"))["Potential Subdomain Takeover (Regex Host)"]; f.Risk != High {
		t.Errorf("regex fingerprint: %+v", f)
	}
	for name, c := range map[string]string{"CNAME elsewhere": "lb.shop.test.", "no CNAME": "docs.shop.test."} {
		d.LookupCNAME = cname(c)
		if got := collect(d, mk(page)); len(got) != 0 {
			t.Errorf("%s: %v", name, names(got))
		}
	}
	d.LookupCNAME = nil
	if got := collect(d, mk(page)); len(got) != 0 {
		t.Errorf("offline: %v", names(got))
	}
	d.LookupCNAME = cname("shop.pages.example.org.")
	if got := collect(d, mk("404 Not Found")); len(got) != 0 {
		t.Errorf("generic page: %v", names(got))
	}

	// A page that works, on such a host, and quotes the message: a blog post
	// about takeovers. The list says 404 for the first service and nothing for
	// the second.
	quoted := mk("<h1>Dangling records</h1><p>" + page + "</p><p>No page has this name yet.</p>")
	quoted.Status = 200
	if got := collect(d, quoted); len(got) != 0 {
		t.Errorf("a 200 page where the list says 404: %v", names(got))
	}
	d.LookupCNAME = cname("shop.unstated.example.org.")
	if f := collect(d, quoted)["Potential Subdomain Takeover (Unstated Status)"]; f.Risk != Medium || f.Confidence != ConfLow || !strings.Contains(f.Description, "status 200") {
		t.Errorf("a 200 page where the list has no status: %+v", f)
	}
	quoted.Status = 404
	if f := collect(d, quoted)["Potential Subdomain Takeover (Unstated Status)"]; f.Risk != High || f.Confidence != ConfMedium {
		t.Errorf("a 404 page where the list has no status: %+v", f)
	}
}

func TestTakeoverRealData(t *testing.T) {
	db, err := LoadTakeoverDB(realData(t, "fingerprints.json"))
	if err != nil {
		t.Fatal(err)
	}
	if db.Services() < 10 {
		t.Errorf("only %d services", db.Services())
	}
}

// ------------------------------------------------------------- params ----

func TestParams(t *testing.T) {
	got := collect(ParamsDetector{}, msg(t, "https://s.test/go?url=https://x.test&next=/home&file=a.txt&q=shoes", "text/html", nil, ""))
	if len(got) == 0 {
		t.Fatal("no parameter findings")
	}
	for _, f := range got {
		if f.Risk != Info {
			t.Errorf("%s: %v", f.Name, f.Risk)
		}
		if f.Param == "q" {
			t.Error("q is not interesting")
		}
	}
	// "code" can be a program to run, but not where an authorization server
	// sends the browser back.
	for q, want := range map[string]int{"code=print(1)": 1, "code=4/0Aabc&state=xyz": 0, "code=4/0Aabc&iss=https%3A%2F%2Fidp.test": 0} {
		if got := collect(ParamsDetector{}, msg(t, "https://s.test/cb?"+q, "text/html", nil, "")); len(got) != want {
			t.Errorf("%s: %v", q, names(got))
		}
	}
	// It can also come in a form.
	form := func(body string) map[string]Finding { // by parameter
		m := msg(t, "https://s.test/cb?file=a.txt", "text/html", nil, "")
		m.ReqHeader.Set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
		m.ReqBody = []byte(body)
		found := map[string]Finding{}
		ParamsDetector{}.Inspect(t.Context(), m, func(f Finding) { found[f.Param] = f })
		return found
	}
	// Neither the code that the browser brings back in it, nor the one that is
	// traded for tokens, is a program.
	for _, body := range []string{"code=4/0Aabc&state=xyz&next=/home", "grant_type=authorization_code&code=4/0Aabc&next=/home"} {
		if got := form(body); len(got) != 2 || strings.Contains(fmt.Sprint(got), "0Aabc") {
			t.Errorf("%s: %v", body, got)
		}
	}
	// What was typed into a form is not copied.
	got = form("webhook=https://hooks.example.test/T0/s3cret&code=123456&file=b.txt")
	if len(got) != 3 || got["code"].Evidence != "code=" || got["webhook"].Evidence != "webhook=" || got["file"].Evidence != "file=a.txt" ||
		got["webhook"].Confidence != ConfMedium || strings.Contains(fmt.Sprint(got), "s3cret") {
		t.Errorf("a form: %v", got)
	}
}

// One address can name a parameter in thousands of ways, and each finding
// has the address: that took all the memory there was.
func TestParamsHostileURL(t *testing.T) {
	var q strings.Builder
	const word = "redirecturl"
	for i := range 1 << len(word) {
		for j := range len(word) {
			c := word[j]
			if i>>j&1 == 1 {
				c -= 'a' - 'A'
			}
			q.WriteByte(c)
		}
		q.WriteByte('&')
	}
	m := msg(t, "https://s.test/"+strings.Repeat("a", 1<<20)+"?"+q.String(), "text/html", nil, "")
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	n := 0
	ParamsDetector{}.Inspect(t.Context(), m, func(f Finding) {
		f.Shorten()
		f.Scrub(m.Mask())
		n++
	})
	runtime.ReadMemStats(&after)
	if took := (after.TotalAlloc - before.TotalAlloc) >> 20; n != 1<<len(word) || took > 100 {
		t.Errorf("%d findings, %d MiB", n, took)
	}
}

// Go gives no parameters at all when there are more than 10,000.
func TestManyParameters(t *testing.T) {
	const tok = "Zq7wR4tYp9sLk2mXv8cA"
	for _, more := range []int{0, 1, maxParams - 2, maxParams, 20000} {
		u := "https://a.test/x?redirect=/home&access_token=" + tok + strings.Repeat("&", more)
		if got := collect(OAuthDetector{}, msg(t, u, "text/html", nil, "")); len(got) != 1 {
			t.Errorf("%d more: %v", more, names(got))
		}
		if got := collect(ParamsDetector{}, msg(t, u, "text/html", nil, "")); len(got) != 1 {
			t.Errorf("%d more: %v", more, names(got))
		}
		m := msg(t, "https://a.test/", "text/html", nil, "")
		m.ReqHeader.Set("Content-Type", "application/x-www-form-urlencoded")
		m.ReqBody = []byte("cmd=ls" + strings.Repeat("&f=1", more))
		if got := collect(ParamsDetector{}, m); len(got) != 1 {
			t.Errorf("a form with %d more: %v", more, names(got))
		}
	}
	for in, want := range map[string]int{"": 0, "a": 1, "a&b": 2, "&&": 0, strings.Repeat("a=1&", maxParams-1) + "b&c": 2} {
		if got := parseQuery(in); len(got) != want || got.Has("c") {
			t.Errorf("%.20q: %d names", in, len(got))
		}
	}
}

// The value of a parameter can be a URL with credentials, which are longer
// than what is quoted of it, or have a space in them.
func TestParamsQuoteNoCredentials(t *testing.T) {
	long := strings.Repeat("Zq7wR4tYp9", 12)
	for value, want := range map[string]string{
		"https://dev:" + long + "@dev.example.com/org/_git/repo": "https://[redacted]@dev.example.com/org/_git/repo",
		"https://" + long + "@git.example.com/x":                 "https://[redacted]@git.example.com/x",
		"//dev:" + long + "@git.example.com/x":                   "//[redacted]@git.example.com/x",
		"/login?password=my secret'word\" <x>&x=1":               "/login?password=[redacted]&x=1",
		"/a/" + long: Truncate("/a/"+long, 80),
	} {
		m := msg(t, "https://a.test/go?next="+url.QueryEscape(value), "text/html", nil, "")
		f := collect(ParamsDetector{}, m)["Parameter Worth Testing: Open redirect"]
		if f.Scrub(m.Mask()); f.Evidence != "next="+want {
			t.Errorf("%s\n got %s\nwant next=%s", value, f.Evidence, want)
		}
		if !strings.HasPrefix(value, "/a") && (leaks(stored(f), long) || strings.Contains(stored(f), "secret")) {
			t.Errorf("%s: %s", value, stored(f))
		}
	}
}

func TestTakeoverRealFingerprints(t *testing.T) {
	db, err := LoadTakeoverDB(realData(t, "fingerprints.json"))
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]*takeoverService{}
	for i := range db.services {
		byName[db.services[i].Service] = &db.services[i]
	}
	if _, ok := byName["Helprace"]; ok {
		t.Error("HTTP_STATUS fingerprints are not body fingerprints")
	}
	for svc, body := range map[string]string{
		"Ngrok":  "Tunnel abc123.ngrok.io not found",
		"Ghost":  "Failed to resolve DNS path for this host",
		"AWS/S3": "<Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message>",
	} {
		s := byName[svc]
		if s == nil {
			t.Errorf("%s missing", svc)
			continue
		}
		if _, ok := s.matches(body); !ok {
			t.Errorf("%s does not match %q", svc, body)
		}
	}
}
