package detect

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func loadDB(t *testing.T) *TechDB {
	t.Helper()
	db, err := LoadTechDB("../../fingerprints/technologies.json")
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func msg(t *testing.T, rawURL, mime string, hdr map[string]string, body string) *Message {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	for k, v := range hdr {
		for _, part := range strings.Split(v, "\n") {
			h.Add(k, part)
		}
	}
	return &Message{ID: 7, Method: "GET", URL: u, ReqHeader: http.Header{}, Status: 200, RespHeader: h, RespBody: []byte(body), MIME: mime}
}

func found(dets []Detection) map[string]string {
	out := map[string]string{}
	for _, d := range dets {
		out[d.Tech.ID] = d.Version
	}
	return out
}

func TestTechDBLoads(t *testing.T) {
	db := loadDB(t)
	if len(db.Techs) < 150 {
		t.Fatalf("only %d technologies", len(db.Techs))
	}
	if !strings.Contains(strings.ToLower(db.Meta["provenance"]), "not derived from wappalyzer") {
		t.Error("provenance note missing")
	}
}

func TestTechFingerprints(t *testing.T) {
	db := loadDB(t)
	cases := []struct {
		name string
		m    *Message
		want map[string]string // id -> version ("" = any)
		not  []string
	}{
		{"nginx and PHP from headers",
			msg(t, "https://a.example/", "text/html", map[string]string{"Server": "nginx/1.18.0", "X-Powered-By": "PHP/7.4.3"}, "<html></html>"),
			map[string]string{"nginx": "1.18.0", "php": "7.4.3"}, []string{"apache-httpd"}},
		{"Apache with OpenSSL, not Tomcat's connector",
			msg(t, "https://a.example/", "text/html", map[string]string{"Server": "Apache/2.4.49 (Unix) OpenSSL/1.1.1k"}, ""),
			map[string]string{"apache-httpd": "2.4.49", "openssl": "1.1.1k"}, []string{"tomcat"}},
		{"Apache-Coyote is Tomcat",
			msg(t, "https://a.example/", "text/html", map[string]string{"Server": "Apache-Coyote/1.1"}, ""),
			map[string]string{"tomcat": "", "java": ""}, []string{"apache-httpd"}},
		{"Apache TomEE is TomEE, not Apache httpd",
			msg(t, "https://a.example/", "text/html", map[string]string{"Server": "Apache TomEE"}, ""),
			map[string]string{"tomee": "", "tomcat": "", "java": ""}, []string{"apache-httpd"}},
		{"WordPress page with jQuery and Bootstrap from a CDN",
			msg(t, "https://blog.example/", "text/html", nil, `<html><head><meta name="generator" content="WordPress 6.4.2">
<script src="/wp-includes/js/jquery/jquery-3.7.1.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js"></script></head></html>`),
			map[string]string{"wordpress": "6.4.2", "php": "", "jquery": "3.7.1", "bootstrap": "5.3.2", "jsdelivr": ""}, nil},
		{"Next.js",
			msg(t, "https://app.example/", "text/html", map[string]string{"X-Powered-By": "Next.js"}, `<script id="__NEXT_DATA__" type="application/json">{}</script>`),
			map[string]string{"nextjs": "", "react": ""}, nil},
		{"Angular version attribute",
			msg(t, "https://app.example/", "text/html", nil, `<app-root ng-version="17.3.1"></app-root>`),
			map[string]string{"angular": "17.3.1"}, []string{"angularjs"}},
		{"jQuery banner in a JS response",
			msg(t, "https://a.example/static/app.js", "application/javascript", nil, "/*! jQuery v1.8.1 jquery.com | jquery.org/license */"),
			map[string]string{"jquery": "1.8.1"}, nil},
		{"Lodash version needs the banner",
			msg(t, "https://a.example/vendor.js", "application/javascript", nil, "/** @license Lodash <https://lodash.com/> */\nvar VERSION = '4.17.15';"),
			map[string]string{"lodash": "4.17.15"}, nil},
		{"a VERSION constant alone is not Lodash",
			msg(t, "https://a.example/other.js", "application/javascript", nil, "var VERSION = '4.17.15';"),
			map[string]string{}, []string{"lodash"}},
		{"Jenkins and Kibana versions from headers",
			msg(t, "https://ci.example/", "text/html", map[string]string{"X-Jenkins": "2.401.3", "kbn-version": "8.11.1"}, ""),
			map[string]string{"jenkins": "2.401.3", "kibana": "8.11.1", "java": ""}, nil},
		{"Cloudflare, BIG-IP and Citrix from cookies and headers",
			msg(t, "https://www.example/", "text/html", map[string]string{"CF-RAY": "7f00-IAD", "Set-Cookie": "BIGipServerpool_web=1677787402.20480.0000; path=/\nNSC_vs_web=ffffffff09; path=/"}, ""),
			map[string]string{"cloudflare": "", "f5-bigip": "", "citrix-adc": ""}, nil},
		{"Ivanti Connect Secure path",
			msg(t, "https://vpn.example/dana-na/auth/url_default/welcome.cgi", "text/html", nil, ""),
			map[string]string{"ivanti-connect-secure": ""}, nil},
		{"Django CSRF field",
			msg(t, "https://a.example/login", "text/html", nil, `<form><input type="hidden" name="csrfmiddlewaretoken" value="x"></form>`),
			map[string]string{"django": "", "python": ""}, nil},
		{"Bootstrap CSS banner",
			msg(t, "https://a.example/css/bootstrap.min.css", "text/css", nil, "/*!\n * Bootstrap v4.6.2 (https://getbootstrap.com/)\n */"),
			map[string]string{"bootstrap": "4.6.2"}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := found(db.Fingerprint(tc.m))
			for id, v := range tc.want {
				gv, ok := got[id]
				if !ok {
					t.Errorf("missing %s (got %v)", id, got)
					continue
				}
				if v != "" && gv != v {
					t.Errorf("%s version %q, want %q", id, gv, v)
				}
			}
			for _, id := range tc.not {
				if _, ok := got[id]; ok {
					t.Errorf("unexpected %s", id)
				}
			}
		})
	}
}

func TestTechDetectorFinding(t *testing.T) {
	db := loadDB(t)
	var fs []Finding
	(&TechDetector{DB: db}).Inspect(context.Background(),
		msg(t, "https://a.example/", "text/html", map[string]string{"Server": "nginx/1.18.0"}, ""), func(f Finding) { fs = append(fs, f) })
	if len(fs) != 1 {
		t.Fatalf("want 1 finding, got %d", len(fs))
	}
	f := fs[0]
	if f.Name != "Technology Detected: nginx" || !strings.Contains(f.OtherInfo, "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*") || f.Key != "nginx@1.18.0" {
		t.Errorf("unexpected finding: %+v", f)
	}
}

// benchPage builds a large, realistic HTML page and script from the corpus.
func benchMessages(b testing.TB) []*Message {
	b.Helper()
	cases, err := LoadCorpus("../../fingerprints/corpus")
	if err != nil {
		b.Fatal(err)
	}
	var html, js strings.Builder
	for _, c := range cases {
		m, err := c.Message()
		if err != nil {
			continue
		}
		switch {
		case m.IsHTML():
			html.WriteString(c.Body)
		case m.IsJS():
			js.WriteString(c.Body)
		}
	}
	page := strings.Repeat(html.String(), 1)
	script := js.String()
	if len(page) > maxScan {
		page = page[:maxScan]
	}
	if len(script) > maxScan {
		script = script[:maxScan]
	}
	mk := func(u, mime, body string) *Message {
		uu, _ := url.Parse(u)
		return &Message{ID: 1, URL: uu, ReqHeader: http.Header{}, RespHeader: http.Header{"Content-Type": {mime}}, RespBody: []byte(body), MIME: mime, Status: 200}
	}
	return []*Message{mk("https://b.example/", "text/html", page), mk("https://b.example/app.js", "application/javascript", script)}
}

func benchFingerprint(b *testing.B, prefilter bool) {
	db, err := LoadTechDB("../../fingerprints/technologies.json")
	if err != nil {
		b.Fatal(err)
	}
	msgs := benchMessages(b)
	usePrefilter = prefilter
	defer func() { usePrefilter = true }()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, m := range msgs {
			db.Fingerprint(m)
		}
	}
	b.ReportMetric(float64(len(msgs[0].RespBody)+len(msgs[1].RespBody))/1024, "KiB/op")
}

func BenchmarkFingerprint(b *testing.B)            { benchFingerprint(b, true) }
func BenchmarkFingerprintNoPrefilter(b *testing.B) { benchFingerprint(b, false) }

// TestApacheServerTokens covers every ServerTokens form of Apache httpd's
// Server header, and other Apache products whose Server value starts with
// "Apache". Version "" means detected without a version.
func TestApacheServerTokens(t *testing.T) {
	db := loadDB(t)
	cases := []struct {
		server  string
		found   bool
		version string
	}{
		{"Apache", true, ""},                       // Prod
		{"apache", true, ""},                       // any case
		{"Apache/2", true, ""},                     // Major: no usable version
		{"Apache/2.4", true, "2.4"},                // Minor
		{"Apache/2.4.62", true, "2.4.62"},          // Min
		{"Apache/2.4.62 (Debian)", true, "2.4.62"}, // OS
		{"Apache/2.4.62 (Ubuntu) OpenSSL/3.0.13 mod_wsgi/5.0.0", true, "2.4.62"}, // Full
		{"Apache TomEE", false, ""},
		{"Apache-Coyote/1.1", false, ""},
		{"Apache Tomcat/9.0.98", false, ""},
		{"Apache2", false, ""},
	}
	for _, tc := range cases {
		got := found(db.Fingerprint(msg(t, "https://a.example/", "text/html", map[string]string{"Server": tc.server}, "")))
		v, ok := got["apache-httpd"]
		switch {
		case ok != tc.found:
			t.Errorf("Server %q: apache-httpd detected = %v, want %v", tc.server, ok, tc.found)
		case ok && v != tc.version:
			t.Errorf("Server %q: version %q, want %q", tc.server, v, tc.version)
		}
	}
}

// TestCorpusMustNotDetect checks the "-" expectation: a technology the case
// says must not be detected fails the case when it is.
func TestCorpusMustNotDetect(t *testing.T) {
	db := loadDB(t)
	c := &CorpusCase{URL: "https://a.example/", Status: 200,
		Headers: map[string][]string{"Server": {"nginx/1.27.3"}, "Content-Type": {"text/html"}}}
	c.Expect = map[string]string{"nginx": "1.27.3", "apache-httpd": "-"}
	if problems := db.Check(c); len(problems) != 0 {
		t.Errorf("unexpected problems: %v", problems)
	}
	c.Expect = map[string]string{"nginx": "-"}
	if problems := db.Check(c); len(problems) != 1 || !strings.Contains(problems[0], "must not be") {
		t.Errorf("nginx=- on an nginx page: got %v", problems)
	}
}

const pathDB = `{"_meta": {}, "technologies": [
 {"id": "box", "name": "Box", "category": "VPN", "basis": "docs",
  "rules": [{"in": "url", "match": "/remote/login"}, {"in": "header", "key": "server", "match": "^boxd"},
            {"in": "html", "match": "id=\"box-form\""}]}]}`

func pathOnly(t *testing.T) *TechDB {
	t.Helper()
	db, err := ParseTechDB(strings.NewReader(pathDB))
	if err != nil {
		t.Fatal(err)
	}
	return db
}

// TestURLRuleNeedsThePath checks that an address counts only where the site
// has it, and that a detection says which kinds of rule matched.
func TestURLRuleNeedsThePath(t *testing.T) {
	db := pathOnly(t)
	for status, want := range map[int]bool{0: true, 200: true, 302: true, 400: true, 401: true, 403: true,
		404: false, 410: false, 500: false, 502: false, 504: false} {
		m := msg(t, "https://vpn.example/remote/login", "text/html", nil, "")
		m.Status = status
		if got := db.Fingerprint(m); (len(got) == 1) != want {
			t.Errorf("status %d: detected %v, want %v", status, got, want)
		}
	}
	m := msg(t, "https://vpn.example/remote/login", "text/html", map[string]string{"Server": "boxd"}, `<form id="box-form">`)
	if got := db.Fingerprint(m); len(got) != 1 || !slices.Equal(got[0].In, []string{"url", "header", "html"}) {
		t.Errorf("kinds of rule: %+v", got)
	}
	m.Status = 404
	if got := db.Fingerprint(m); len(got) != 1 || !slices.Equal(got[0].In, []string{"header", "html"}) {
		t.Errorf("the page still counts when the path isn't there: %+v", got)
	}
}

// TestCorpusNeedsThePage checks that a case fails when the rules for its page
// stop matching, though its address still does.
func TestCorpusNeedsThePage(t *testing.T) {
	db := pathOnly(t)
	c := &CorpusCase{URL: "https://vpn.example/remote/login?x=1", Status: 200, Body: `<form id="box-form">`,
		Headers: map[string][]string{"Content-Type": {"text/html"}}, Expect: map[string]string{"box": ""}}
	if problems := db.Check(c); len(problems) != 0 {
		t.Errorf("address and page match: %v", problems)
	}
	c.Body = `<form id="new-form">`
	if problems := db.Check(c); len(problems) != 1 || !strings.Contains(problems[0], "address is left out") {
		t.Errorf("only the address matches: %v", problems)
	}
}

// TestTechCorpus runs the database over every captured response in
// fingerprints/corpus: library files as published on npm, and pages from
// products run in scripts/fingerprint-lab.sh.
func TestTechCorpus(t *testing.T) {
	db := loadDB(t)
	cases, err := LoadCorpus("../../fingerprints/corpus")
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) < 200 {
		t.Fatalf("only %d corpus cases", len(cases))
	}
	for p, c := range cases {
		for _, problem := range db.Check(c) {
			t.Errorf("%s: %s", p, problem)
		}
	}
}

// TestPrefilterNeverHides checks that the literal prefilter never skips a
// rule whose regexp would have matched, on every corpus body.
func TestPrefilterNeverHides(t *testing.T) {
	db := loadDB(t)
	cases, err := LoadCorpus("../../fingerprints/corpus")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, c := range cases {
		f := &pageFacts{has: make([]bool, db.rules)}
		for _, words := range db.words {
			words.each(c.Body, func(rule, _ int) { f.has[rule] = true })
		}
		for _, tech := range db.Techs {
			for i := range tech.Rules {
				r := &tech.Rules[i]
				if r.In != "html" && r.In != "js" && r.In != "css" || len(r.lits) == 0 {
					continue
				}
				if r.match.MatchString(c.Body) {
					checked++
					if !f.mayMatch(r, c.Body) {
						t.Errorf("%s: prefilter %v hides a match of %q", tech.ID, r.lits, r.Match)
					}
				}
			}
		}
	}
	if checked < 100 {
		t.Errorf("only %d matches checked", checked)
	}
}

func TestRequiredLiterals(t *testing.T) {
	for pattern, want := range map[string]string{
		`wp-content/plugins/`:                "wp-content/plugins/",
		`(?i)^apache(?:/\d+)?`:               "apache(fold)",
		`a(bcdef)?ghi`:                       "ghi",
		`x{0,3}abcdef`:                       "abcdef",
		`(?:abcd)+z`:                         "abcd",
		`[Ww]ordPress`:                       "ordPress",
		`foo|barbaz`:                         "foo,barbaz",
		`foo|b`:                              "",
		`ab|cd`:                              "",
		`//cdn\.example\.com/|//static\.ex/`: "cdn.example.com/,static.ex/",
	} {
		var got []string
		for _, l := range requiredLiterals(pattern) {
			s := l.s
			if l.fold {
				s += "(fold)"
			}
			got = append(got, s)
		}
		if strings.Join(got, ",") != want {
			t.Errorf("%q: got %v, want %q", pattern, got, want)
		}
	}
}

func TestCDNVersions(t *testing.T) {
	db := loadDB(t)
	page := `<html><head>
<script src="https://cdn.jsdelivr.net/npm/vue@3.4.21/dist/vue.global.prod.js"></script>
<script src="https://unpkg.com/@popperjs/core@2.11.8/dist/umd/popper.min.js"></script>
<script src="https://cdnjs.cloudflare.com/ajax/libs/twitter-bootstrap/4.6.2/js/bootstrap.min.js"></script>
<script src="https://ajax.googleapis.com/ajax/libs/jquery/3.7.1/jquery.min.js"></script>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bulma@0.9.4/css/bulma.min.css">
<script src="https://cdn.jsdelivr.net/npm/not-a-known-package@1.0.0/x.js"></script>
</head></html>`
	got := found(db.Fingerprint(msg(t, "https://site.example/", "text/html", nil, page)))
	for id, v := range map[string]string{"vue": "3.4.21", "popper": "2.11.8", "bootstrap": "4.6.2", "jquery": "3.7.1", "bulma": "0.9.4"} {
		if got[id] != v {
			t.Errorf("%s: got %q, want %q (all: %v)", id, got[id], v, got)
		}
	}
}

// Only a full version in a CDN's URL is one. "@3" is whichever 3.x is the
// newest: the library is there, its version isn't known.
func TestCDNAliases(t *testing.T) {
	db := loadDB(t)
	for url, want := range map[string]string{
		"https://cdn.jsdelivr.net/npm/jquery@3/dist/jquery.min.js":          "jquery",
		"https://cdn.jsdelivr.net/npm/jquery@3.7/dist/jquery.min.js":        "jquery",
		"https://cdn.jsdelivr.net/npm/jquery@3.7.1":                         "jquery 3.7.1",
		"https://cdn.jsdelivr.net/npm/jquery/dist/jquery.min.js":            "jquery",
		"https://unpkg.com/vue@latest/dist/vue.global.js":                   "vue",
		"https://unpkg.com/vue@%5E3.4.0/dist/vue.global.js":                 "vue",
		"https://unpkg.com/vue@3.5.0-beta.1/dist/vue.global.js":             "vue 3.5.0-beta.1",
		"https://unpkg.com/vue":                                             "vue",
		"https://esm.sh/react@18.2.0?dev":                                   "react 18.2.0",
		"https://esm.sh/react@18":                                           "react",
		"https://ajax.googleapis.com/ajax/libs/jquery/3/jquery.min.js":      "jquery",
		"https://ajax.googleapis.com/ajax/libs/jquery/3.7.1/jquery.min.js":  "jquery 3.7.1",
		"https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js": "jquery 3.7.1",
		"https://cdn.jsdelivr.net/npm/no-such-package-here@1.0.0/x.js":      "",
	} {
		page := `<link rel="alternate stylesheet" href="` + url + `">`
		got := ""
		for _, d := range db.Fingerprint(msg(t, "https://site.example/", "text/html", nil, page)) {
			got = strings.TrimSpace(d.Tech.ID + " " + d.Version)
		}
		if got != want {
			t.Errorf("%s: %q, want %q", url, got, want)
		}
	}
}

// A page that loads a library twice has both versions, and the older one is
// often the vulnerable one.
func TestSeveralVersionsOfALibrary(t *testing.T) {
	db := loadDB(t)
	script := func(urls ...string) (page string) {
		for _, u := range urls {
			page += `<script src="` + u + `"></script>`
		}
		return page
	}
	versions := func(page, id string) (all []string) {
		(&TechDetector{DB: db}).Inspect(t.Context(), msg(t, "https://site.example/", "text/html", nil, page), func(f Finding) {
			if f.Data["tech"] == id {
				all = append(all, f.Data["version"].(string)+" "+f.Key)
			}
		})
		return all
	}
	page := script("https://ajax.googleapis.com/ajax/libs/jquery/3.7.1/jquery.min.js", "/js/jquery-1.12.4.min.js",
		"https://code.jquery.com/jquery-3.7.1.min.js", "https://cdn.jsdelivr.net/npm/jquery@3/dist/jquery.min.js", "/old/jquery-1.12.4.js")
	got := versions(page, "jquery")
	slices.Sort(got)
	if fmt.Sprint(got) != "[1.12.4 jquery@1.12.4 3.7.1 jquery@3.7.1]" {
		t.Errorf("jQuery: %v", got)
	}
	var many []string
	for i := range 50 {
		many = append(many, fmt.Sprintf("/js/jquery-1.%d.0.min.js", i))
	}
	if got := versions(script(many...), "jquery"); len(got) != maxMore+1 {
		t.Errorf("%d versions reported of 50", len(got))
	}
}

func TestTitleIsThePages(t *testing.T) {
	for page, want := range map[string]string{
		`<svg><title>Harbor</title></svg><h1>Marina</h1>`:                              "",
		`<svg><g><title>Harbor</title></g></svg><title>Marina</title>`:                 "Marina",
		`<svg/><svg><svg><title>a</title></svg><title>b</title></svg><title>c</title>`: "c",
		`<title>Marina</title><svg><title>Harbor</title></svg>`:                        "Marina",
	} {
		if _, _, _, title := extractHTML("<html><body>" + page); title != want {
			t.Errorf("%s: %q, want %q", page, title, want)
		}
	}
}

// A regexp that ignores case matches ſ for s and K for k, so the check for
// its literals has to as well.
func TestPrefilterOddLetters(t *testing.T) {
	db, err := ParseTechDB(strings.NewReader(`{"_meta":{},"technologies":[{"id":"x","name":"X","category":"CMS","basis":"docs","rules":[{"in":"html","match":"(?i)task-sink"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{"<p>Task-Sink", "<p>taſK-ſink"} {
		if got := found(db.Fingerprint(msg(t, "https://a.example/", "text/html", nil, body))); len(got) != 1 {
			t.Errorf("%q: %v", body, got)
		}
	}
}

func TestTitleVersionOnlyAndRefine(t *testing.T) {
	db, err := ParseTechDB(strings.NewReader(`{"_meta":{},"technologies":[
	 {"id":"app","name":"App","category":"CMS","basis":"docs","rules":[
	   {"in":"title","match":"^Sign in · App$"},
	   {"in":"meta","key":"generator","match":"^App (?P<v>\\d+)"},
	   {"in":"html","match":"/assets/app\\.js\\?v=(?P<v>\\d+\\.\\d+\\.\\d+)","version_only":true}]},
	 {"id":"shared","name":"Shared","category":"CMS","basis":"docs","rules":[
	   {"in":"meta","key":"x-version","match":"^(?P<v>\\d+\\.\\d+)","version_only":true}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	page := `<html><head><title data-x="1">
	  Sign in   · App </title><meta name="generator" content="App 11"><meta name="x-version" content="9.1">
	  <script src="/assets/app.js?v=11.2.3"></script></head></html>`
	got := found(db.Fingerprint(msg(t, "https://a.example/", "text/html", nil, page)))
	if got["app"] != "11.2.3" {
		t.Errorf("app: %v", got)
	}
	if _, ok := got["shared"]; ok {
		t.Error("a version_only rule detected a technology on its own")
	}
	// A version that doesn't extend the one found is not taken.
	page2 := `<html><head><meta name="generator" content="App 12"><script src="/assets/app.js?v=11.2.3"></script></head></html>`
	if got := found(db.Fingerprint(msg(t, "https://a.example/", "text/html", nil, page2))); got["app"] != "12" {
		t.Errorf("app: %v", got)
	}
	if _, err := ParseTechDB(strings.NewReader(`{"_meta":{},"technologies":[{"id":"x","name":"X","category":"CMS","rules":[{"in":"html","match":"a|"}]}]}`)); err == nil {
		t.Error("a rule that matches anything was accepted")
	}
}
