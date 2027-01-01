package detect

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/benheise/geophone/sidecar/internal/tephra"
)

func tephraDetector(t testing.TB) *TephraDetector {
	t.Helper()
	lib, err := tephra.Default()
	if err != nil {
		t.Fatal(err)
	}
	return NewTephraDetector(lib)
}

// The library brings an example or more for most of its rules.
func TestTephraLibraryExamples(t *testing.T) {
	d := tephraDetector(t)
	if p := d.lib.TestExamples(); len(p) > 0 {
		t.Errorf("%d examples fail: %s", len(p), strings.Join(p[:min(len(p), 5)], "; "))
	}
	if n := len(d.lib.Products); n < 1000 {
		t.Errorf("only %d products", n)
	}
}

func products(d *TephraDetector, m *Message) map[string]string {
	out := map[string]string{}
	for _, p := range d.Products(m) {
		out[p.Product] = p.Version
	}
	return out
}

func TestTephraProducts(t *testing.T) {
	d := tephraDetector(t)
	html := func(u string, h map[string]string) *Message {
		return msg(t, u, "text/html", h, "<html><title>x</title></html>")
	}

	got := products(d, html("https://ci.example/login", map[string]string{"X-Jenkins": "2.401.3", "Server": "nginx/1.25.3"}))
	for id, v := range map[string]string{"jenkins": "2.401.3", "nginx": "1.25.3", "java": ""} {
		if g, ok := got[id]; !ok || g != v {
			t.Errorf("%s: got %q (%v), want %q", id, g, ok, v)
		}
	}

	// A cookie the browser sends says as much as one that the site sets.
	m := html("https://app.example/", nil)
	m.ReqHeader.Set("Cookie", "a=b; PHPSESSID=0123456789abcdef0123456789")
	if _, ok := products(d, m)["php"]; !ok {
		t.Error("php not found by a request's cookie")
	}

	// The port is the site's, also when the address leaves it out.
	for u, want := range map[string]int{"https://a.example/": 443, "http://a.example/": 80, "http://a.example:8161/": 8161, "https://[::1]/": 443, "https://[::1]:8443/": 8443} {
		if got := d.observe(html(u, nil)).Port; got != want {
			t.Errorf("port of %s: %d, want %d", u, got, want)
		}
	}
}

func TestTephraObserve(t *testing.T) {
	d := tephraDetector(t)
	has := func(m *Message, field string) bool { return len(d.observe(m).Fields[field]) > 0 }
	page := func(u string, status int) *Message {
		m := msg(t, u, "text/html", nil, "<html><title>x</title></html>")
		m.Method, m.Status = "GET", status
		return m
	}
	if !has(page("https://a.example/wp-login.php", 200), "url") {
		t.Error("the address of a page is not read")
	}
	for _, st := range []int{404, 410, 502} {
		if has(page("https://a.example/wp-login.php", st), "url") {
			t.Errorf("the address of an answer with status %d is read", st)
		}
	}

	if !has(page("https://a.example/", 200), "path:/.status") || !has(page("https://a.example", 200), "path:/.status") {
		t.Error("the answer to / is not read as such")
	}
	if has(page("https://a.example/some/page", 200), "path:/some/page.status") {
		t.Error("a path that no rule asks for is read as a probe")
	}
	if len(d.probes) < 10 {
		t.Fatalf("only %d probe paths", len(d.probes))
	}
	for p := range d.probes {
		if !has(page("https://a.example"+p, 200), "path:"+p+".status") {
			t.Errorf("the answer at %s is not read as that probe's", p)
		}
	}
	post := page("https://a.example/", 200)
	post.Method = "POST"
	if has(post, "path:/.status") {
		t.Error("the answer to a POST is read as a probe's")
	}

	js := page("https://a.example/static/jquery-1.8.1.min.js", 200)
	js.MIME = "application/javascript"
	if !has(js, "script") || !has(js, "js") {
		t.Error("a script is not read")
	}
	js.Status = 404
	if has(js, "script") {
		t.Error("the address of a script that isn't there is read")
	}
	js.MIME = "text/css"
	js.Status = 200
	if !has(js, "css") || has(js, "body") {
		t.Error("a style sheet is not read as one")
	}

	// JSON is read, but a page quoted in it is not this site's.
	quoted := page("https://a.example/", 200)
	quoted.MIME = "application/json"
	quoted.RespBody = []byte(`{"q":"<title>x</title><meta name='generator' content='WordPress 5.1.1'>"}`)
	if !has(quoted, "body") || !has(quoted, "path:/.body") || has(quoted, "title") || has(quoted, "meta:generator") {
		t.Errorf("JSON with a page in it: %v", d.observe(quoted).Fields)
	}

	img := msg(t, "https://a.example/a.png", "image/png", nil, "\x89PNG <title>x</title>")
	if o := d.observe(img); len(o.Fields["body"])+len(o.Fields["title"]) > 0 {
		t.Error("an image is read as a page")
	}
}

func TestTephraFinding(t *testing.T) {
	d := tephraDetector(t)
	const secret = "0123456789abcdef0123456789"
	m := msg(t, "https://app.example/", "text/html", map[string]string{"Set-Cookie": "PHPSESSID=" + secret + "; path=/", "X-Jenkins": "2.401.3"}, "<html></html>")
	m.ReqHeader.Set("Cookie", "JSESSIONID="+secret)
	var fs []Finding
	d.Inspect(context.Background(), m, func(f Finding) { fs = append(fs, f) })
	i := slices.IndexFunc(fs, func(f Finding) bool { return f.Data["product"] == "jenkins" })
	if i < 0 {
		t.Fatalf("no finding for jenkins in %+v", fs)
	}
	f := fs[i]
	if f.Detector != "tephra" || f.Name != "Product Identified: Jenkins" || f.Key != "jenkins@2.401.3" || f.Risk != Info ||
		f.Confidence != ConfMedium || f.Evidence != "header:x-jenkins" || !strings.Contains(f.OtherInfo, "Tephra ID: jenkins\n") {
		t.Errorf("unexpected finding: %+v", f)
	}
	for _, f := range fs {
		if strings.Contains(f.Evidence+f.OtherInfo+f.Description, secret) {
			t.Errorf("the value of a cookie is in %+v", f)
		}
		if f.Data["implied"] == true && f.Confidence != ConfLow {
			t.Errorf("implied, but not of low confidence: %+v", f)
		}
	}
}

func TestTephraEvidence(t *testing.T) {
	for in, want := range map[string]string{
		"a:1 header:server=nginx/1.2 (a=b)":     "header:server=nginx/1.2 (a=b)",
		"a:1 title=Login = now":                 "title=Login = now",
		"a:1 header:sw-context-token=secret":    "header:sw-context-token",
		"a:1 body=src=https://a/?k=secret":      "body",
		"a:1 link=/a.css?k=secret":              "link",
		"a:1 script=/a.js?k=secret":             "script",
		"a:1 cookie:sid=secret":                 "cookie:sid",
		"a:1 path:/.header:set-cookie=s=secret": "path:/.header:set-cookie",
		"a:1 location=/login?token=secret":      "location",
		"a:1 url=https://a/?token=secret":       "url",
		"a:1 header:www-authenticate=Basic x":   "header:www-authenticate",
	} {
		if got := tephraEvidence(tephra.Detection{Evidence: []string{in}}); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
	if got := tephraEvidence(tephra.Detection{}); got != "" {
		t.Errorf("without evidence: %q", got)
	}
}

func BenchmarkTephra(b *testing.B) {
	d := tephraDetector(b)
	msgs := benchMessages(b)
	small := msgs[0]
	small = &Message{ID: 1, Method: "GET", URL: small.URL, ReqHeader: http.Header{}, RespHeader: small.RespHeader, MIME: small.MIME, Status: 200, RespBody: small.RespBody[:30<<10]}
	for name, ms := range map[string][]*Message{"corpus": msgs, "30KiB": {small}} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				for _, m := range ms {
					d.Products(m)
				}
			}
		})
	}
}

// What pageFields and observe do themselves has to be what the engine does.
func TestTephraObservesLikeTheEngine(t *testing.T) {
	d := tephraDetector(t)
	cases, err := LoadCorpus("../../fingerprints/corpus")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for name, c := range cases {
		m, err := c.Message()
		if err != nil || !served(m.Status) || m.MIME != "" && !m.IsHTML() && !m.IsJS() && m.MIME != "text/css" {
			continue
		}
		n++
		want := &tephra.Observation{Fields: map[string][]string{}}
		r := &tephra.HTTPResponse{URL: m.Address(), Status: m.Status, Headers: tephra.HeadersFromMap(m.RespHeader), Body: m.Text()}
		tephra.ExtractHTTP(want, "", r)
		if p := m.URL.RequestURI(); p == "/" || d.probes[p] {
			tephra.ExtractHTTP(want, "path:"+p+".", r)
		}
		if got := d.observe(m); !reflect.DeepEqual(got.Fields, want.Fields) {
			t.Errorf("%v: other fields than the engine's", name)
		}
	}
	if n < 100 {
		t.Errorf("only %d cases", n)
	}
}

func TestTephraPageFields(t *testing.T) {
	long := " name=generator content='long' " + strings.Repeat("a ", maxAttributes)
	after := "<title>T</title><title>U</title><meta name=generator content='after'>"
	for name, c := range map[string]struct {
		page string
		cut  bool // a tag is too long, so the engine alone would give "long" as well
	}{
		"plain":                        {after, false},
		"comment from comments":        {"<!-<!-- x -->- a " + after + " --><p>", false},
		"comment left open":            {after + "<!-- <meta name=generator content='late'>", false},
		"long":                         {"<META" + long + ">" + after, true},
		"long, seen before":            {"<div" + long + "><meta" + long + ">" + after, true},
		"long, twice":                  {"<meta" + long + "><meta" + long + ">" + after, true},
		"long, in one that stays open": {"<meta" + long + "\"<meta" + long + ">" + after, true},
		"long, and repeats itself":     {"x" + strings.Repeat(" <meta name=generator content='long'", maxAttributes) + ">" + after, true},
		"long, and comments":           {"<!-<!-- x -->- a <meta" + long + ">" + after + " --><p>", true},
	} {
		got, want := &tephra.Observation{Fields: map[string][]string{}}, &tephra.Observation{Fields: map[string][]string{}}
		pageFields(got, c.page)
		tephra.HTMLFields(want, c.page)
		if c.cut {
			want.Fields["meta:generator"] = []string{"after"}
		}
		if !reflect.DeepEqual(got.Fields, want.Fields) {
			t.Errorf("%s: got %q, want %q", name, got.Fields, want.Fields)
		}
	}

	d := tephraDetector(t)
	m := msg(t, "https://a.example/", "text/html", nil, after)
	m.Method = "GET"
	if got := d.observe(m).Fields["path:/.title"]; len(got) != 1 || got[0] != "T" {
		t.Errorf("the title of the answer at /: %q", got)
	}
}

func TestTephraLimits(t *testing.T) {
	d := tephraDetector(t)
	m := msg(t, "https://a.example/", "text/html", nil, "<title>x</title><meta a=\">\" "+strings.Repeat("a ", maxScan/2-100)+"><meta name=generator content='WordPress 6.1'>")
	for i := range 20000 {
		m.RespHeader.Add("Set-Cookie", fmt.Sprintf("c%d=x", i))
		m.RespHeader.Set(fmt.Sprintf("X-H%d", i), "x")
	}
	m.ReqHeader.Set("Cookie", strings.Repeat("PHPSESSID=x; ", 20000))
	o := d.observe(m)
	if n := len(o.Fields); n > 2*(maxHeaderNames+maxHeaderValues+maxCookies)+20 {
		t.Errorf("%d fields", n)
	}
	if n := len(o.Fields["cookie"]); n > maxCookies+maxHeaderValues {
		t.Errorf("%d cookies", n)
	}
	if g := o.Fields["meta:generator"]; len(g) != 1 || g[0] != "WordPress 6.1" {
		t.Errorf("the tag after one that is too long: %q", g)
	}

	// Many products: the surest are kept, those that are only implied go first.
	var page strings.Builder
	for _, r := range d.lib.Rules() {
		for _, e := range r.Examples {
			if r.Field == "body" {
				page.WriteString(e.Value + "\n")
			}
		}
	}
	m = msg(t, "https://a.example/x", "text/html", nil, page.String())
	all := d.Products(m)
	if len(all) <= maxProducts {
		t.Skipf("the library's examples give only %d products", len(all))
	}
	least, n, kept := 101, 0, 0
	d.Inspect(context.Background(), m, func(f Finding) {
		n++
		if f.Data["implied"] == false {
			kept++
			least = min(least, f.Data["confidence"].(int))
		}
	})
	if n != maxProducts {
		t.Errorf("%d findings, want %d", n, maxProducts)
	}
	higher, explicit := 0, 0
	for _, p := range all {
		if !p.Implied {
			explicit++
		}
		if !p.Implied && p.Confidence > least {
			higher++
		}
	}
	if want := min(explicit, maxProducts); kept != want {
		t.Errorf("%d products of their own are kept, want %d", kept, want)
	}
	if higher > maxProducts {
		t.Errorf("%d surer products than the least sure finding", higher)
	}
}

func TestTephraWeakAndConflicting(t *testing.T) {
	lib, err := tephra.Parse(strings.NewReader(`{"format":"tephra/1","version":"2026.01.1","products":[
		{"id":"weak","name":"Weak","kind":"app","category":"X","rules":[{"id":"weak:1","field":"header:x-weak","confidence":50,"basis":"docs"}]},
		{"id":"two","name":"Two","kind":"app","category":"X","rules":[
			{"id":"two:1","field":"header:x-a","match":"^v(?P<v>[0-9.]+)","version":"{v}","confidence":90,"basis":"lab"},
			{"id":"two:2","field":"header:x-b","match":"^v(?P<v>[0-9.]+)","version":"{v}","confidence":90,"basis":"unrecorded"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	m := msg(t, "https://a.example/", "text/html", map[string]string{"X-Weak": "1", "X-A": "v1.2", "X-B": "v3.4"}, "")
	got := map[string]Finding{}
	NewTephraDetector(lib).Inspect(context.Background(), m, func(f Finding) { got[f.Data["product"].(string)] = f })
	if got["weak"].Confidence != ConfLow {
		t.Errorf("weak: %+v", got["weak"])
	}
	if f := got["two"]; !strings.Contains(f.OtherInfo, "more than one version") || !strings.Contains(f.OtherInfo, "rest on: lab, unrecorded") || f.Confidence != ConfMedium {
		t.Errorf("two: %+v", f)
	}
}

func BenchmarkTephraLoad(b *testing.B) {
	data, err := os.ReadFile("../tephra/tephra.json")
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := tephra.Parse(bytes.NewReader(data)); err != nil {
			b.Fatal(err)
		}
	}
}
