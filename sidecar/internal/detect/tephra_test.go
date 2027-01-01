package detect

import (
	"context"
	"net/http"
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
		f.Confidence != ConfMedium || f.Evidence != "header:x-jenkins=2.401.3" || !strings.Contains(f.OtherInfo, "Tephra ID: jenkins\n") {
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

func BenchmarkTephraLoad(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if _, err := tephra.Default(); err != nil {
			b.Fatal(err)
		}
	}
}
