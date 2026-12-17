package main

import (
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// zapLike is a client that behaves like ZAP towards its upstream proxy: it
// sends CONNECT for HTTPS and accepts any certificate from the proxy.
func zapLike(t *testing.T, g *Guard) *http.Client {
	t.Helper()
	proxyURL, _ := url.Parse("http://" + g.Addr)
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy:              http.ProxyURL(proxyURL),
			TLSClientConfig:    &tls.Config{InsecureSkipVerify: true}, // #nosec G402 -- ZAP's behaviour towards the guard
			DisableCompression: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func startGuard(t *testing.T, c *Config) *Guard {
	t.Helper()
	GuardAddrFile = filepath.Join(t.TempDir(), "guard.addr")
	if c.MaxResponseMB == 0 {
		c.MaxResponseMB = 1
	}
	if c.MaxInflightMB == 0 {
		c.MaxInflightMB = 64
	}
	g, err := StartGuard(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	return g
}

func get(t *testing.T, cl *http.Client, u string) (int, string) {
	t.Helper()
	resp, err := cl.Get(u)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, "read error: " + err.Error()
	}
	return resp.StatusCode, string(b)
}

func caFile(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(f, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestOutboundHostHasNoDefaultPort(t *testing.T) {
	for _, c := range []struct{ scheme, in, want string }{
		{"http", "example.com:80", "example.com"},
		{"https", "example.com:443", "example.com"},
		{"http", "example.com", "example.com"},
		{"http", "example.com:8080", "example.com:8080"},
		{"http", "example.com:443", "example.com:443"}, // not the default for http
		{"https", "example.com:80", "example.com:80"},
		{"http", "[2001:db8::1]:80", "[2001:db8::1]"},
		{"https", "[2001:db8::1]:8443", "[2001:db8::1]:8443"},
		{"http", "10.0.0.7:80", "10.0.0.7"},
	} {
		if got := withoutDefaultPort(c.scheme, c.in); got != c.want {
			t.Errorf("%s %s: got %q, want %q", c.scheme, c.in, got, c.want)
		}
	}
	// As ZAP sends it: the port is in the request line, and Go takes Host from there.
	in := httptest.NewRequest("GET", "http://wordpress.example:80/wp-login.php", nil)
	if in.Host != "wordpress.example:80" {
		t.Fatalf("test setup: inbound Host is %q", in.Host)
	}
	out := in.Clone(in.Context())
	out.Header.Set("Accept-Encoding", "br")
	out.Header.Set("Sec-WebSocket-Extensions", "permessage-deflate")
	rewriteOutbound(&httputil.ProxyRequest{In: in, Out: out})
	if out.Host != "wordpress.example" {
		t.Errorf("outbound Host is %q, want it without the default port", out.Host)
	}
	if out.URL.Host != "wordpress.example:80" {
		t.Errorf("the address to connect to changed: %q", out.URL.Host)
	}
	if out.Header.Get("Accept-Encoding") != "" {
		t.Error("Accept-Encoding was kept")
	}
	if out.Header.Get("Sec-WebSocket-Extensions") != "" {
		t.Error("Sec-WebSocket-Extensions was kept")
	}
}

func TestGuardVerifiesOrigins(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "origin ok")
	}))
	defer origin.Close()
	u, _ := url.Parse(origin.URL)
	port := u.Port()

	t.Run("untrusted CA is blocked", func(t *testing.T) {
		g := startGuard(t, &Config{})
		code, body := get(t, zapLike(t, g), origin.URL)
		if code != http.StatusBadGateway || !strings.Contains(body, "certificate verification failed") {
			t.Fatalf("got %d %q", code, body)
		}
	})
	t.Run("ZAP_TLS_CA_FILE makes it trusted", func(t *testing.T) {
		g := startGuard(t, &Config{TLSCAFile: caFile(t, origin)})
		if code, body := get(t, zapLike(t, g), origin.URL); code != 200 || body != "origin ok" {
			t.Fatalf("got %d %q", code, body)
		}
	})
	t.Run("wrong hostname is blocked even with the CA trusted", func(t *testing.T) {
		g := startGuard(t, &Config{TLSCAFile: caFile(t, origin)})
		code, body := get(t, zapLike(t, g), "https://localhost:"+port+"/")
		if code != http.StatusBadGateway || !strings.Contains(body, "certificate") {
			t.Fatalf("got %d %q", code, body)
		}
	})
	t.Run("ZAP_TLS_SKIP_VERIFY host is allowed", func(t *testing.T) {
		re, err := SkipVerifyRegex("127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		g := startGuard(t, &Config{SkipVerify: []string{re}})
		if code, body := get(t, zapLike(t, g), origin.URL); code != 200 || body != "origin ok" {
			t.Fatalf("got %d %q", code, body)
		}
	})
}

func TestGuardCapsAndDecodes(t *testing.T) {
	var bomb bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&bomb, gzip.BestCompression)
	_, _ = zw.Write(make([]byte, 64<<20)) // 64 MiB of zeros, about 64 KiB compressed
	zw.Close()
	var small bytes.Buffer
	zw, _ = gzip.NewWriterLevel(&small, gzip.BestCompression)
	fmt.Fprint(zw, "hello, compressed")
	zw.Close()

	var seen http.Header
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/headers":
			seen = r.Header.Clone()
			fmt.Fprint(w, "ok")
		case "/big":
			w.Header().Set("Content-Length", fmt.Sprint(3<<20))
			_, _ = w.Write(make([]byte, 3<<20))
		case "/chunked":
			for i := 0; i < 3; i++ {
				_, _ = w.Write(make([]byte, 1<<20))
				w.(http.Flusher).Flush()
			}
		case "/bomb":
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(bomb.Bytes())
		case "/gzip":
			if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
				t.Errorf("guard did not ask for gzip: %q", r.Header.Get("Accept-Encoding"))
			}
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(small.Bytes())
		case "/br":
			w.Header().Set("Content-Encoding", "br")
			fmt.Fprint(w, "not really brotli")
		}
	}))
	defer origin.Close()
	g := startGuard(t, &Config{MaxResponseMB: 1})
	cl := zapLike(t, g)

	if code, body := get(t, cl, origin.URL+"/big"); code != http.StatusBadGateway || !strings.Contains(body, "over the 1 MiB limit") {
		t.Errorf("big: got %d %.80q", code, body)
	}
	for _, path := range []string{"/chunked", "/bomb"} {
		code, body := get(t, cl, origin.URL+path)
		if code == 200 && !strings.HasPrefix(body, "read error") || len(body) > 1<<20 {
			t.Errorf("%s: response was not cut off (HTTP %d, %d bytes)", path, code, len(body))
		}
	}
	if code, body := get(t, cl, origin.URL+"/gzip"); code != 200 || body != "hello, compressed" {
		t.Errorf("gzip: got %d %q", code, body)
	}
	if code, body := get(t, cl, origin.URL+"/br"); code != http.StatusBadGateway || !strings.Contains(body, `"br"`) {
		t.Errorf("br: got %d %q", code, body)
	}

	req, _ := http.NewRequest(http.MethodGet, origin.URL+"/headers", nil)
	req.Header.Set("Proxy-Connection", "Keep-Alive")
	req.Header.Set("Accept-Encoding", "br, zstd")
	req.Header.Set("User-Agent", "Mozilla/5.0 test")
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if seen.Get("Proxy-Connection") != "" || seen.Get("X-Forwarded-For") != "" {
		t.Errorf("hop-by-hop or forwarding headers leaked: %v", seen)
	}
	if seen.Get("Accept-Encoding") != "gzip" || seen.Get("User-Agent") != "Mozilla/5.0 test" {
		t.Errorf("unexpected upstream headers: %v", seen)
	}
}

func TestBudgetBoundsConcurrentResponses(t *testing.T) {
	old := budgetWait
	budgetWait = 5 * time.Second
	defer func() { budgetWait = old }()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(900<<10))
		_, _ = w.Write(make([]byte, 900<<10))
	}))
	defer origin.Close()
	g := startGuard(t, &Config{MaxResponseMB: 1, MaxInflightMB: 2})
	cl := zapLike(t, g)
	done := make(chan int, 6)
	for i := 0; i < 6; i++ {
		go func() {
			code, body := get(t, cl, origin.URL)
			if code == 200 {
				done <- len(body)
			} else {
				done <- -1
			}
		}()
	}
	for i := 0; i < 6; i++ {
		if n := <-done; n != 900<<10 {
			t.Errorf("response %d: got %d bytes", i, n)
		}
	}
	g.inflight.mu.Lock()
	used := g.inflight.used
	g.inflight.mu.Unlock()
	if used != 0 {
		t.Errorf("budget not released: %d bytes still held", used)
	}
}

func TestBudgetWaitsAndReleases(t *testing.T) {
	b := newBudget(100)
	first, second := b.register("a", nil), b.register("b", nil)
	if !b.acquire(second, 80) {
		t.Fatal("acquire within the budget")
	}
	got := make(chan bool)
	go func() { got <- b.acquire(first, 50) }()
	select {
	case <-got:
		t.Fatal("a response that holds nothing should wait while the budget is full")
	case <-time.After(100 * time.Millisecond):
	}
	if !b.acquire(second, 40) {
		t.Fatal("the oldest response that holds anything may always continue")
	}
	b.done(second)
	if !<-got {
		t.Fatal("acquire should succeed once the other response is done")
	}
	b.release(first, 20)
	if b.used != 30 {
		t.Fatalf("after releasing 20 of 50: used %d", b.used)
	}
	b.done(first)
	if b.used != 0 || len(b.active) != 0 {
		t.Fatalf("not released: used %d, active %d", b.used, len(b.active))
	}
}

func TestDefaultInflight(t *testing.T) {
	for limit, want := range map[int64]int{0: 256, 2 << 30: 256, 1 << 30: 128, 256 << 20: 64, 32 << 30: 1024} {
		if got := defaultInflightMB(limit); got != want {
			t.Errorf("limit %d: got %d, want %d", limit, got, want)
		}
	}
}

func TestSkipVerifyRegex(t *testing.T) {
	cases := []struct {
		item  string
		match []string
		miss  []string
	}{
		{"lab.internal", []string{"lab.internal", "pi.lab.internal"}, []string{"evil-lab.internal", "lab.internal.evil"}},
		{"*.example.org", []string{"example.org", "a.example.org"}, []string{"example.org.x"}},
		{"192.168.1.10", []string{"192.168.1.10"}, []string{"192.168.1.100"}},
		{`re:^nas[0-9]\.home$`, []string{"nas1.home"}, []string{"nas10.home"}},
	}
	for _, tc := range cases {
		re, err := SkipVerifyRegex(tc.item)
		if err != nil {
			t.Fatalf("%s: %v", tc.item, err)
		}
		rx := regexp.MustCompile(re)
		for _, h := range tc.match {
			if !rx.MatchString(h) {
				t.Errorf("%s should match %s", tc.item, h)
			}
		}
		for _, h := range tc.miss {
			if rx.MatchString(h) {
				t.Errorf("%s should not match %s", tc.item, h)
			}
		}
	}
	for _, bad := range []string{"re:.*", "bad host!", "re:("} {
		if _, err := SkipVerifyRegex(bad); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

func TestPassThroughURLRegex(t *testing.T) {
	rx := regexp.MustCompile(PassThroughURLRegex("mybank.com"))
	for _, u := range []string{"http://mybank.com/", "http://www.mybank.com:8080/login?x=1", "HTTPS://MyBank.com"} {
		if !rx.MatchString(u) {
			t.Errorf("should exclude %s", u)
		}
	}
	for _, u := range []string{"http://notmybank.com/", "http://mybank.com.evil/", "http://evil/?u=http://mybank.com/"} {
		if rx.MatchString(u) {
			t.Errorf("should not exclude %s", u)
		}
	}
	rx = regexp.MustCompile(PassThroughURLRegex(`re:^login\.example\.org(:443)?$`))
	if !rx.MatchString("http://login.example.org/a") || rx.MatchString("http://xlogin.example.org/") {
		t.Errorf("re: entry converted wrongly: %s", rx)
	}
}

func TestSessionNames(t *testing.T) {
	at := time.Date(2026, 12, 31, 23, 30, 0, 0, time.UTC)
	for rotate, want := range map[string]string{"daily": "passive-2026-12-31", "weekly": "passive-2026-W53", "monthly": "passive-2026-12", "off": "passive"} {
		c := &Config{Session: "passive", Rotate: rotate}
		if got := c.SessionName(at); got != want {
			t.Errorf("%s: got %s, want %s", rotate, got, want)
		}
	}
	if got := (&Config{Session: "", Rotate: "weekly"}).SessionName(at); got != "" {
		t.Errorf("no session should stay empty, got %q", got)
	}
}

func TestPruneSessions(t *testing.T) {
	dir := t.TempDir()
	mk := func(name string, age time.Duration) {
		for _, suffix := range []string{".session", ".session.data", ".session.script"} {
			f := filepath.Join(dir, name+suffix)
			if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			mt := time.Now().Add(-age)
			_ = os.Chtimes(f, mt, mt)
		}
		_ = os.MkdirAll(filepath.Join(dir, name+".session.tmp"), 0o700)
	}
	mk("passive-2026-W45", 5*24*7*time.Hour)
	mk("passive-2026-W46", 4*24*7*time.Hour)
	mk("passive-2026-W47", 3*24*7*time.Hour)
	mk("passive-2026-W48", 2*24*7*time.Hour)
	mk("passive-2026-W49", time.Hour)
	mk("passive", 10*24*7*time.Hour)       // unrotated: never touched
	mk("other-2026-W40", 9*24*7*time.Hour) // other base: never touched

	removed, err := PruneSessions(dir, "passive", "passive-2026-W49", 3)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(removed, ",") != "passive-2026-W46,passive-2026-W45" {
		t.Fatalf("removed %v", removed)
	}
	for _, keep := range []string{"passive-2026-W49", "passive-2026-W48", "passive-2026-W47", "passive", "other-2026-W40"} {
		if _, err := os.Stat(filepath.Join(dir, keep+".session")); err != nil {
			t.Errorf("%s should be kept", keep)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "passive-2026-W45*")); len(left) != 0 {
		t.Errorf("leftovers: %v", left)
	}
}

func TestGuardRecordsOrigins(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") }))
	defer origin.Close()
	share := t.TempDir()
	g := startGuard(t, &Config{TLSCAFile: caFile(t, origin), ShareDir: share})
	cl := zapLike(t, g)
	u, _ := url.Parse(origin.URL)
	if code, _ := get(t, cl, origin.URL); code != 200 {
		t.Fatalf("trusted origin: HTTP %d", code)
	}
	get(t, cl, origin.URL) // a repeat within six hours is not logged again
	get(t, cl, "https://localhost:"+u.Port()+"/")
	g.Close()
	data, err := os.ReadFile(filepath.Join(share, "origins.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("want 2 records, got %d:\n%s", len(lines), data)
	}
	var ok, bad OriginRecord
	if err := json.Unmarshal([]byte(lines[0]), &ok); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &bad); err != nil {
		t.Fatal(err)
	}
	if !ok.Verified || ok.IP != "127.0.0.1" || ok.TLSVersion == "" || len(ok.Chain) == 0 || ok.Chain[0].KeyBits == 0 {
		t.Errorf("verified record incomplete: %+v", ok)
	}
	if bad.Host != "localhost" || !strings.Contains(bad.Error, "certificate") || bad.Verified {
		t.Errorf("failed record wrong: %+v", bad)
	}
}
