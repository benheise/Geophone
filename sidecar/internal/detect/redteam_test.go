package detect

// Regression tests for the December 2026 adversarial review. Each one failed
// before its fix.

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

// jsShape repeats a unit until the script is about n bytes.
func jsShape(prefix, unit, suffix string, n int) []byte {
	return []byte(prefix + strings.Repeat(unit, (n-len(prefix)-len(suffix))/len(unit)) + suffix)
}

// The syntax tree of a hostile script took up to 200 times the script's
// size: a 4 MiB object literal took 880 MiB and killed the sidecar at its
// 384 MiB limit, on every restart. Scripts over ParseMax are not parsed.
func TestJSEndpointsMemoryBounded(t *testing.T) {
	shapes := map[string][]byte{
		"obj-props": jsShape("x={", "a,", "a}", 4<<20),
		"elisions":  jsShape("x=[", ",", "]", 4<<20),
		"blocks":    jsShape("", "{}", "", 4<<20),
		"arrows":    jsShape("x=", "a=>", "a", 4<<20),
	}
	for name, src := range shapes {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		ExtractEndpoints(src)
		runtime.ReadMemStats(&after)
		if got := (after.TotalAlloc - before.TotalAlloc) >> 20; got > 32 {
			t.Errorf("%s: a %d MiB script made ExtractEndpoints allocate %d MiB", name, len(src)>>20, got)
		}
	}
	// At the size that is still parsed, the worst shape stays small.
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	ExtractEndpoints(jsShape("x={", "a,", "a}", ParseMax))
	runtime.ReadMemStats(&after)
	if got := (after.TotalAlloc - before.TotalAlloc) >> 20; got > 96 {
		t.Errorf("a script of ParseMax (%d KiB) made the parser allocate %d MiB", ParseMax>>10, got)
	}
}

func TestJSEndpointsLargeScript(t *testing.T) {
	small := `fetch("/api/v1/users");var u="/api/v2/items/"+id;var w=` + "`/api/v3/orders/${n}/lines`" + `;ws("https://rt.example/socket/connect");`
	got := ExtractEndpoints([]byte(small))
	for _, want := range []string{"/api/v1/users", "/api/v2/items/{var}", "/api/v3/orders/{var}/lines", "https://rt.example/socket/connect"} {
		if !contains(got, want) {
			t.Errorf("parsed script: %q missing from %v", want, got)
		}
	}
	// The same script padded past ParseMax: quoted paths and URLs are still
	// found; concatenations and templates are not joined.
	large := small + strings.Repeat("var pad=1;", ParseMax/10+1)
	got = ExtractEndpoints([]byte(large))
	for _, want := range []string{"/api/v1/users", "/api/v2/items/", "https://rt.example/socket/connect"} {
		if !contains(got, want) {
			t.Errorf("large script: %q missing from %v", want, got)
		}
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func fixtureRules(t *testing.T) *SecretRules {
	t.Helper()
	raw, err := os.ReadFile("testdata/secrets.toml")
	if err != nil {
		t.Fatal(err)
	}
	sr, err := ParseSecretRules(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	return sr
}

// Past the time budget the scan stops and says so; within it nothing changes.
func TestSecretsScanBudget(t *testing.T) {
	sr := fixtureRules(t)
	tok := "tok_" + randAlnum(t, 24)
	body := `var a="` + tok + `";`
	if hits, skipped := sr.ScanWithin(time.Minute, "/a.js", body); len(hits) == 0 || skipped != 0 {
		t.Errorf("within the budget: %d hits, %d rules skipped", len(hits), skipped)
	}
	if _, skipped := sr.ScanWithin(-time.Second, "/a.js", body); skipped == 0 {
		t.Error("with no time left, no rule was skipped")
	}
	old := ScanBudget
	ScanBudget = -time.Second
	defer func() { ScanBudget = old }()
	u, _ := url.Parse("https://app.test/a.js")
	m := &Message{ID: 1, URL: u, Status: 200, MIME: "application/javascript", ReqHeader: http.Header{}, RespHeader: http.Header{}, RespBody: []byte(body)}
	var names []string
	(&SecretsDetector{Rules: sr, HMACKey: []byte("k")}).Inspect(context.Background(), m, func(f Finding) { names = append(names, f.Name) })
	if !contains(names, "Secrets Scan Incomplete") {
		t.Errorf("no finding says the scan was cut short: %v", names)
	}
}

// With gitleaks' own rules (SIDECAR_TESTDATA): a 1 MiB page built to be slow
// held the detector for 36 seconds when each rule read all of it. Now it is
// read to its end within the budget, or the scan stops near that.
func TestSecretsScanSlowPage(t *testing.T) {
	rules, err := LoadSecretRules(realData(t, "gitleaks.toml"))
	if err != nil {
		t.Fatal(err)
	}
	var kw strings.Builder
	for i := range rules.rules {
		for _, k := range rules.rules[i].Keywords {
			kw.WriteString(k + " ")
		}
	}
	body := kw.String() + strings.Repeat(`api_key = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" token: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb secret=`, (1<<20)/100)
	if len(body) > 1<<20 {
		body = body[:1<<20]
	}
	u, _ := url.Parse("https://evil.example/page")
	m := &Message{ID: 1, URL: u, Status: 200, MIME: "text/html", ReqHeader: http.Header{}, RespHeader: http.Header{}, RespBody: []byte(body)}
	old := ScanBudget
	defer func() { ScanBudget = old }()
	for _, budget := range []time.Duration{old, 20 * time.Millisecond} {
		ScanBudget = budget
		t0 := time.Now()
		incomplete := false
		(&SecretsDetector{Rules: rules, HMACKey: make([]byte, 32)}).Inspect(context.Background(), m, func(f Finding) {
			incomplete = incomplete || f.Name == "Secrets Scan Incomplete"
		})
		d := time.Since(t0)
		t.Logf("%s of %s, incomplete %v", d.Round(time.Millisecond), budget, incomplete)
		// One rule can take a while on 1 MiB (longer under the race detector).
		if d > budget+6*time.Second {
			t.Errorf("a 1 MiB page built to be slow took %s with a budget of %s", d.Round(time.Millisecond), budget)
		}
		if budget < old && !incomplete {
			t.Errorf("a scan that ran out of time after %s doesn't say so", budget)
		}
	}
}

func TestScrub(t *testing.T) {
	secret := "tok_" + randAlnum(t, 24)
	spaced := "p@ss word/" + randAlnum(t, 8)
	f := Finding{
		URL:         "https://deploy:hunter2@app.test/cb?token=" + secret + "&next=" + url.QueryEscape(spaced),
		Param:       "token",
		Evidence:    "token=" + secret + " \x1b[2Jcleared",
		Description: "saw " + spaced + "\r\nforged: line",
		OtherInfo:   "ok\n\tindented",
		Name:        "Name\x07",
	}
	f.Scrub(newMask([]string{secret, spaced, "abc"}))
	all := f.URL + f.Param + f.Evidence + f.Description + f.OtherInfo + f.Name
	for _, leak := range []string{secret, spaced, url.QueryEscape(spaced), "hunter2", "deploy:", "\x1b", "\r", "\x07"} {
		if strings.Contains(all, leak) {
			t.Errorf("%q is still in the finding: %+v", leak, f)
		}
	}
	if f.URL != "https://app.test/cb?token=[redacted]&next=[redacted]" {
		t.Errorf("URL: %s", f.URL)
	}
	if f.OtherInfo != "ok\n\tindented" {
		t.Errorf("newline and tab must stay: %q", f.OtherInfo)
	}
}

// A password in a URL on the page must not become evidence.
func TestRefsEvidenceHasNoPassword(t *testing.T) {
	m := msg(t, "https://app.test/", "text/html", nil, `<a href="ftp://deploy:hunter2-s3cret@files.corp.internal/x">`)
	n := 0
	ReferencesDetector{}.Inspect(context.Background(), m, func(f Finding) {
		n++
		if strings.Contains(f.Evidence+f.Description+f.OtherInfo, "hunter2") || !strings.Contains(f.Evidence, "files.corp.internal") {
			t.Errorf("evidence %q", f.Evidence)
		}
	})
	if n != 1 {
		t.Errorf("%d findings, want 1", n)
	}
}
