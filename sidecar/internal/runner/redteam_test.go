package runner

// Regression tests for the December 2026 adversarial review. Each one failed
// before its fix.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/benheise/geophone/sidecar/internal/detect"
)

func testMsg(id int, rawurl, mime, body string) *detect.Message {
	u, err := url.Parse(rawurl)
	if err != nil {
		panic(err)
	}
	return &detect.Message{ID: id, Method: "GET", URL: u, ReqHeader: http.Header{}, Status: 200,
		RespHeader: http.Header{"Content-Type": {mime}}, MIME: mime, RespBody: []byte(body)}
}

// A token in the request URL is in the URL of every finding about that
// message, whichever detector made it. None may be stored with it.
func TestSecretInURLIsNotStored(t *testing.T) {
	raw, err := os.ReadFile("../detect/testdata/secrets.toml")
	if err != nil {
		t.Fatal(err)
	}
	rules, err := detect.ParseSecretRules(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	secret := "tok_R3v1ewOnlyNotARealT0ken9"
	dir := t.TempDir()
	s := NewSink(dir, "Sidecar: ", 60, nil)
	if err := s.SetSession("x"); err != nil {
		t.Fatal(err)
	}
	// params runs before secrets here, as tech does in the real set.
	set := &Set{Message: []detect.Detector{detect.ParamsDetector{}, &detect.SecretsDetector{Rules: rules, HMACKey: bytes.Repeat([]byte{1}, 32)}}}
	m := testMsg(7, "https://app.example/cb?redirect=https://x.example/&token="+secret, "text/html", "<html>hi</html>")
	var names []string
	set.Inspect(context.Background(), m, func(f detect.Finding) { names = append(names, f.Name); s.Emit(f) })
	s.Close()
	b, _ := os.ReadFile(filepath.Join(dir, "findings.jsonl"))
	if len(names) < 2 || !strings.Contains(strings.Join(names, "|"), "Secret Exposed") {
		t.Fatalf("expected a secrets finding and another detector's: %v", names)
	}
	if bytes.Contains(b, []byte(secret)) {
		t.Errorf("findings.jsonl holds the secret:\n%s", b)
	}
	if !bytes.Contains(b, []byte("token=[redacted]")) {
		t.Errorf("the URL should keep its shape:\n%s", b)
	}
}

// 3,000 small responses from one site made 69,000 findings. A detector now
// records a limited number per site and session, and says when it stops.
func TestFindingsPerHostAreCapped(t *testing.T) {
	dir := t.TempDir()
	s := NewSink(dir, "", 120, nil)
	s.perHostMax = 50
	if err := s.SetSession("x"); err != nil {
		t.Fatal(err)
	}
	var page strings.Builder
	for i := 0; i < 20; i++ {
		fmt.Fprintf(&page, "https://b%%d-%d.s3.amazonaws.com/ ", i)
	}
	detectors := []detect.Detector{detect.ReferencesDetector{}, detect.ExposureDetector{}, detect.ParamsDetector{}}
	for i := 0; i < 500; i++ {
		m := testMsg(i+1, fmt.Sprintf("https://evil.example/p%d.bak?url=1&redirect=2", i), "text/plain", strings.ReplaceAll(page.String(), "%d", fmt.Sprint(i)))
		for _, d := range detectors {
			d.Inspect(context.Background(), m, s.Emit)
		}
	}
	// Another site is not affected.
	detect.ReferencesDetector{}.Inspect(context.Background(), testMsg(9000, "https://other.example/", "text/plain", "https://mybucket.s3.amazonaws.com/x"), s.Emit)
	s.mu.Lock()
	seen, capped := len(s.seen), s.capped
	s.mu.Unlock()
	s.Close()
	b, _ := os.ReadFile(filepath.Join(dir, "findings.jsonl"))
	if max := len(detectors)*(s.perHostMax+1) + 1; seen > max {
		t.Errorf("%d findings recorded, want at most %d", seen, max)
	}
	if capped == 0 || bytes.Count(b, []byte(`"Finding Limit Reached"`)) == 0 {
		t.Errorf("capped %d, no limit finding in findings.jsonl", capped)
	}
	if _, _, dropped, _ := s.Stats(); dropped != capped {
		t.Errorf("Stats reports %d dropped, want %d", dropped, capped)
	}
	if !bytes.Contains(b, []byte("https://other.example:443")) {
		t.Error("the other site's finding is missing")
	}

	// The session limit.
	s2 := NewSink(t.TempDir(), "", 120, nil)
	s2.seenMax = 10
	_ = s2.SetSession("y")
	for i := 0; i < 30; i++ {
		s2.Emit(detect.Finding{Detector: "refs", Name: "N", Host: fmt.Sprintf("https://h%d.example:443", i), Key: "k"})
	}
	if len(s2.seen) != 10 || s2.capped != 20 {
		t.Errorf("session limit: %d recorded, %d capped", len(s2.seen), s2.capped)
	}
	// A new session starts the counts again.
	_ = s2.SetSession("z")
	s2.Emit(detect.Finding{Detector: "refs", Name: "N", Host: "https://h1.example:443", Key: "k"})
	if len(s2.seen) != 1 {
		t.Errorf("after rotation: %d recorded", len(s2.seen))
	}
	s2.Close()
}

// Text a page chose must not carry control characters into findings.jsonl,
// whatever path the finding took to the sink.
func TestSinkCleansControlCharacters(t *testing.T) {
	dir := t.TempDir()
	s := NewSink(dir, "", 60, nil)
	_ = s.SetSession("x")
	s.Emit(detect.Finding{Detector: "tls", Name: "Certificate", Host: "https://a.example:443", Key: "k",
		Evidence: "CN=evil\x1b[2J\x1b[1;31mroot CA expired", OtherInfo: "line one\nline two"})
	s.Close()
	b, _ := os.ReadFile(filepath.Join(dir, "findings.jsonl"))
	var rec Record
	if err := json.Unmarshal(bytes.TrimSpace(b), &rec); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsRune(rec.Evidence, 0x1b) || !strings.Contains(rec.Evidence, "evil"+string(rune(92))+"u001b[2J") || rec.OtherInfo != "line one\nline two" {
		t.Errorf("evidence %q, other info %q", rec.Evidence, rec.OtherInfo)
	}
}

// A site gets a limited number of component versions looked up.
func TestEnrichGate(t *testing.T) {
	g := newEnrichGate()
	admitted, overs := 0, 0
	for i := 0; i < 300; i++ {
		ok, over := g.admit("https://evil.example:443", fmt.Sprintf("lodash:9.0.%d", i))
		if ok {
			admitted++
		}
		if over {
			overs++
		}
	}
	if admitted != enrichPerHost || overs != 1 {
		t.Errorf("admitted %d (want %d), logged %d times (want 1)", admitted, enrichPerHost, overs)
	}
	if ok, _ := g.admit("https://other.example:443", "lodash:4.17.21"); !ok {
		t.Error("another site was refused")
	}
	if ok, _ := g.admit("https://other.example:443", "lodash:4.17.21"); ok {
		t.Error("the same version was admitted twice")
	}
	g.retry("https://other.example:443", "lodash:4.17.21", time.Hour)
	if ok, _ := g.admit("https://other.example:443", "lodash:4.17.21"); ok {
		t.Error("a failed lookup was admitted again at once")
	}
	g.retry("https://other.example:443", "lodash:4.17.21", 0)
	if ok, _ := g.admit("https://other.example:443", "lodash:4.17.21"); !ok {
		t.Error("a failed lookup was not admitted again")
	}
}
