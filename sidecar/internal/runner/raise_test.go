package runner

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/benheise/geophone/sidecar/internal/detect"
)

// Findings that wait to be raised when the sidecar stops are raised when it
// starts again, and none twice.
func TestQueuedAlertsSurviveARestart(t *testing.T) {
	z := newFakeZAP(t)
	z.message(1, "https://a.example/", "text/html", "x")
	data := t.TempDir()
	c := testConfig(z, data)
	c.AlertsPerMin = 1 // the first is raised at once, the next after a minute
	hold := make(chan struct{})
	z.do(func() { z.hold = hold })
	stop := start(t, c, &Set{Message: []detect.Detector{newStub(5)}})
	eventually(t, "the first alert", func() bool { return len(z.raised()) == 1 && len(records(t, data)) == 5 })
	time.AfterFunc(100*time.Millisecond, func() { close(hold) }) // ZAP answers when the sidecar is stopping
	stop()
	c.AlertsPerMin = 60000
	start(t, c, &Set{Message: []detect.Detector{newStub(5)}})
	eventually(t, "the others", func() bool { return len(z.raised()) >= 5 })
	z.polls(t, 5)
	names := map[string]bool{}
	for _, a := range z.raised() {
		names[a.name] = true
	}
	if len(names) != 5 || len(z.raised()) != 5 {
		t.Errorf("raised %+v", z.raised())
	}
}

// Alerts wait while ZAP is away. One that ZAP refuses, or whose message is
// gone, doesn't hold up the others.
func TestAlertsZAPDoesNotTake(t *testing.T) {
	logged := captureLog(t)
	setTo(t, &raiseRetry, time.Millisecond)
	z := newFakeZAP(t)
	z.message(1, "https://a.example/", "text/html", "x")
	data := t.TempDir()
	s := NewSink(data, "", 60000, New(testConfig(z, data), &Set{}).api)
	if err := s.SetSession("/s/w52"); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	z.do(func() { z.away = true; z.refuse["refused"] = 400 })
	for i, name := range []string{"refused", "of a deleted message", "good"} {
		f := detect.Finding{Detector: "d", Host: "https://a.example:443", Name: name, MessageID: 1, Risk: detect.High}
		if i == 1 {
			f.MessageID = 77
		}
		s.Emit(f)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { s.RaiseLoop(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	eventually(t, "tries without an answer", func() (enough bool) {
		z.do(func() { enough = z.missed >= 40 })
		return enough
	})
	if _, raised, _, queued := s.Stats(); raised != 0 || queued != 3 {
		t.Errorf("while ZAP was away: %d raised, %d queued", raised, queued)
	}
	z.do(func() { z.away = false })
	eventually(t, "the queue to empty", func() bool { _, _, _, queued := s.Stats(); return queued == 0 })
	if got := z.raised(); len(got) != 1 || got[0].name != "good" {
		t.Errorf("raised %+v", got)
	}
	if n := z.requests("alert:refused"); n != 3 {
		t.Errorf("the refused alert was tried %d times", n)
	}
	if !strings.Contains(logged.String(), `raising "refused" on message 1`) || !strings.Contains(logged.String(), "given up") {
		t.Errorf("log:\n%s", logged)
	}
}

// The limits hold for a session, however often the sidecar restarts in it.
func TestLimitsSurviveARestart(t *testing.T) {
	dir := t.TempDir()
	emit := func(host string, from, n int) (recorded, dropped int) {
		s := NewSink(dir, "", 60, nil)
		s.setLimits(10)
		s.perDomainMax = 25
		if err := s.SetSession("x"); err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		for i := range n {
			s.Emit(detect.Finding{Detector: "refs", Host: host, Name: "N", Key: fmt.Sprint(from + i)})
		}
		recorded, _, dropped, _ = s.Stats()
		return recorded, dropped
	}
	if n, _ := emit("https://a.shop.example:443", 0, 8); n != 8 {
		t.Errorf("first run: %d recorded", n)
	}
	// Two more, and the finding that says so.
	if n, left := emit("https://a.shop.example:443", 8, 20); n != 3 || left != 17 {
		t.Errorf("after a restart: %d recorded, %d left out", n, left)
	}
	if n, _ := emit("https://a.shop.example:443", 28, 5); n != 0 {
		t.Errorf("over the limit: %d recorded", n)
	}
	// Other names of the same domain share the domain's limit.
	if n, _ := emit("https://b.shop.example:443", 0, 9); n != 9 {
		t.Errorf("second host: %d recorded", n)
	}
	if n, _ := emit("https://c.shop.example:443", 0, 9); n != 6 { // 11 + 9 + 5 is the limit
		t.Errorf("third host: %d recorded", n)
	}
	if n, _ := emit("https://other.example:443", 0, 9); n != 9 {
		t.Errorf("another domain: %d recorded", n)
	}
	b := findings(dir)
	if strings.Count(b, `"Finding Limit Reached"`) != 2 || strings.Count(b, "\n") != 8+3+9+6+9 {
		t.Errorf("findings.jsonl:\n%s", b)
	}
}

// An address has no domain; each is a site of its own.
func TestDomainOf(t *testing.T) {
	for host, want := range map[string]string{
		"https://a.b.shop.example:443": "shop.example",
		"https://a.shop.co.uk:443":     "shop.co.uk",
		"http://192.168.1.3:8080":      "192.168.1.3",
		"http://[2001:db8::1]:80":      "2001:db8::1",
		"http://nas:80":                "nas",
		"":                             "",
	} {
		if got := domainOf(host); got != want {
			t.Errorf("%s: %q, want %q", host, got, want)
		}
	}
}

// A data directory that can't be written costs the record, not the alerts,
// and is logged once.
func TestUnwritableDataDirectory(t *testing.T) {
	logged := captureLog(t)
	z := newFakeZAP(t)
	for i := 1; i <= 20; i++ {
		z.message(i, fmt.Sprintf("https://%d.example/", i), "text/html", "x")
	}
	data := filepath.Join(t.TempDir(), "gone")
	c := testConfig(z, data)
	stop := start(t, c, &Set{Message: []detect.Detector{newStub(1)}})
	eventually(t, "the alerts", func() bool { return len(z.raised()) == 20 })
	z.polls(t, 5)
	stop()
	for _, text := range []string{"what was found in this session can't be kept", "so findings are raised in ZAP but not all are kept", "the position in ZAP's history can't be saved"} {
		if n := strings.Count(logged.String(), text); n != 1 {
			t.Errorf("%q logged %d times:\n%s", text, n, logged)
		}
	}
	if _, err := os.Stat(data); !os.IsNotExist(err) {
		t.Errorf("%v", err)
	}
}

// A finding made for one session is not recorded in another.
func TestLateFindingsOfAnotherSession(t *testing.T) {
	dir := t.TempDir()
	s := NewSink(dir, "", 60, nil)
	defer s.Close()
	for _, session := range []string{"a", "b"} {
		if err := s.SetSession(session); err != nil {
			t.Fatal(err)
		}
	}
	s.EmitIn("a", detect.Finding{Detector: "enrich", Host: "h", Name: "late"})
	s.EmitIn("b", detect.Finding{Detector: "enrich", Host: "h", Name: "in time"})
	if b := findings(dir); strings.Contains(b, "late") || !strings.Contains(b, "in time") {
		t.Errorf("findings.jsonl:\n%s", b)
	}
}
