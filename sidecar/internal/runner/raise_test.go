package runner

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/benheise/geophone/sidecar/internal/detect"
	"github.com/benheise/geophone/sidecar/internal/zapapi"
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
		f := detect.Finding{Detector: "d", Host: "https://a.example:443", Name: name, MessageID: 1, MessageTime: z.clock, Risk: detect.High}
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

// What a page sends to another site counts for the page's site: it can't use
// up what is recorded for the other one, nor hide what other pages send there.
// To which host of that site it goes makes no difference.
func TestLimitsOfAPage(t *testing.T) {
	dir := t.TempDir()
	s := NewSink(dir, "", 60, nil)
	s.setLimits(10)
	if err := s.SetSession("x"); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	emit := func(detector, source, host, key string) (recorded bool) {
		before, _, _, _ := s.Stats()
		f := detect.Finding{Detector: detector, Source: source, Host: "https://" + host + ":443", Name: "N", Key: key}
		seen := s.Seen(f)
		s.Emit(f)
		after, _, _, _ := s.Stats()
		if seen && after > before {
			t.Errorf("%+v is recorded, but was seen", f)
		}
		return after > before
	}
	for i := range 300 {
		emit("leaks", "hostile.example", fmt.Sprintf("t%d.tracker.example", i), fmt.Sprint(i))
	}
	if n, _, _, _ := s.Stats(); n != 11 {
		t.Errorf("%d findings of the hostile page are recorded", n)
	}
	if !emit("leaks", "shop.test", "t1.tracker.example", "a") || !emit("leaks", "tracker.example", "t1.tracker.example", "b") || !emit("refs", "", "t1.tracker.example", "c") {
		t.Error("a finding of another page, or about the tracker itself, is left out")
	}
	if emit("leaks", "shop.test", "t2.tracker.example", "a") {
		t.Error("the same for another host of the tracker is recorded again")
	}
	if !emit("leaks", "shop.test", "other.example", "a") {
		t.Error("the same for another tracker is left out")
	}
	// It counts towards the limit for the page's site and its subdomains, with
	// what is found about that itself.
	s.perDomainMax = 15 // 11 are recorded
	n := 0
	for i := range 10 {
		if emit("refs", "", "www.hostile.example", fmt.Sprint(i)) {
			n++
		}
	}
	if b := findings(dir); n != 5 || strings.Count(b, `"Finding Limit Reached"`) != 2 {
		t.Errorf("%d more of the hostile site are recorded", n)
	}
}

// A site can have a part of the names of its hosts taken for a secret. What is
// recorded about them is still counted by whose they are.
func TestLimitsOfHiddenHosts(t *testing.T) {
	logged := captureLog(t)
	dir := t.TempDir()
	s := NewSink(dir, "", 60, nil)
	s.setLimits(10)
	s.perDomainMax = 25
	if err := s.SetSession("x"); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const secret = "cdn7.evil-site.example"
	emit := func(host, page string, n int) (recorded int) {
		before, _, _, _ := s.Stats()
		for i := range n {
			m := testMsg(1, fmt.Sprintf(host, i), "text/html", "")
			m.Hide(secret)
			f := detect.Base("refs", m, "k")
			f.Name = "N"
			if page != "" {
				f.Source, f.Key = page, fmt.Sprint(i)
			}
			for range 2 {
				f.Scrub(m.Mask())
				s.Emit(f)
				if !s.Seen(f) && i < 5 {
					t.Errorf("%+v isn't known", f)
				}
			}
		}
		after, _, _, _ := s.Stats()
		return after - before
	}
	if n := emit("https://h%d."+secret+"/", "", 100); n != 26 {
		t.Errorf("%d findings of one domain are recorded", n)
	}
	if n := emit("https://h%d.shop.test/", "", 5); n != 5 {
		t.Errorf("%d findings of another domain are recorded", n)
	}
	if n := emit("https://t.shop.test/%d", "unknown pages that send to "+secret, 100); n != 11 {
		t.Errorf("%d findings of a page are recorded", n)
	}
	b := findings(dir)
	if strings.Count(b, `"Finding Limit Reached"`) != 2 || strings.Contains(b+logged.String(), secret) || !strings.Contains(logged.String(), "https://h25.[redacted]:443 reached 25 findings") {
		t.Errorf("findings.jsonl:\n%s\nlog:\n%s", b, logged)
	}
	for {
		_, _, a, ok := s.next()
		if !ok {
			break
		}
		if strings.Contains(fmt.Sprintf("%+v", a.Alert), secret) {
			t.Errorf("alert %+v", a.Alert)
		}
		s.queue.done(a.Key)
	}
}

// Any page can make requests to a site without saying who it is, and with
// addresses of its choice. That leaves room for what the site's own pages do.
func TestLeaksAreCountedByPage(t *testing.T) {
	rules, err := detect.ParseSecretRules("[[rules]]\nid = \"a\"\nregex = '''\\ba{40}\\b'''\n")
	if err != nil {
		t.Fatal(err)
	}
	set := &Set{Message: []detect.Detector{detect.NewLeaksDetector(rules, []byte("k"))}}
	dir := t.TempDir()
	s := NewSink(dir, "", 60, nil)
	s.setLimits(20)
	if err := s.SetSession("x"); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	recorded := func(address, body string, headers map[string]string) int {
		before, _, _, _ := s.Stats()
		m := testMsg(1, address, "", "")
		m.ReqBody = []byte(body)
		for name, value := range headers {
			m.ReqHeader.Set(name, value)
		}
		set.Inspect(context.Background(), m, s.Emit)
		after, _, _, _ := s.Stats()
		return after - before
	}
	n := 0
	for i := range 10 {
		q := url.Values{}
		for j := range 5 {
			q.Add("u", fmt.Sprintf("https://x.example/?a%d_token=1a2b3c4d5e6f7a8b9c%02d", 10*i+j, j))
		}
		n += recorded("https://shop.test/?"+q.Encode(), "", map[string]string{"Sec-Fetch-Site": "cross-site"})
	}
	if n != 21 {
		t.Errorf("%d findings of unknown pages are recorded", n)
	}
	const password = `{"password":"hunter22"}`
	for _, page := range []string{"shop.test", "news.example"} {
		if n := recorded("https://t.tracker.example/c", password, map[string]string{"Origin": "https://" + page}); n != 1 {
			t.Errorf("%d findings about %s are recorded", n, page)
		}
	}
	if n := recorded("https://t.tracker.example/c", password, map[string]string{"Sec-Fetch-Site": "cross-site"}); n != 1 {
		t.Errorf("%d findings of an unknown page are recorded about another site", n)
	}
}

// An address has no domain; each is a site of its own.
func TestDomainOf(t *testing.T) {
	for host, want := range map[string]string{
		"https://a.b.shop.example:443":          "shop.example",
		"https://a.shop.co.uk:443":              "shop.co.uk",
		"http://192.168.1.3:8080":               "192.168.1.3",
		"http://[2001:db8::1]:80":               "2001:db8::1",
		"http://nas:80":                         "nas",
		"https://a.[redacted].shop.example:443": "shop.example",
		"":                                      "",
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
	var eras []int
	for _, enter := range []func() error{
		func() error { return s.SetSession("a") },
		func() error { return s.SetSession("b") },
		s.Forget, // a new history under the same name
	} {
		if err := enter(); err != nil {
			t.Fatal(err)
		}
		eras = append(eras, s.Era())
	}
	for _, era := range eras {
		s.EmitIn(era, detect.Finding{Detector: "enrich", Host: "h", Name: fmt.Sprintf("from %d", era)})
	}
	if b := findings(dir); strings.Count(b, "\n") != 1 || !strings.Contains(b, fmt.Sprintf("from %d", eras[2])) {
		t.Errorf("findings.jsonl:\n%s", b)
	}
}

// An alert lands on the message it is about or nowhere.
func TestAlertsLandOnTheirMessage(t *testing.T) {
	setTo(t, &raiseRetry, time.Millisecond)
	z := newFakeZAP(t)
	z.message(1, "https://a.example/", "text/html", "x")
	s := NewSink("", "", 60, New(testConfig(z, t.TempDir()), &Set{}).api)
	on := func(at time.Time) queued {
		a := queued{Alert: zapapi.NewAlert{MessageID: 1, Name: "N"}}
		if !at.IsZero() {
			a.At = at.UnixMilli()
		}
		return a
	}
	first := z.clock
	raise := func(what string, a queued, want error, lands int) {
		t.Helper()
		before := len(z.raised())
		if err := s.raise(t.Context(), "/s/w52", a); !errors.Is(err, want) || (err == nil) != (want == nil) {
			t.Errorf("%s: %v, want %v", what, err, want)
		}
		if n := len(z.raised()) - before; n != lands {
			t.Errorf("%s: %d alerts", what, n)
		}
	}
	raise("its message", on(first), nil, 1)
	asked := z.requests("har:1")
	raise("the next about it", on(first), nil, 1)
	if n := z.requests("har:1"); n != asked {
		t.Errorf("the same message was read %d times more", n-asked)
	}
	raise("a message whose time isn't known", on(time.Time{}), zapapi.ErrNotExist, 0)
	z.do(func() { z.msgs[1] = strings.Replace(z.msgs[1], `"startedDateTime":"`, `"startedDateTime":"?`, 1) })
	raise("a message whose time ZAP doesn't tell either", on(time.Time{}), nil, 1)

	// ZAP has started anew, under the same name.
	z.newSession("/s/w52")
	z.message(1, "https://b.example/", "text/html", "x")
	s.last.looked = time.Now().Add(-5 * time.Second) // it takes ZAP that long
	raise("a message of the old history", on(first), zapapi.ErrNotExist, 0)
	raise("one of the new history", on(z.clock), nil, 1)

	// It is about to change sessions, and says so only after the first look.
	raiseRetry = 5 * time.Second
	n := z.requests("/JSON/core/view/sessionLocation/")
	changed := make(chan struct{})
	go func() {
		defer close(changed)
		for range 2000 {
			if z.requests("/JSON/core/view/sessionLocation/") > n {
				break
			}
			time.Sleep(time.Millisecond)
		}
		z.do(func() { z.session = "/s/next" })
	}()
	raise("while ZAP changes sessions", on(first), errOtherSession, 0)
	<-changed
	raiseRetry = time.Millisecond
	z.do(func() {
		z.session = "/s/w52"
		z.before = func() { z.session, z.msgs = "/s/next", map[int]string{} }
	})
	raise("while ZAP changes sessions, after the look", on(z.clock), errOtherSession, 0)
	z.newSession("/s/w52")
	z.message(1, "https://b.example/", "text/html", "x")

	second := z.clock
	z.newSession("/s/w51")
	z.message(1, "https://c.example/", "text/html", "x")
	for _, at := range []time.Time{second, {}} { // the first was looked at just now
		raise("in another session", on(at), errOtherSession, 0)
	}
	s.last.looked = time.Time{}
	raise("in another session, later", on(second), errOtherSession, 0)
	z.do(func() { z.away = true })
	if err := s.raise(t.Context(), "/s/w52", on(second)); err == nil || zapapi.Answered(err) {
		t.Errorf("without an answer: %v", err)
	}
}

// An alert that ZAP took just before it started a new history doesn't take
// the same finding there out of the queue.
func TestFinishInAnotherEra(t *testing.T) {
	z := newFakeZAP(t)
	s := NewSink(t.TempDir(), "", 60, New(testConfig(z, t.TempDir()), &Set{}).api)
	defer s.Close()
	f := detect.Finding{Detector: "d", Host: "h", Name: "N", MessageID: 1}
	if err := s.SetSession("x"); err != nil {
		t.Fatal(err)
	}
	s.Emit(f)
	era, _, a, _ := s.next()
	if err := s.Forget(); err != nil {
		t.Fatal(err)
	}
	s.Emit(f)
	s.finish(era, a.Key, true)
	if _, raised, _, queued := s.Stats(); raised != 1 || queued != 1 {
		t.Errorf("%d raised, %d queued", raised, queued)
	}
	s.finish(s.Era(), a.Key, true)
	if _, _, _, queued := s.Stats(); queued != 0 {
		t.Errorf("%d queued", queued)
	}
}
