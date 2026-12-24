package runner

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/benheise/geophone/sidecar/internal/detect"
	"github.com/benheise/geophone/sidecar/internal/enrich"
)

// follower returns a runner to be polled by hand (tick).
func follower(t *testing.T, z *fakeZAP, set *Set) *Runner {
	t.Helper()
	c := testConfig(z, t.TempDir())
	c.Poll = 0
	r := New(c, set)
	t.Cleanup(r.sink.Close)
	return r
}

func tick(t *testing.T, r *Runner) {
	t.Helper()
	if err := r.tick(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// ZAP can have a new history under the same name after it was away, and also
// when the sidecar has not noticed that it was.
func TestNewHistoryIsNoticed(t *testing.T) {
	for _, away := range []bool{true, false} {
		z := newFakeZAP(t)
		z.newSession("")
		for i := 1; i <= 5; i++ {
			z.message(i, "https://a.example/", "text/html", "x")
		}
		stub := newStub(0)
		r := follower(t, z, &Set{Message: []detect.Detector{stub}})
		tick(t, r)
		if away {
			z.do(func() { z.away = true })
			if err := r.tick(t.Context()); err == nil {
				t.Fatal("no error")
			}
			z.do(func() { z.away = false })
		} else {
			r.lastCheck = time.Now().Add(-11 * time.Minute)
		}
		z.newSession("")
		z.message(1, "https://b.example/", "text/html", "x")
		tick(t, r)
		if got := stub.seen(); got != "[1 2 3 4 5 1]" {
			t.Errorf("away %v: inspected %s", away, got)
		}
	}
}

// When ZAP has lost the end of its history, the position goes back to the
// last message that is still there.
func TestPositionAfterALoss(t *testing.T) {
	z := newFakeZAP(t)
	for i := 1; i <= 20; i++ {
		z.message(i, "https://a.example/", "text/html", "x")
	}
	r := follower(t, z, &Set{})
	tick(t, r)
	z.do(func() {
		for id := 16; id <= 20; id++ {
			delete(z.msgs, id)
			delete(z.urls, id)
		}
	})
	if err := r.checkHistory(t.Context()); err != nil {
		t.Fatal(err)
	}
	ids := []int{}
	for _, m := range r.st.Marks {
		ids = append(ids, m.ID)
	}
	if want := []int{1, 13, 14, 15}; r.st.LastID != 15 || !slices.Equal(ids, want) {
		t.Errorf("position %d, marks %v, want 15, %v", r.st.LastID, ids, want)
	}
}

// Messages that ZAP can't give don't hold up those after them for ever,
// however many there are in a row. But while it can't give any, none is
// skipped.
func TestUnreadableMessages(t *testing.T) {
	logged := captureLog(t)
	z := newFakeZAP(t)
	const broken = 300
	z.message(1, "https://a.example/", "text/html", "x")
	z.do(func() {
		for id := 2; id <= broken+1; id++ {
			z.msgs[id] = "!internal_error"
		}
	})
	stub := newStub(0)
	r := follower(t, z, &Set{Message: []detect.Detector{stub}})
	poll := func(n int) {
		for range n {
			r.look.next, r.list.next = time.Time{}, time.Time{}
			r.tick(t.Context())
		}
	}
	poll(20)
	if r.st.LastID != 1 {
		t.Errorf("at message %d although none after it could be read", r.st.LastID)
	}
	z.message(broken+2, "https://a.example/", "text/html", "x") // at no distance that is tried
	poll(1)
	if got := stub.seen(); got != fmt.Sprintf("[1 %d]", broken+2) {
		t.Errorf("inspected %s, at message %d", got, r.st.LastID)
	}
	if n := strings.Count(logged.String(), "can't be read and is skipped"); n != broken {
		t.Errorf("%d messages logged as skipped", n)
	}
}

const zapAlerts = "/JSON/alert/view/alerts/"

// withFeeds gives a runner the KEV feed.
func withFeeds(t *testing.T, r *Runner) {
	t.Helper()
	r.set = &Set{Enrich: offlineFeeds(t, r.c.DataDir)}
	r.set.Enrich.Refresh(t.Context()) // there is no EPSS feed
	r.feedsTried.Store(true)
	if !r.set.Enrich.Ready() {
		t.Fatal("no feed")
	}
}

// Alerts that come after others were deleted are found, also when the list
// is as long as before.
func TestDeletedAlerts(t *testing.T) {
	z := newFakeZAP(t)
	z.message(1, "https://1.example/", "text/html", "x")
	add := func(from, to int, other string) {
		for i := from; i <= to; i++ {
			z.alerts = append(z.alerts, zapAlert(i, "10003", "1", fmt.Sprintf("https://%d.example/", i), other))
		}
	}
	z.do(func() { add(0, 20, "") })
	r := follower(t, z, nil)
	withFeeds(t, r)
	tick(t, r)
	z.do(func() {
		z.alerts = z.alerts[5:]
		add(21, 21, "CVE-2020-11023")
		add(22, 30, "")
	})
	r.alerts.next = time.Time{}
	tick(t, r)
	if b := findings(r.c.DataDir); strings.Count(b, "\n") != 1 || !strings.Contains(b, `"host":"https://21.example:443"`) {
		t.Errorf("findings.jsonl:\n%s", b)
	}

	// With a new feed, those read before are compared again.
	kev := strings.Replace(kevFeed, "[", `[{"cveID":"CVE-2020-11022"},`, 1)
	if err := os.WriteFile(filepath.Join(r.c.DataDir, "cache", "kev.json"), []byte(kev), 0o600); err != nil {
		t.Fatal(err)
	}
	z.do(func() { z.alerts[0] = zapAlert(5, "10003", "1", "https://5.example/", "CVE-2020-11022") })
	r.set.Enrich = enrich.New(enrich.Config{Dir: filepath.Join(r.c.DataDir, "cache")})
	r.set.Enrich.Refresh(t.Context())
	r.alerts.free = time.Time{}
	tick(t, r)
	if b := findings(r.c.DataDir); !strings.Contains(b, `"host":"https://5.example:443"`) {
		t.Errorf("with the new feed:\n%s", b)
	}
}

// Large alerts are read in small pages, or passed over, and the others in
// large ones.
func TestLargeAlerts(t *testing.T) {
	logged := captureLog(t)
	z := newFakeZAP(t)
	z.message(1, "https://1.example/", "text/html", "x")
	z.do(func() {
		for i := range 5000 {
			other := ""
			switch {
			case i >= 2000 && i < 2010:
				other = strings.Repeat("x", 600<<10)
			case i == 3000:
				other = strings.Repeat("x", 3<<20)
			case i == 2005, i == 3001, i == 4999:
				other = "CVE-2020-11023"
			}
			z.alerts = append(z.alerts, zapAlert(i, "10003", "1", fmt.Sprintf("https://%d.example/", i), other))
		}
	})
	r := follower(t, z, nil)
	r.c.MaxHAR = 2 << 20
	r.api = New(r.c, &Set{}).api
	withFeeds(t, r)
	tick(t, r)
	if r.st.NextAlert != 5000 || r.st.AlertOffset != 5000 {
		t.Errorf("at alert %d, position %d", r.st.NextAlert, r.st.AlertOffset)
	}
	for _, host := range []string{"3001", "4999"} {
		if !strings.Contains(findings(r.c.DataDir), "https://"+host+".example:443") {
			t.Errorf("alert %s was not read", host)
		}
	}
	if n := strings.Count(logged.String(), "larger than SIDECAR_MAX_HAR_MB"); n != 1 {
		t.Errorf("%d alerts skipped:\n%s", n, logged)
	}
	if n := z.requests(zapAlerts); n > 60 {
		t.Errorf("%d requests", n)
	}
}

// When ZAP can't give the message of one of its alerts, nothing says which
// part of the alert is a secret. The finding is raised on that message all the
// same, but not when ZAP has deleted it: another one can get its ID.
func TestAlertWithoutItsMessage(t *testing.T) {
	const secret = "s3cretvalue"
	setTo(t, &raiseRetry, time.Millisecond)
	for _, deleted := range []bool{false, true} {
		z := newFakeZAP(t)
		z.newSession("")
		z.message(1, "https://a.example/reset/"+secret+"?x=1", "text/html", strings.Repeat("x", 3<<20)) // more than SIDECAR_MAX_HAR_MB
		at := z.clock
		alert := strings.NewReplacer(`"param":""`, `"param":"`+secret+`"`, "jquery-1.8.1.min.js", secret).Replace(zapAlert(0, "10003", "1", "https://a.example/reset/"+secret, "CVE-2020-11023"))
		z.do(func() {
			z.alerts = []string{alert}
			if deleted {
				delete(z.msgs, 1)
			}
		})
		r := follower(t, z, nil)
		r.c.MaxHAR = 2 << 20
		r.api = New(r.c, &Set{}).api
		withFeeds(t, r)
		tick(t, r)
		found := findings(r.c.DataDir)
		if !strings.Contains(found, "CISA KEV") || !strings.Contains(found, "https://a.example/") || strings.Contains(found, secret) {
			t.Errorf("deleted %v: found %s", deleted, found)
		}
		_, _, a, waits := r.sink.next()
		if waits == deleted || waits && a.At != at.UnixMilli() {
			t.Errorf("deleted %v: waiting to be raised: %v, on a message from %d, not %d", deleted, waits, a.At, at.UnixMilli())
		}
	}
}

// If ZAP goes away while an alert is looked at, the alert is looked at again.
// One whose message ZAP doesn't send for a while doesn't hold up those after
// it, and isn't forgotten.
func TestAlertWaitsForItsMessage(t *testing.T) {
	for _, comesBack := range []bool{true, false} {
		logged := captureLog(t)
		z := newFakeZAP(t)
		z.message(1, "https://a.example/?token=s3cretvalue", "text/html", "x")
		z.message(2, "https://b.example/", "text/html", "x")
		good := ""
		z.do(func() {
			good, z.msgs[1] = z.msgs[1], "!cut"
			z.alerts = []string{zapAlert(0, "10003", "1", "https://a.example/?token=s3cretvalue", "CVE-2020-11023"), zapAlert(1, "10003", "2", "https://b.example/", "CVE-2020-11023")}
		})
		r := follower(t, z, nil)
		withFeeds(t, r)
		r.st.LastID = 2
		found := func() string {
			var where []string
			for _, rec := range records(t, r.c.DataDir) {
				where = append(where, fmt.Sprint(rec.MessageID, " ", rec.URL))
			}
			return strings.Join(where, ", ")
		}
		poll := func(polls int) {
			t.Helper()
			for try := 1; try <= polls; try++ {
				r.alerts = pacer{}
				if err := r.pollAlerts(t.Context()); (err != nil) != (try < polls) {
					t.Errorf("poll %d of %d: %v", try, polls, err)
				}
			}
		}
		poll(5)
		if got := found(); got != "2 https://b.example/" || !r.st.Later || r.later.due() || !strings.Contains(logged.String(), "trying again later") {
			t.Errorf("found %q, later %v; log:\n%s", got, r.st.Later, logged)
		}
		poll(1) // it isn't later yet
		if n := z.requests("har:1"); n != 5 {
			t.Errorf("ZAP was asked for the message %d times", n)
		}
		if comesBack {
			z.do(func() { z.msgs[1] = good })
			r.later.next = time.Time{}
			poll(1)
			if got := found(); got != "2 https://b.example/, 1 https://a.example/?token=[redacted]" || r.st.Later || r.later.wait != 0 {
				t.Errorf("found %q, later %v", got, r.st.Later)
			}
			continue
		}
		waits := []time.Duration{r.later.wait}
		for r.st.Later && len(waits) < 20 {
			r.later.next = time.Time{}
			poll(5)
			if waits = append(waits, r.later.wait); strings.Contains(found(), "a.example") == r.st.Later {
				t.Errorf("after %v: found %q, later %v", waits, found(), r.st.Later)
			}
		}
		// After an hour or so, it is recorded, for what it is worth.
		if got := found(); got != "2 https://b.example/, 0 https://a.example/" || !strings.Contains(logged.String(), "is in findings.jsonl only") || r.later.wait != 0 {
			t.Errorf("waits %v, found %q; log:\n%s", waits, got, logged)
		}
		if n := len(waits); n != 7 || waits[0] != time.Minute || waits[n-2] != 30*time.Minute {
			t.Errorf("waited %v", waits)
		}
	}
}

// ZAP can store a message just after it was asked for it, and the next one
// too, before it is asked for that.
func TestMessageStoredAfterTheQuestion(t *testing.T) {
	z := newFakeZAP(t)
	z.message(1, "https://1.example/", "text/html", "x")
	z.do(func() {
		z.missing = func() {
			z.store(2, "https://2.example/", "text/html", "x")
			z.store(3, "https://3.example/", "text/html", "x")
		}
	})
	s := newStub(0)
	r := follower(t, z, &Set{Message: []detect.Detector{s}})
	tick(t, r)
	if s.seen() != "[1 2 3]" {
		t.Errorf("read %s", s.seen())
	}
}

// mortal stands for detectors that end the sidecar on some messages.
type mortal struct {
	dir  string
	ends map[int]int // message ID -> how often it does
	seen string      // the messages read, "+" for each time it ended
	dead bool
}

func (*mortal) Name() string { return "mortal" }

func (d *mortal) Inspect(_ context.Context, m *detect.Message, _ detect.Emit) {
	d.seen += strconv.Itoa(m.ID)
	if d.ends[m.ID] > 0 {
		d.ends[m.ID]--
		d.seen += "+"
		d.dead = true
		runtime.Goexit() // nothing that comes after this in the poll is done
	}
}

// lives starts a sidecar again and again on the same data directory, until one
// does its polls to the end. prepare is called with each before its first poll.
func (d *mortal) lives(t *testing.T, z *fakeZAP, polls int, prepare func(life int, r *Runner)) {
	t.Helper()
	for life := 1; life < 10; life++ {
		c := testConfig(z, d.dir)
		c.Poll = 0
		r := New(c, &Set{Message: []detect.Detector{d}})
		r.loadState()
		prepare(life, r)
		d.dead = false
		ended := make(chan struct{})
		go func() {
			defer close(ended)
			for range polls {
				r.tick(t.Context())
			}
		}()
		<-ended
		r.sink.Close()
		if !d.dead {
			return
		}
	}
	t.Fatalf("it ends at every start: read %s", d.seen)
}

// A message that ends the sidecar must not do it at every start. But one that
// it was reading when the power failed is read again.
func TestDeadlyMessages(t *testing.T) {
	for _, tc := range []struct {
		name    string
		ends    map[int]int
		broken  int  // a message that ZAP can't give
		later   bool // the first sidecar has been at it for long
		seen    string
		leftOut string
	}{
		{"power cut", map[int]int{3: 1}, 0, false, "123+345", ""},
		{"power cut, later", map[int]int{3: 1}, 0, true, "123+12345", ""},
		{"two of them", map[int]int{2: 1, 3: 1}, 0, false, "12+23+345", ""},
		{"deadly", map[int]int{3: 9}, 0, false, "123+3+45", "message 3;"},
		{"deadly, later", map[int]int{3: 9}, 0, true, "123+123+3+45", "message 3;"},
		{"deadly, after one that ZAP can't give", map[int]int{3: 9}, 2, false, "13+3+45", "message 3;"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logged := captureLog(t)
			z := newFakeZAP(t)
			for id := 1; id <= 5; id++ {
				z.message(id, fmt.Sprintf("https://%d.example/", id), "text/html", "x")
			}
			if tc.broken > 0 {
				z.do(func() { z.msgs[tc.broken] = "!internal_error" })
			}
			d := &mortal{dir: t.TempDir(), ends: tc.ends}
			d.lives(t, z, 8, func(life int, r *Runner) {
				if life > 1 || !tc.later {
					return
				}
				d.ends = nil
				tick(t, r)
				r.careful, r.st.LastID, r.st.Marks = 0, 0, nil // as if these five were new
				d.ends, d.seen = tc.ends, ""
				os.Remove(filepath.Join(d.dir, "state.json"))
				r.saveState()
			})
			if last := savedState(t, d.dir).LastID; d.seen != tc.seen || last != 5 {
				t.Errorf("read %s, want %s; at message %d", d.seen, tc.seen, last)
			}
			if got := strings.Contains(logged.String(), "ended twice while it read"); got != (tc.leftOut != "") || !strings.Contains(logged.String(), tc.leftOut) {
				t.Errorf("logged:\n%s", logged)
			}
		})
	}
}

// The same for the message of an alert. What the alert says is reported all
// the same, without the texts that can hold a secret.
func TestDeadlyAlert(t *testing.T) {
	for _, ends := range []int{1, 9} {
		z := newFakeZAP(t)
		z.message(1, "https://a.example/lib/jquery.js", "text/html", "x")
		z.do(func() {
			z.alerts = []string{zapAlert(0, "10003", "1", "https://a.example/lib/jquery.js", "CVE-2020-11023")}
		})
		d := &mortal{dir: t.TempDir(), ends: map[int]int{1: ends}}
		d.lives(t, z, 2, func(life int, r *Runner) {
			withFeeds(t, r)
			r.set.Message = []detect.Detector{d}
			if life == 1 {
				r.st.Session, r.st.LastID = "/s/w52", 1
			}
		})
		want, seen := "https://a.example/lib/jquery.js", "1+1"
		if ends > 1 {
			want, seen = "https://a.example/", "1+1+"
		}
		if recs := records(t, d.dir); len(recs) != 1 || recs[0].URL != want || recs[0].MessageID != 1 || d.seen != seen {
			t.Errorf("ends %d times: read %s, found %+v", ends, d.seen, recs)
		}
	}
}

// A new message makes the lists worth asking for again soon.
func TestNewMessageHurriesTheLists(t *testing.T) {
	z := newFakeZAP(t)
	z.message(1, "https://a.example/", "text/html", "x")
	r := follower(t, z, &Set{})
	tick(t, r)
	later := time.Now().Add(time.Hour)
	r.list.next, r.alerts.next, r.look.next = later, later, later
	r.list.free, r.alerts.free, r.look.free = time.Time{}, time.Time{}, time.Time{}
	z.message(2, "https://a.example/", "text/html", "x")
	tick(t, r)
	soon := time.Now().Add(2 * time.Minute)
	if r.list.next.After(soon) || r.alerts.next.After(soon) || r.look.next.After(soon) {
		t.Errorf("next: list %v, alerts %v, look %v", r.list.next, r.alerts.next, r.look.next)
	}
}

func originLine(host string) string {
	b, _ := json.Marshal(detect.Origin{Time: time.Now(), Scheme: "https", Host: host, Port: "443"})
	return string(b) + "\n"
}

// A page can send a token as a part of a host's name. The guard's log has that,
// too, and what is found in it is stored without the token.
func TestTokenInAHostsName(t *testing.T) {
	const token = "7a9k2m4p6q8r1t3v5x7z9b2d4f6h8j1l3n5"
	const host = "x." + token + ".evil.example"
	rules, err := detect.ParseSecretRules("[[rules]]\nid = \"a\"\nregex = '''\\ba{40}\\b'''\n")
	if err != nil {
		t.Fatal(err)
	}
	ranges := filepath.Join(t.TempDir(), "ranges.json")
	if err := os.WriteFile(ranges, []byte(`{"cdn":{"a-cdn":["192.0.2.0/24"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cdn, err := detect.LoadCDNRanges(ranges)
	if err != nil {
		t.Fatal(err)
	}
	z := newFakeZAP(t)
	z.newSession("")
	r := follower(t, z, &Set{Message: []detect.Detector{detect.NewLeaksDetector(rules, []byte("k"))}, Origin: []detect.OriginDetector{detect.TLSDetector{}, detect.CDNDetector{Ranges: cdn}}})
	id := 0
	visit := func(address, headers string) {
		id++
		z.do(func() {
			z.store(id, address, "text/html", "x")
			z.msgs[id] = strings.Replace(z.msgs[id], `"headers":[]`, `"headers":[`+headers+`]`, 1)
		})
	}
	const from = `{"name":"Referer","value":"https://%s/"},{"name":"Sec-Fetch-Site","value":"%s"}`
	visit("https://api.shop.test/me", fmt.Sprintf(from, "shop.test", "same-site")+`,{"name":"Authorization","value":"Bearer `+token+`"}`)
	visit("https://"+host+"/frame", fmt.Sprintf(from, "shop.test", "cross-site"))
	visit("https://"+host+"/its-own.css", fmt.Sprintf(from, host, "same-origin"))
	var log []byte
	for _, o := range []detect.Origin{
		{Time: time.Now(), Scheme: "https", Host: host, Port: "443", IP: "192.0.2.1"},
		{Time: time.Now(), Scheme: "https", Host: host, Port: "443", Error: "certificate verification failed: x509: certificate is valid for shop.test, not " + host},
	} {
		line, err := json.Marshal(o)
		if err != nil {
			t.Fatal(err)
		}
		log = append(log, append(line, '\n')...)
	}
	if err := os.WriteFile(filepath.Join(z.share, "origins.jsonl"), log, 0o600); err != nil {
		t.Fatal(err)
	}
	tick(t, r)
	tick(t, r)
	b := findings(r.c.DataDir)
	for _, want := range []string{`"detector":"leaks"`, `"detector":"tls"`, `"detector":"cdn"`} {
		if !strings.Contains(b, want) {
			t.Errorf("there is no %s", want)
		}
	}
	for {
		_, _, a, ok := r.sink.next()
		if !ok {
			break
		}
		b += fmt.Sprintf("alert %+v\n", a.Alert)
		r.sink.queue.done(a.Key)
	}
	for _, line := range strings.Split(b, "\n") {
		if strings.Contains(line, token) {
			t.Errorf("the token is readable: %s", line)
		}
	}
}

// Records of the guard's log wait for a message from their site. Lines that
// are being written, and the end of a log that was put aside, are not lost.
func TestOriginsLog(t *testing.T) {
	z := newFakeZAP(t)
	z.newSession("")
	r := follower(t, z, &Set{Origin: []detect.OriginDetector{originStub{}}})
	p := filepath.Join(z.share, "origins.jsonl")
	add := func(p, s string) {
		t.Helper()
		f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString(s); err != nil {
			t.Fatal(err)
		}
	}
	host := func(i int) string { return strconv.Itoa(i) + ".example" }
	line := originLine(host(2))
	add(p, originLine(host(1))+line[:20])
	tick(t, r)
	add(p, line[20:])
	tick(t, r)
	if n := len(r.pending); n != 2 {
		t.Errorf("%d records wait", n)
	}
	add(p, originLine(host(3)))
	if err := os.Rename(p, p+".1"); err != nil {
		t.Fatal(err)
	}
	add(p, originLine(host(4)))
	tick(t, r)
	tick(t, r)
	for i := 1; i <= 4; i++ {
		z.message(i, "https://"+host(i)+"/", "text/html", "x")
	}
	tick(t, r)
	b := findings(r.c.DataDir)
	for i := 1; i <= 4; i++ {
		if !strings.Contains(b, fmt.Sprintf(`"message_id":%d,"url":"https://%s/"`, i, host(i))) {
			t.Errorf("nothing about %s in\n%s", host(i), b)
		}
	}

	if _, _, a, ok := r.sink.next(); !ok || a.At == 0 {
		t.Errorf("an alert doesn't say when its message was sent: %+v", a)
	}

	// In a new history, they wait for a new message.
	z.newSession("")
	z.message(1, "https://other.example/", "text/html", "x")
	r.checked = false
	add(p, originLine(host(4)))
	tick(t, r)
	if b := findings(r.c.DataDir); strings.Count(b, "\n") != 4 || len(r.pending) != 1 {
		t.Errorf("%d wait, findings:\n%s", len(r.pending), b)
	}
	z.message(2, "https://"+host(4)+"/new", "text/html", "x")
	tick(t, r)
	if b := findings(r.c.DataDir); !strings.Contains(b, `"message_id":2,"url":"https://4.example/new"`) {
		t.Errorf("findings:\n%s", b)
	}
}
