package runner

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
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
// But one whose message ZAP never sends doesn't hold up those after it.
func TestAlertWaitsForItsMessage(t *testing.T) {
	z := newFakeZAP(t)
	z.message(1, "https://a.example/?token=s3cretvalue", "text/html", "x")
	z.message(2, "https://b.example/", "text/html", "x")
	z.do(func() {
		z.alerts = []string{zapAlert(0, "10003", "1", "https://a.example/?token=s3cretvalue", "CVE-2020-11023"), zapAlert(1, "10003", "2", "https://b.example/", "CVE-2020-11023")}
	})
	r := follower(t, z, nil)
	withFeeds(t, r)
	r.st.LastID = 2
	z.do(func() { z.msgs[1] = "!cut" })
	for try := 1; try <= 6; try++ {
		r.alerts = pacer{}
		err := r.pollAlerts(t.Context())
		n := strings.Count(findings(r.c.DataDir), "\n")
		if want := map[bool]int{true: 2}[try >= 5]; n != want || (err != nil) != (try < 5) {
			t.Errorf("poll %d: %d findings (%v)", try, n, err)
		}
	}
	if strings.Contains(findings(r.c.DataDir), "s3cretvalue") {
		t.Errorf("a secret: %s", findings(r.c.DataDir))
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

// deadly records what state.json said when it was given each message: that is
// where the sidecar would go on if it died there.
type deadly struct {
	dir     string
	reached map[int]int
}

func (deadly) Name() string { return "deadly" }

func (d deadly) Inspect(_ context.Context, m *detect.Message, _ detect.Emit) {
	var st state
	b, _ := os.ReadFile(filepath.Join(d.dir, "state.json"))
	json.Unmarshal(b, &st)
	d.reached[m.ID] = st.LastID
}

// A message that kills the sidecar must not do it at every start.
func TestDeadlyMessage(t *testing.T) {
	z := newFakeZAP(t)
	d := deadly{t.TempDir(), map[int]int{}}
	r := New(testConfig(z, d.dir), &Set{Message: []detect.Detector{d}})
	for id := range 3 {
		z.message(id+1, "https://a.example/", "text/html", "x")
	}
	tick(t, r)
	z.message(4, "https://a.example/", "text/html", "x")
	z.message(5, "https://a.example/?"+strings.Repeat("x", 200<<10), "text/html", "x")
	z.message(6, "https://a.example/", "text/html", strings.Repeat("x", 200<<10))
	tick(t, r)
	// In the first poll, all of them; then, only large ones.
	if want := map[int]int{1: 1, 2: 2, 3: 3, 4: 3, 5: 5, 6: 6}; !maps.Equal(d.reached, want) {
		t.Errorf("the sidecar would go on after: %v", d.reached)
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
