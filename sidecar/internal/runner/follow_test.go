package runner

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/benheise/geophone/sidecar/internal/detect"
)

const allMessages = "/JSON/core/view/messages/"

func savedState(t *testing.T, data string) (st state) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(data, "state.json"))
	if err != nil {
		return st
	}
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}
	return st
}

// Every message is inspected once and in order: gaps and the site tree's
// placeholders are passed over, and so is a message ZAP can't give.
func TestFollowsMessages(t *testing.T) {
	logged := captureLog(t)
	z := newFakeZAP(t)
	z.message(1, "https://a.example/1", "text/html", "x")
	z.placeholder(2)
	z.message(3, "https://a.example/3", "text/html", "x")
	z.message(9, "https://a.example/9", "text/html", "x")
	z.do(func() { z.msgs[10] = "!internal_error" })
	z.message(11, "https://a.example/11", "text/html", "x")
	z.message(700, "https://a.example/700", "text/html", "x") // a gap as long as a large site tree
	z.placeholder(701)
	stub := newStub(1)
	data := t.TempDir()
	stop := start(t, testConfig(z, data), &Set{Message: []detect.Detector{stub}})
	eventually(t, "the last message", func() bool { return strings.HasSuffix(stub.seen(), " 700]") })
	z.message(702, "https://a.example/702", "text/html", "x")
	eventually(t, "a new message", func() bool { return strings.HasSuffix(stub.seen(), " 702]") })
	stop()
	if got := stub.seen(); got != "[1 3 9 11 700 702]" {
		t.Errorf("inspected %s", got)
	}
	if n := strings.Count(logged.String(), "message 10 can't be read and is skipped"); n != 1 {
		t.Errorf("the skipped message was logged %d times:\n%s", n, logged)
	}
	if st := savedState(t, data); st.LastID != 702 {
		t.Errorf("state.json: %+v", st)
	}

	// A restart goes on after it.
	z.message(703, "https://a.example/703", "text/html", "x")
	again := newStub(1)
	stop = start(t, testConfig(z, data), &Set{Message: []detect.Detector{again}})
	eventually(t, "the message sent meanwhile", func() bool { return again.seen() != "[]" })
	stop()
	if got := again.seen(); got != "[703]" {
		t.Errorf("after a restart: inspected %s", got)
	}
}

// The last message is found also behind a gap longer than the sidecar looks
// ahead, with ZAP's list of messages.
func TestFollowsPastAVeryLongGap(t *testing.T) {
	z := newFakeZAP(t)
	z.message(1, "https://a.example/1", "text/html", "x")
	z.message(100000, "https://a.example/2", "text/html", "x")
	stub := newStub(0)
	r := New(testConfig(z, t.TempDir()), &Set{Message: []detect.Detector{stub}})
	r.st.LastID = 1
	if id, err := r.laterMessage(t.Context(), 2); id != 100000 || err != nil {
		t.Errorf("after 1 comes %d, %v", id, err)
	}
}

// ZAP reads and compares every message and alert of the session for its
// lists, so polls that bring nothing new must not ask for them, nor write to
// the disk.
func TestIdlePollsAreCheap(t *testing.T) {
	z := newFakeZAP(t)
	for i := 1; i <= 50; i++ {
		z.message(i, fmt.Sprintf("https://a.example/%d", i), "text/html", "x")
	}
	data := t.TempDir()
	z.do(func() {
		z.alerts = append(z.alerts, zapAlert(0, "10003", "7", "https://a.example/7", "CVE-2020-11023"))
	})
	stub := newStub(0)
	start(t, testConfig(z, data), &Set{Message: []detect.Detector{stub}, Enrich: offlineFeeds(t, data)})
	// Message 7 is read once more after it, for the alert.
	eventually(t, "the last message", func() bool { return strings.Contains(stub.seen(), " 50") })
	eventually(t, "the alert", func() bool { return strings.Contains(findings(data), "CVE-2020-11023") })
	z.polls(t, 20)
	eventually(t, "state.json", func() bool { return savedState(t, data).LastID == 50 })
	before, err := os.Stat(filepath.Join(data, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	const lists = "/JSON/alert/view/alerts/"
	messages, alerts := z.requests(allMessages), z.requests(lists)
	z.polls(t, 100)
	if n := z.requests(allMessages) - messages; n > 1 {
		t.Errorf("100 idle polls asked for ZAP's messages %d times", n)
	}
	if n := z.requests(lists) - alerts; n > 10 {
		t.Errorf("100 idle polls asked for ZAP's alerts %d times", n)
	}
	after, err := os.Stat(filepath.Join(data, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		t.Error("state.json was written again although nothing had changed")
	}
}

// With ZAP_SESSION=none every start of ZAP begins a new history under the
// same location: none.
func TestNewHistoryInTheSameSession(t *testing.T) {
	z := newFakeZAP(t)
	z.newSession("")
	for i := 1; i <= 30; i++ {
		z.message(i, "https://a.example/login", "text/html", "x")
	}
	stub := newStub(1)
	start(t, testConfig(z, t.TempDir()), &Set{Message: []detect.Detector{stub}})
	eventually(t, "the last message and its alert", func() bool { return strings.HasSuffix(stub.seen(), " 30]") && len(z.raised()) == 1 })

	z.restart(t, func() {
		z.newSession("")
		z.message(1, "https://b.example/", "text/html", "x")
		z.message(2, "https://a.example/login", "text/html", "x")
	})
	eventually(t, "the new history", func() bool { return strings.HasSuffix(stub.seen(), " 30 1 2]") })
	// What the old one held says nothing about this one.
	eventually(t, "its alerts", func() bool { return len(z.raised()) == 3 })
}

// ZAP can lose its last writes when it is killed. The rest is not inspected
// again.
func TestHistoryLostItsEnd(t *testing.T) {
	z := newFakeZAP(t)
	for i := 1; i <= 30; i++ {
		z.message(i, "https://a.example/", "text/html", "x")
	}
	stub := newStub(1)
	start(t, testConfig(z, t.TempDir()), &Set{Message: []detect.Detector{stub}})
	eventually(t, "the last message", func() bool { return strings.HasSuffix(stub.seen(), " 30]") })
	z.restart(t, func() {
		z.do(func() {
			for _, id := range []int{28, 29, 30} {
				delete(z.msgs, id)
				delete(z.urls, id)
			}
		})
		z.message(28, "https://a.example/", "text/html", "x")
	})
	eventually(t, "the message with a used ID", func() bool { return strings.HasSuffix(stub.seen(), " 30 28]") })
}

// An earlier version's state has no marks and no alert IDs.
func TestStateOfAnEarlierVersion(t *testing.T) {
	z := newFakeZAP(t)
	for i := 1; i <= 12; i++ {
		z.message(i, "https://a.example/", "text/html", "x")
	}
	for _, c := range []struct {
		name, state, want string
	}{
		{"same history", `{"session":"/s/w52","last_message_id":10,"alert_offset":0,"origins_offset":0}`, "[11 12]"},
		{"another history", `{"session":"/s/w52","last_message_id":4000,"alert_offset":0,"origins_offset":0}`, "[1 2 3 4 5 6 7 8 9 10 11 12]"},
		{"damaged", `{"session":"/s/w5`, "[1 2 3 4 5 6 7 8 9 10 11 12]"},
	} {
		data := t.TempDir()
		if err := os.WriteFile(filepath.Join(data, "state.json"), []byte(c.state), 0o600); err != nil {
			t.Fatal(err)
		}
		stub := newStub(0)
		stop := start(t, testConfig(z, data), &Set{Message: []detect.Detector{stub}})
		eventually(t, c.name, func() bool { return strings.HasSuffix(stub.seen(), " 12]") })
		z.polls(t, 3)
		stop()
		if got := stub.seen(); got != c.want {
			t.Errorf("%s: inspected %s, want %s", c.name, got, c.want)
		}
	}
}

// ZAP failing at a message it had before doesn't mean that it has a new
// history.
func TestHistoryIsNotForgottenOnAnError(t *testing.T) {
	z := newFakeZAP(t)
	for i := 1; i <= 5; i++ {
		z.message(i, "https://a.example/", "text/html", "x")
	}
	r := New(testConfig(z, t.TempDir()), &Set{Message: []detect.Detector{newStub(0)}})
	r.openSession("/s/w52")
	if err := r.pollMessages(t.Context()); err != nil {
		t.Fatal(err)
	}
	z.do(func() { z.refuse["/OTHER/core/other/messageHar/"] = 500 })
	if err := r.checkHistory(t.Context()); err != nil || r.st.LastID != 5 {
		t.Errorf("last message %d, %v", r.st.LastID, err)
	}
	z.do(func() { clear(z.refuse); z.away = true })
	if err := r.checkHistory(t.Context()); err == nil || r.st.LastID != 5 {
		t.Errorf("without an answer: last message %d, %v", r.st.LastID, err)
	}
}

// Loading an earlier session in ZAP and going back repeats nothing, and
// alerts are only raised in the session they belong to: message IDs start at
// 1 in each.
func TestOtherSessions(t *testing.T) {
	z := newFakeZAP(t)
	z.newSession("/s/w51")
	z.message(1, "https://a.example/login", "text/html", "x")
	data := t.TempDir()
	stub := newStub(2)
	stop := start(t, testConfig(z, data), &Set{Message: []detect.Detector{stub}})
	eventually(t, "the first week's alerts", func() bool { return len(z.raised()) == 2 })
	z.restart(t, func() {
		z.newSession("/s/w52")
		z.message(1, "https://b.example/", "text/html", "x")
	})
	eventually(t, "the second week's alerts", func() bool { return len(z.raised()) == 4 })
	z.restart(t, func() {
		z.newSession("/s/w51")
		z.do(func() { z.clock = z.clock.Add(-2 * time.Second) }) // the same message as at first
		z.message(1, "https://a.example/login", "text/html", "x")
		z.message(2, "https://c.example/", "text/html", "x")
	})
	eventually(t, "the message new in the first week's session", func() bool { return len(z.raised()) == 6 })
	stop()
	if got := stub.seen(); got != "[1 1 2]" {
		t.Errorf("inspected %s", got)
	}
	want := map[string]string{"a.example": "/s/w51", "b.example": "/s/w52", "c.example": "/s/w51"}
	for _, a := range z.raised() {
		site := a.name[strings.LastIndex(a.name, " ")+1:]
		if a.session != want[site] || !strings.Contains(a.url, site) {
			t.Errorf("%q was raised in %s on %s", a.name, a.session, a.url)
		}
	}
}

// The healthcheck must fail until ZAP's history was read.
func TestHeartbeat(t *testing.T) {
	z := newFakeZAP(t)
	z.message(1, "https://a.example/", "text/html", "x")
	data := t.TempDir()
	c := testConfig(z, data)
	if err := os.WriteFile(c.Heartbeat, nil, 0o600); err != nil { // the last run's
		t.Fatal(err)
	}
	z.do(func() { z.refuse["/OTHER/core/other/messageHar/"] = 500 })
	start(t, c, &Set{})
	z.polls(t, 20)
	if _, err := os.Stat(c.Heartbeat); !os.IsNotExist(err) {
		t.Errorf("a heartbeat although no message could be read: %v", err)
	}
	z.do(func() { clear(z.refuse) })
	eventually(t, "the heartbeat", func() bool { _, err := os.Stat(c.Heartbeat); return err == nil })
}
