package runner

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/benheise/geophone/sidecar/internal/zapapi"
)

func alertFor(key string, risk int) queued {
	return queued{Key: key, Alert: zapapi.NewAlert{MessageID: 1, Name: key, Risk: risk}}
}

func open(t *testing.T, p string) *alertQueue {
	t.Helper()
	q, err := openQueue(p)
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func put(t *testing.T, q *alertQueue, a queued, dropped int) {
	t.Helper()
	if n, err := q.add(a); n != dropped || err != nil {
		t.Fatalf("add %s: %d left out, %v", a.Key, n, err)
	}
}

// drain takes everything out, in order.
func drain(t *testing.T, q *alertQueue) string {
	t.Helper()
	var keys []string
	for {
		a, ok := q.next()
		if !ok {
			return strings.Join(keys, " ")
		}
		keys = append(keys, a.Key)
		if err := q.done(a.Key); err != nil {
			t.Fatal(err)
		}
	}
}

func size(t *testing.T, p string) int64 {
	t.Helper()
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return st.Size()
}

func TestQueueSurvivesARestart(t *testing.T) {
	p := filepath.Join(t.TempDir(), "alerts-x.jsonl")
	q := open(t, p)
	put(t, q, alertFor("low", 1), 0)
	put(t, q, alertFor("high", 3), 0)
	put(t, q, alertFor("info", 0), 0)
	put(t, q, alertFor("low2", 1), 0)
	if err := q.done("low"); err != nil {
		t.Fatal(err)
	}
	q.close()

	// A crash cut the last line short.
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"key":"torn","alert":{"Mess`); err != nil {
		t.Fatal(err)
	}
	f.Close()

	q = open(t, p)
	put(t, q, alertFor("medium", 2), 0)
	q.close()
	q = open(t, p)
	if got := drain(t, q); got != "high medium low2 info" {
		t.Errorf("raised in the order %q", got)
	}
	if n := size(t, p); n != 0 {
		t.Errorf("the file of an empty queue has %d bytes", n)
	}
	put(t, q, alertFor("later", 1), 0)
	q.close()
	if got := drain(t, open(t, p)); got != "later" {
		t.Errorf("after it was emptied: %q", got)
	}
}

func TestFullQueueKeepsTheGravest(t *testing.T) {
	p := filepath.Join(t.TempDir(), "alerts-x.jsonl")
	q := open(t, p)
	for i := range queueLen - 1 {
		put(t, q, alertFor(fmt.Sprintf("low%d", i), 1), 0)
	}
	put(t, q, alertFor("info", 0), 0)
	put(t, q, alertFor("one low too many", 0), 1) // not graver than any
	put(t, q, alertFor("high1", 3), 1)            // instead of the one of risk 0
	put(t, q, alertFor("high2", 3), 1)            // instead of the newest of risk 1
	q.close()
	q = open(t, p)
	defer q.close()
	var n [4]int
	for i, r := range q.ranks {
		n[i] = len(r.waiting)
	}
	if n != [4]int{0, queueLen - 2, 0, 2} {
		t.Fatalf("waiting, by risk: %v", n)
	}
	if last := q.ranks[1].waiting[queueLen-3].key; last != fmt.Sprintf("low%d", queueLen-3) {
		t.Errorf("the newest of risk 1 is %s", last)
	}
}

// Pages choose how long an alert is. What waits must fit in the container's
// memory, and the file must not grow without end, nor be written anew for
// each alert.
func TestQueueIsLimitedInBytes(t *testing.T) {
	p := filepath.Join(t.TempDir(), "alerts-x.jsonl")
	q := open(t, p)
	big := func(key string, risk int) queued {
		a := alertFor(key, risk)
		a.Alert.OtherInfo = strings.Repeat("<a&b>", 20<<10)
		return a
	}
	dropped := 0
	for i := range 1000 {
		n, err := q.add(big(fmt.Sprint(i), i%2))
		if err != nil {
			t.Fatal(err)
		}
		dropped += n
	}
	n, live := q.from(0)
	if n+dropped != 1000 || live > queueBytes || live < queueBytes-200<<10 {
		t.Errorf("%d waiting with %d bytes, %d left out", n, live, dropped)
	}
	put(t, q, alertFor("small", 3), 0)
	put(t, q, big("grave", 3), 1)
	put(t, q, big("not graver", 0), 1)
	file, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	anew := 0
	for range 100 {
		a, _ := q.next()
		if err := q.done(a.Key); err != nil {
			t.Fatal(err)
		}
		now, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if !os.SameFile(file, now) {
			anew++
		}
		file = now
	}
	if anew > 3 {
		t.Errorf("while 100 alerts were taken out, the file was written anew %d times", anew)
	}
	if n := size(t, p); n > 2*queueBytes+slack+200<<10 {
		t.Errorf("the file has %d MiB", n>>20)
	}
	want, _ := q.from(0)
	q.close()
	q = open(t, p)
	defer q.close()
	if n, _ := q.from(0); n != want {
		t.Errorf("%d waiting after a restart, %d before", n, want)
	}
}

// The file is written anew when what is done takes up most of it.
func TestQueueFileIsCompacted(t *testing.T) {
	p := filepath.Join(t.TempDir(), "alerts-x.jsonl")
	q := open(t, p)
	defer q.close()
	put(t, q, alertFor("stays", 0), 0)
	big := alertFor("", 2)
	big.Alert.Description = strings.Repeat("x", 1<<20)
	for i := range 40 {
		big.Key = fmt.Sprint(i)
		put(t, q, big, 0)
		if err := q.done(big.Key); err != nil {
			t.Fatal(err)
		}
	}
	if n := size(t, p); n > slack+2<<20 || n != q.file.size {
		t.Errorf("the file has %d bytes, the queue counts %d", n, q.file.size)
	}
	put(t, q, alertFor("after", 0), 0)
	if got := drain(t, open(t, p)); got != "stays after" {
		t.Errorf("left: %q", got)
	}
}

// Without a file the queue still works.
func TestQueueWithoutAFile(t *testing.T) {
	q, err := openQueue(filepath.Join(t.TempDir(), "missing", "alerts-x.jsonl"))
	if err == nil {
		t.Error("no error")
	}
	put(t, q, alertFor("a", 1), 0)
	if got := drain(t, q); got != "a" {
		t.Errorf("%q", got)
	}
}
