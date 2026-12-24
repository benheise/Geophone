package runner

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"

	"github.com/benheise/geophone/sidecar/internal/detect"
	"github.com/benheise/geophone/sidecar/internal/zapapi"
)

// How many findings can wait to be raised in ZAP, and how many bytes they can
// take together. A page chooses how long much of an alert is.
const (
	queueLen   = 5000
	queueBytes = 16 << 20
)

// queued is a finding waiting to be raised as an alert.
type queued struct {
	Key   string          `json:"key"`
	At    int64           `json:"at"` // the time of its message (Unix milliseconds)
	Alert zapapi.NewAlert `json:"alert"`
}

// alertQueue holds the findings of one ZAP session that have yet to become
// alerts, and gives out the gravest first. It is kept in a file, so that
// neither a restart nor a look at another session loses any of them. Each
// line of the file adds an alert or, with "done", takes one out.
type alertQueue struct {
	path    string
	file    *lineFile             // nil: in memory only
	ranks   [detect.High + 1]rank // by risk
	compact int64                 // the size from which the file is written anew
}

// rank holds the alerts of one risk, oldest first, and the bytes they take.
type rank struct {
	waiting []waiter
	bytes   int
}

// waiter is an alert in the queue, as its line in the file.
type waiter struct {
	key  string
	line []byte
}

// openQueue reads the queue kept at path. The queue can be used also when it
// returns an error; it is in memory only then.
func openQueue(path string) (*alertQueue, error) {
	q := &alertQueue{path: path}
	if path == "" {
		return q, nil
	}
	file, err := openLines(path)
	if err != nil {
		return q, err
	}
	for r := bufio.NewReader(file.f); ; {
		line, err := r.ReadBytes('\n')
		// A line cut off by a crash is not JSON and is left out.
		var l struct {
			queued
			Done string `json:"done"`
		}
		if err == nil && json.Unmarshal(line, &l) == nil {
			if l.Done != "" {
				q.take(l.Done)
			} else if l.Key != "" {
				q.put(l.Alert.Risk, waiter{l.Key, line})
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			file.close()
			return q, err
		}
	}
	q.file = file
	return q, q.trim()
}

func (q *alertQueue) len() int { n, _ := q.from(0); return n }

// from returns how many alerts of a risk or a graver one are waiting, and
// their bytes.
func (q *alertQueue) from(risk int) (n, bytes int) {
	for _, r := range q.ranks[risk:] {
		n += len(r.waiting)
		bytes += r.bytes
	}
	return n, bytes
}

// put adds an alert. When the queue is full, the newest of the least grave
// ones make room for it, and are returned; if there are none less grave, it
// stays out.
func (q *alertQueue) put(risk int, a waiter) (out []waiter, ok bool) {
	risk = max(int(detect.Info), min(risk, int(detect.High)))
	fits := func(n, bytes int) bool { return n < queueLen && bytes+len(a.line) <= queueBytes }
	if !fits(q.from(risk)) {
		return nil, false
	}
	for i := 0; !fits(q.from(0)); {
		r := &q.ranks[i]
		last := len(r.waiting) - 1
		if last < 0 {
			i++
			continue
		}
		out = append(out, r.waiting[last])
		r.bytes -= len(r.waiting[last].line)
		r.waiting[last] = waiter{}
		r.waiting = r.waiting[:last]
	}
	r := &q.ranks[risk]
	r.waiting = append(r.waiting, a)
	r.bytes += len(a.line)
	return out, true
}

// take removes an alert, and reports whether it was there.
func (q *alertQueue) take(key string) bool {
	for i := len(q.ranks) - 1; i >= 0; i-- { // most often it is the next one
		r := &q.ranks[i]
		at := slices.IndexFunc(r.waiting, func(w waiter) bool { return w.key == key })
		if at < 0 {
			continue
		}
		r.bytes -= len(r.waiting[at].line)
		copy(r.waiting[1:at+1], r.waiting[:at])
		r.waiting[0] = waiter{}
		r.waiting = r.waiting[1:]
		return true
	}
	return false
}

func (q *alertQueue) write(b []byte) error {
	if q.file == nil {
		return nil
	}
	return q.file.write(b)
}

// line returns v as a line of the file.
func line(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false) // it makes six bytes of each &
	err := enc.Encode(v)
	return b.Bytes(), err
}

func doneLine(key string) []byte {
	b, _ := line(map[string]string{"done": key})
	return b
}

// add queues an alert. When the queue is full, the newest of the least grave
// alerts make room for a graver one; add returns how many were left out.
func (q *alertQueue) add(a queued) (dropped int, err error) {
	b, err := line(a)
	if err != nil {
		return 1, err
	}
	out, ok := q.put(a.Alert.Risk, waiter{a.Key, b})
	if !ok {
		return 1, nil
	}
	for _, o := range out {
		err = errors.Join(err, q.write(doneLine(o.key)))
	}
	return len(out), errors.Join(err, q.write(b), q.trim())
}

// next returns the alert to raise next. It stays in the queue until done.
func (q *alertQueue) next() (a queued, ok bool) {
	for i := len(q.ranks) - 1; i >= 0; i-- {
		if w := q.ranks[i].waiting; len(w) > 0 {
			err := json.Unmarshal(w[0].line, &a)
			return a, err == nil
		}
	}
	return a, false
}

// done takes an alert out of the queue.
func (q *alertQueue) done(key string) error {
	if !q.take(key) {
		return nil
	}
	return errors.Join(q.write(doneLine(key)), q.trim())
}

// slack is how much of the file can be lines that say nothing any more.
const slack = 4 << 20

// trim writes the file anew without the alerts that are done: when none is
// waiting, which is most of the time, or when they take up most of it.
func (q *alertQueue) trim() error {
	if q.file == nil || q.file.size == 0 {
		return nil
	}
	n, live := q.from(0)
	if n == 0 {
		if err := q.file.f.Truncate(0); err != nil {
			return err
		}
		q.file.size, q.file.torn = 0, false
		return nil
	}
	if q.file.size < max(q.compact, 2*int64(live)+slack) {
		return nil
	}
	q.compact = q.file.size + slack // when this fails
	tmp := q.path + ".tmp"
	err := q.writeTo(tmp)
	if err == nil {
		err = os.Rename(tmp, q.path)
	}
	if err != nil {
		os.Remove(tmp) // it may have filled the disk
		return err
	}
	q.compact = 0
	q.file.close()
	q.file, err = openLines(q.path)
	return err
}

// writeTo writes the alerts that are waiting to a file.
func (q *alertQueue) writeTo(p string) error {
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	b := bufio.NewWriterSize(f, 64<<10)
	for _, r := range q.ranks {
		for _, w := range r.waiting {
			b.Write(w.line) // Flush returns the error
		}
	}
	return errors.Join(b.Flush(), f.Close())
}

func (q *alertQueue) close() {
	if q.file != nil {
		q.file.close()
		q.file = nil
	}
}
