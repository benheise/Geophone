package runner

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/benheise/geophone/sidecar/internal/detect"
	"github.com/benheise/geophone/sidecar/internal/zapapi"
)

// queueLen is how many findings can wait to be raised in ZAP.
const queueLen = 5000

// queued is a finding waiting to be raised as an alert.
type queued struct {
	Key   string          `json:"key"`
	Alert zapapi.NewAlert `json:"alert"`
}

// alertQueue holds the findings of one ZAP session that have yet to become
// alerts, and gives out the gravest first. It is kept in a file, so that
// neither a restart nor a look at another session loses any of them. Each
// line of the file adds an alert or, with "done", takes one out.
type alertQueue struct {
	path    string // "": in memory only
	file    *os.File
	size    int64
	waiting [detect.High + 1][]queued // by risk, oldest first
}

// openQueue reads the queue kept at path. The queue can be used also when it
// returns an error; it is in memory only then.
func openQueue(path string) (*alertQueue, error) {
	q := &alertQueue{path: path}
	if path == "" {
		return q, nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return q, err
	}
	var all []queued
	done := map[string]bool{}
	r := bufio.NewReader(f)
	whole := true
	for {
		b, err := r.ReadBytes('\n')
		q.size += int64(len(b))
		if len(b) > 0 {
			var l struct {
				queued
				Done string `json:"done"`
			}
			whole = b[len(b)-1] == '\n'
			// A line cut off by a crash is not JSON and is left out.
			if json.Unmarshal(b, &l) == nil {
				if l.Done != "" {
					done[l.Done] = true
				} else if l.Key != "" {
					all = append(all, l.queued)
				}
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			f.Close()
			return q, err
		}
	}
	for _, a := range all {
		if !done[a.Key] && q.len() < queueLen {
			q.push(a)
		}
	}
	q.file = f
	if !whole {
		if err := q.write([]byte("\n")); err != nil {
			return q, err
		}
	}
	return q, q.trim()
}

func (q *alertQueue) len() int {
	n := 0
	for _, w := range q.waiting {
		n += len(w)
	}
	return n
}

func (q *alertQueue) push(a queued) {
	r := max(int(detect.Info), min(a.Alert.Risk, int(detect.High)))
	q.waiting[r] = append(q.waiting[r], a)
}

func (q *alertQueue) write(b []byte) error {
	if q.file == nil {
		return nil
	}
	n, err := q.file.Write(b)
	q.size += int64(n)
	return err
}

func (q *alertQueue) line(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return q.write(append(b, '\n'))
}

// add queues an alert. When the queue is full, the newest of the least grave
// alerts makes room for a graver one; add returns how many were left out.
func (q *alertQueue) add(a queued) (dropped int, err error) {
	if q.len() >= queueLen {
		for r := range q.waiting {
			w := q.waiting[r]
			if len(w) == 0 {
				continue
			}
			if r >= a.Alert.Risk {
				return 1, nil
			}
			q.waiting[r] = w[:len(w)-1]
			dropped, err = 1, q.line(map[string]string{"done": w[len(w)-1].Key})
			break
		}
	}
	q.push(a)
	return dropped, errors.Join(err, q.line(a))
}

// next returns the alert to raise next. It stays in the queue until done.
func (q *alertQueue) next() (queued, bool) {
	for r := len(q.waiting) - 1; r >= 0; r-- {
		if len(q.waiting[r]) > 0 {
			return q.waiting[r][0], true
		}
	}
	return queued{}, false
}

// done takes an alert out of the queue.
func (q *alertQueue) done(key string) error {
	for r, w := range q.waiting {
		for i := range w {
			if w[i].Key != key {
				continue
			}
			if i == 0 {
				w[0] = queued{}
				q.waiting[r] = w[1:]
			} else {
				q.waiting[r] = append(w[:i], w[i+1:]...)
			}
			if err := q.line(map[string]string{"done": key}); err != nil {
				return err
			}
			return q.trim()
		}
	}
	return nil
}

// trim writes the file anew without the alerts that are done: when none is
// waiting, which is most of the time, or when it has grown large.
func (q *alertQueue) trim() error {
	if q.file == nil || q.size == 0 {
		return nil
	}
	if q.len() == 0 {
		q.size = 0
		return q.file.Truncate(0)
	}
	if q.size < 32<<20 {
		return nil
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	for _, w := range q.waiting {
		for _, a := range w {
			if err := enc.Encode(a); err != nil {
				return err
			}
		}
	}
	if int64(b.Len()) > q.size/2 {
		return nil // little to gain
	}
	if err := os.WriteFile(q.path+".tmp", b.Bytes(), 0o600); err != nil {
		return err
	}
	if err := os.Rename(q.path+".tmp", q.path); err != nil {
		return err
	}
	f, err := os.OpenFile(q.path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	q.file.Close()
	q.file, q.size = f, int64(b.Len())
	return nil
}

func (q *alertQueue) close() {
	if q.file != nil {
		q.file.Close()
		q.file = nil
	}
}
