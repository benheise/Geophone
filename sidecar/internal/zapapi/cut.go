package zapapi

import (
	"bytes"
	"io"
	"sync"
)

// chunks are the buffers answers are read through.
var chunks = sync.Pool{New: func() any { b := make([]byte, 64<<10); return &b }}

// maxAhead is how much memory is set aside for a document before it is read.
// The usual ones fit; of longer ones, much is cut.
const maxAhead = 4 << 20

// readJSON reads a JSON document of at most limit bytes and returns it with
// every string cut after maxString characters (0: not cut). An escape
// sequence counts as one character and is never split. size is the length the
// document was announced with (negative: none was).
//
// A recorded message is one JSON document that holds the whole request and
// response body as strings, up to a hundred megabytes, of which the detectors
// read the first few. Cutting them on the way in means the rest is never held
// in memory or parsed.
func readJSON(r io.Reader, size, limit int64, maxString int) ([]byte, error) {
	buf := chunks.Get().(*[]byte)
	defer chunks.Put(buf)
	c := cutter{max: maxString, out: make([]byte, 0, min(max(size, 0), maxAhead))}
	var n int64
	for {
		m, err := r.Read(*buf)
		if n += int64(m); n > limit {
			return nil, ErrTooLarge
		}
		if maxString > 0 {
			c.write((*buf)[:m])
		} else {
			c.out = append(c.out, (*buf)[:m]...)
		}
		if err == io.EOF {
			return c.out, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// cutter is readJSON's state between two reads.
type cutter struct {
	max    int
	out    []byte
	inside bool // in a string
	n      int  // characters of the string so far
	escape int  // characters left of an escape sequence; -1: its first one is next
}

func (c *cutter) write(p []byte) {
	for len(p) > 0 {
		switch {
		case !c.inside:
			i := bytes.IndexByte(p, '"')
			if i < 0 {
				c.out = append(c.out, p...)
				return
			}
			c.out = append(c.out, p[:i+1]...)
			p = p[i+1:]
			c.inside, c.n = true, 0
		case c.escape != 0:
			if c.n <= c.max { // counted when its backslash was seen
				c.out = append(c.out, p[0])
			}
			switch {
			case c.escape > 0:
				c.escape--
			case p[0] == 'u':
				c.escape = 4
			default:
				c.escape = 0
			}
			p = p[1:]
		default:
			i := 0
			for i < len(p) && p[i] != '"' && p[i] != '\\' {
				i++
			}
			if keep := min(i, c.max-c.n); keep > 0 {
				c.out = append(c.out, p[:keep]...)
			}
			c.n += i
			if i == len(p) {
				return
			}
			if p[i] == '"' {
				c.out = append(c.out, '"')
				c.inside = false
			} else {
				if c.n++; c.n <= c.max {
					c.out = append(c.out, '\\')
				}
				c.escape = -1
			}
			p = p[i+1:]
		}
	}
}
