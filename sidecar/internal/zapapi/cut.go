package zapapi

import (
	"bytes"
	"io"
	"math"
	"sync"
)

// chunks are the buffers answers are read through.
var chunks = sync.Pool{New: func() any { b := make([]byte, 64<<10); return &b }}

// maxAhead is how much memory is set aside for a document before it is read.
// The usual ones fit; of longer ones, much is cut.
const maxAhead = 4 << 20

// keep is how much of a document readJSON keeps.
type keep struct {
	// chars is how many characters of each string are kept. 0: all of them.
	chars int
	// items is how many elements of each list are kept, or as many as make up
	// about chars characters if those are fewer. 0: all of them.
	items int
}

// readJSON reads a JSON document of at most limit bytes and returns what k
// says of it. An escape sequence counts as one character and is never split.
// size is the length the document was announced with (negative: none was).
//
// A recorded message is one JSON document that holds the whole request and
// response body as strings, up to a hundred megabytes, of which the detectors
// read the first few. A form is a list of its fields, which can be millions.
// Cutting them on the way in means the rest is never held in memory or parsed.
func readJSON(r io.Reader, size, limit int64, k keep) ([]byte, error) {
	buf := chunks.Get().(*[]byte)
	defer chunks.Put(buf)
	all := k == keep{}
	if k.chars == 0 {
		k.chars = math.MaxInt
	}
	c := cutter{keep: k, out: make([]byte, 0, min(max(size, 0), maxAhead))}
	var n int64
	for {
		m, err := r.Read(*buf)
		if n += int64(m); n > limit {
			return nil, ErrTooLarge
		}
		if all {
			c.out = append(c.out, (*buf)[:m]...)
		} else {
			c.write((*buf)[:m])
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
	keep
	out    []byte
	inside bool // in a string
	n      int  // characters of the string so far
	escape int  // characters left of an escape sequence; -1: its first one is next

	open []list // the lists and objects around the next character
	full int    // how many of them there are up to the list that is full, or 0
}

// list is a list that is not closed yet, or an object.
type list struct {
	object bool
	n      int // elements that a comma came after
	from   int // where it begins in out
}

func (c *cutter) put(p ...byte) {
	if c.full == 0 {
		c.out = append(c.out, p...)
	}
}

func (c *cutter) write(p []byte) {
	for len(p) > 0 {
		switch {
		case !c.inside:
			i := bytes.IndexByte(p, '"')
			if i < 0 {
				c.between(p)
				return
			}
			c.between(p[:i])
			c.put('"')
			p = p[i+1:]
			c.inside, c.n = true, 0
		case c.escape != 0:
			if c.n <= c.chars { // counted when its backslash was seen
				c.put(p[0])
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
			// Up to the end of the string, or to an escape sequence that p has
			// only a part of. What is kept of it goes in one piece, because a
			// page can have an escape every few characters.
			i, kept := 0, 0
			for {
				from := i
				for i < len(p) && p[i] != '"' && p[i] != '\\' {
					i++
				}
				if c.n < c.chars {
					kept = from + min(i-from, c.chars-c.n)
				}
				c.n += i - from
				n := escapeLen(p[i:])
				if n == 0 {
					break
				}
				i += n
				if c.n++; c.n <= c.chars {
					kept = i
				}
			}
			c.put(p[:kept]...)
			if i == len(p) {
				return
			}
			if p[i] == '"' {
				c.put('"')
				c.inside = false
			} else {
				if c.n++; c.n <= c.chars {
					c.put('\\')
				}
				c.escape = -1
			}
			p = p[i+1:]
		}
	}
}

// escapeLen returns how long the escape sequence is that p begins with, or 0
// if it doesn't begin with one or has only a part of it.
func escapeLen(p []byte) int {
	n := 2
	if len(p) > 1 && p[1] == 'u' {
		n = 6
	}
	if len(p) < n || p[0] != '\\' {
		return 0
	}
	return n
}

// between takes what stands between two strings.
func (c *cutter) between(p []byte) {
	for _, b := range p {
		n := len(c.open)
		switch b {
		case '[', '{':
			c.open = append(c.open, list{object: b == '{', from: len(c.out)})
		case ']', '}':
			if c.full == n {
				c.full = 0
			}
			c.open = c.open[:max(n-1, 0)]
		case ',':
			if n == 0 || c.items == 0 || c.full > 0 || c.open[n-1].object {
				break
			}
			l := &c.open[n-1]
			if l.n++; l.n == c.items || len(c.out)-l.from > c.chars {
				c.full = n
			}
		}
		c.put(b)
	}
}
