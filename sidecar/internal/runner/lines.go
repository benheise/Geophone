package runner

import "os"

// lineFile is a file that lines are appended to. What a full disk or a crash
// has left of a line is ended first, so that the next one isn't lost with it.
type lineFile struct {
	f    *os.File
	size int64
	torn bool // the last line has no end
}

func openLines(p string) (*lineFile, error) {
	f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	l := &lineFile{f: f}
	st, err := f.Stat()
	if err == nil && st.Size() > 0 {
		var last [1]byte
		_, err = f.ReadAt(last[:], st.Size()-1)
		l.size, l.torn = st.Size(), last[0] != '\n'
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return l, nil
}

// write appends lines, the last one with its end.
func (l *lineFile) write(b []byte) error {
	if l.torn {
		b = append([]byte("\n"), b...)
	}
	n, err := l.f.Write(b)
	if n > 0 {
		l.size += int64(n)
		l.torn = b[n-1] != '\n'
	}
	return err
}

func (l *lineFile) close() { l.f.Close() }
