package runner

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
)

func inode(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Ino)
	}
	return 0
}

// oneLine is an error's text on one line of the log (errors.Join puts each on
// its own).
func oneLine(err error) string { return strings.ReplaceAll(err.Error(), "\n", "; ") }

// repeated logs a problem that is met on every try: the first time, when it
// changes, and once an hour while it lasts.
type repeated struct {
	text string
	at   time.Time
}

func (r *repeated) log(format string, args ...any) {
	s := fmt.Sprintf(format, args...)
	if s == r.text && time.Since(r.at) < time.Hour {
		return
	}
	r.text, r.at = s, time.Now()
	log.Print(s)
}

// over reports whether a problem was logged, and forgets it.
func (r *repeated) over() bool {
	had := r.text != ""
	*r = repeated{}
	return had
}

// closedHint explains a connection that ZAP closed without an answer. That is
// all it shows a client outside ZAP_API_ALLOW, or one with a wrong key.
func closedHint(err error) string {
	if !errors.Is(err, io.EOF) && !errors.Is(err, syscall.ECONNRESET) {
		return ""
	}
	var own []string
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.IsGlobalUnicast() {
			own = append(own, n.IP.String())
		}
	}
	return fmt.Sprintf(" (ZAP closed the connection: ZAP_API_ALLOW must include this container's address, %s, and the key must be right)", strings.Join(own, " or "))
}

// pacer spaces out a request that costs ZAP time. Each time it brings nothing
// the wait before the next one doubles, from least to most. And ZAP never
// spends more than one part in share of its time on it.
type pacer struct {
	least, most time.Duration
	share       int
	wait        time.Duration
	free        time.Time // when the share allows the next one
	next        time.Time // when the next one is due
}

func (p *pacer) due() bool { return !time.Now().Before(p.next) }

// asked records a request that ended just now, and whether it was of use.
func (p *pacer) asked(cost time.Duration, useful bool) {
	if p.wait = min(2*p.wait, p.most); useful || p.wait < p.least {
		p.wait = p.least
	}
	now := time.Now()
	p.free = now.Add(cost * time.Duration(p.share))
	if p.next = now.Add(p.wait); p.next.Before(p.free) {
		p.next = p.free
	}
}

// soon starts the waits at the shortest again: something has changed.
func (p *pacer) soon() {
	p.wait = 0
	next := time.Now().Add(p.least)
	if next.Before(p.free) {
		next = p.free
	}
	if next.Before(p.next) {
		p.next = next
	}
}

// now makes the request due as soon as its share allows.
func (p *pacer) now() { p.wait, p.next = 0, p.free }
