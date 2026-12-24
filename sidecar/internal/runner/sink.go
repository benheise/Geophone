package runner

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/benheise/geophone/sidecar/internal/detect"
	"github.com/benheise/geophone/sidecar/internal/zapapi"
)

// Record is one line of findings.jsonl.
type Record struct {
	Time       time.Time      `json:"time"`
	Session    string         `json:"session,omitempty"`
	Detector   string         `json:"detector"`
	Name       string         `json:"name"`
	Risk       string         `json:"risk"`
	Confidence int            `json:"confidence"`
	MessageID  int            `json:"message_id,omitempty"`
	URL        string         `json:"url,omitempty"`
	Host       string         `json:"host,omitempty"`
	Param      string         `json:"param,omitempty"`
	Evidence   string         `json:"evidence,omitempty"`
	OtherInfo  string         `json:"other_info,omitempty"`
	CWE        int            `json:"cwe,omitempty"`
	Data       map[string]any `json:"data,omitempty"`
}

// Sink deduplicates findings per session, appends them to findings.jsonl
// and raises them in ZAP at a limited rate.
//
// What it knows of a session is in two files, so that it survives restarts
// and looks at other sessions: seen-<session>.txt has a line for each finding
// recorded, and alerts-<session>.jsonl the ones waiting to be raised.
type Sink struct {
	dir    string
	prefix string
	perMin int
	api    *zapapi.Client // nil: log only (scan-har)
	stdout *json.Encoder  // scan-har output

	mu        sync.Mutex
	session   string
	open      bool // a session was set
	era       int  // counts the histories ZAP has had (Era)
	seen      map[findingKey]bool
	perHost   map[group]int // site and detector -> findings this session
	perDomain map[group]int // registrable domain -> findings this session
	capped    int           // findings left out by the limits below
	full      bool
	// perHostMax bounds what one detector records for one site in a session,
	// perDomainMax what all detectors record for a site and its subdomains,
	// and seenMax all findings of a session: a site chooses how many distinct
	// findings its pages produce (3,000 small responses made 69,000), and
	// each one is a line in findings.jsonl, an entry in memory and an alert
	// queued for ZAP ahead of everyone else's.
	perHostMax   int
	perDomainMax int
	seenMax      int
	seenFile     *lineFile
	out          *lineFile
	queue        *alertQueue
	wake         chan struct{} // the queue has something, or is another one
	dropped      int
	raised       int
	recorded     int
	trouble      repeated // writing to the data directory

	// The message that an alert was last raised on. Only RaiseLoop uses it.
	last struct {
		id     int
		at     int64
		looked time.Time
	}
}

const (
	findingsMax  = 32 << 20
	findingsKeep = 3
	// sessionsKept is how many sessions' files are kept: more than the
	// launcher keeps sessions by default (ZAP_SESSION_KEEP).
	sessionsKept = 8
)

func NewSink(dir, prefix string, perMin int, api *zapapi.Client) *Sink {
	s := &Sink{dir: dir, prefix: prefix, perMin: perMin, api: api, wake: make(chan struct{}, 1), queue: &alertQueue{}, seenMax: 200000}
	s.setLimits(200)
	s.clear()
	return s
}

// setLimits sets the findings per detector and site, and with them those per
// domain: a tenth of the session's, or more if the first limit needs it.
func (s *Sink) setLimits(perHost int) {
	s.perHostMax = perHost
	s.perDomainMax = min(max(s.seenMax/10, 10*perHost), s.seenMax/2)
}

func (s *Sink) clear() {
	s.seen, s.perHost, s.perDomain, s.full = map[findingKey]bool{}, map[group]int{}, map[group]int{}, false
}

// findingKey identifies a finding within a session, and group a set of them
// that share a limit.
type (
	findingKey [12]byte
	group      [6]byte
)

func dedupeKey(f detect.Finding) (k findingKey) {
	host, source := f.Unscrubbed()
	if source != "" { // sent by a page, to whichever of a site's hosts
		host = domainOf(host)
	}
	h := sha256.Sum256([]byte(f.Detector + "\x00" + host + "\x00" + f.Name + "\x00" + f.Key))
	copy(k[:], h[:])
	return k
}

func groupOf(parts ...string) (g group) {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	copy(g[:], h[:])
	return g
}

// domainOf returns the registrable domain of a scheme://host:port key, also of
// one that was scrubbed: https://[redacted].evil.example:443.
func domainOf(host string) string {
	if _, rest, ok := strings.Cut(host, "://"); ok {
		host = rest
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	} else if i := strings.LastIndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	return detect.SiteOf(host)
}

func sessionTag(session string) string {
	h := sha256.Sum256([]byte(session))
	return hex.EncodeToString(h[:6])
}

func (s *Sink) sessionFiles(session string) (seen, alerts string) {
	tag := sessionTag(session)
	return filepath.Join(s.dir, "seen-"+tag+".txt"), filepath.Join(s.dir, "alerts-"+tag+".jsonl")
}

// SetSession switches to a ZAP session: to what was already found in it, and
// to its alerts that are still to be raised. The files of the sessions used
// longest ago are deleted. The sink can be used also when it returns an
// error; what it could not write is in memory only.
func (s *Sink) SetSession(session string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.setSession(session)
}

func (s *Sink) setSession(session string) error {
	if s.open && session == s.session {
		return nil
	}
	s.closeSession()
	s.session, s.open = session, true
	s.era++
	s.clear()
	defer s.signal()
	if s.dir == "" {
		return nil
	}
	seen, alerts := s.sessionFiles(session)
	var errs []error
	f, err := openLines(seen)
	if err == nil {
		sc := bufio.NewScanner(f.f)
		for sc.Scan() {
			s.recall(sc.Text())
		}
		err = sc.Err()
		s.seenFile = f
		now := time.Now()
		os.Chtimes(seen, now, now)
	}
	errs = append(errs, err)
	s.queue, err = openQueue(alerts)
	errs = append(errs, err)
	s.prune()
	return errors.Join(errs...)
}

// Forget drops what is known of the current session: ZAP has started it anew
// under the same location.
func (s *Sink) Forget() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeSession()
	if s.dir != "" {
		seen, alerts := s.sessionFiles(s.session)
		os.Remove(seen)
		os.Remove(alerts)
	}
	return s.setSession(s.session)
}

func (s *Sink) closeSession() {
	if s.seenFile != nil {
		s.seenFile.close()
		s.seenFile = nil
	}
	s.queue.close()
	s.queue = &alertQueue{}
	s.open = false
}

// prune deletes the files of all but the sessions used last.
func (s *Sink) prune() {
	files, _ := filepath.Glob(filepath.Join(s.dir, "seen-*.txt"))
	used := map[string]time.Time{}
	for _, p := range files {
		if st, err := os.Stat(p); err == nil {
			used[p] = st.ModTime()
		}
	}
	slices.SortFunc(files, func(a, b string) int { return used[b].Compare(used[a]) })
	keep := map[string]bool{}
	for _, p := range files[:min(len(files), sessionsKept)] {
		keep[strings.TrimSuffix(strings.TrimPrefix(filepath.Base(p), "seen-"), ".txt")] = true
	}
	keep[sessionTag(s.session)] = true
	queues, _ := filepath.Glob(filepath.Join(s.dir, "alerts-*.jsonl"))
	for _, p := range append(files, queues...) {
		_, tag, _ := strings.Cut(filepath.Base(p), "-")
		tag, _, _ = strings.Cut(tag, ".")
		if !keep[tag] {
			os.Remove(p)
		}
	}
}

// remember writes a finding to the session's seen file: its key and, on a
// line of their own, the two groups it counts towards. Earlier versions, to
// which the updater can go back, write and read lines with a key only.
func (s *Sink) remember(k findingKey, host, domain group) error {
	if s.seenFile == nil {
		return nil
	}
	return s.seenFile.write(fmt.Appendf(nil, "%x\n%x %x\n", k, host, domain))
}

// recall reads a line of that file.
func (s *Sink) recall(line string) {
	var k findingKey
	var host, domain group
	h, d, groups := strings.Cut(line, " ")
	switch {
	case !groups && unhex(k[:], line):
		s.seen[k] = true
	case groups && unhex(host[:], h) && unhex(domain[:], d):
		s.perHost[host]++
		s.perDomain[domain]++
	}
}

func unhex(to []byte, s string) bool {
	if len(s) != 2*len(to) {
		return false
	}
	_, err := hex.Decode(to, []byte(s))
	return err == nil
}

// signal wakes RaiseLoop.
func (s *Sink) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *Sink) openOut() error {
	if s.out != nil || s.dir == "" {
		return nil
	}
	var err error
	s.out, err = openLines(filepath.Join(s.dir, "findings.jsonl"))
	return err
}

func (s *Sink) rotate() {
	s.out.close()
	s.out = nil
	p := filepath.Join(s.dir, "findings.jsonl")
	for i := findingsKeep - 1; i >= 1; i-- {
		os.Rename(fmt.Sprintf("%s.%d", p, i), fmt.Sprintf("%s.%d", p, i+1))
	}
	os.Rename(p, p+".1")
}

func (s *Sink) write(rec Record) error {
	if s.stdout != nil {
		if err := s.stdout.Encode(rec); err != nil {
			return err
		}
	}
	if err := s.openOut(); err != nil || s.out == nil {
		return err
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	err = s.out.write(append(b, '\n'))
	if s.out.size > findingsMax {
		s.rotate()
	}
	return err
}

// Seen reports whether the finding was already recorded in this session.
func (s *Sink) Seen(f detect.Finding) bool {
	f.Name = detect.CleanText(f.Name) // as Emit records it
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seen[dedupeKey(f)]
}

// Era identifies the history that findings are recorded for. It changes when
// ZAP goes to another session, or starts one anew.
func (s *Sink) Era() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.era
}

// EmitIn is Emit for a finding made in the given era. One that comes after it
// is dropped: its message ID means something else now.
func (s *Sink) EmitIn(era int, f detect.Finding) {
	f.Scrub(nil)
	s.mu.Lock()
	defer s.mu.Unlock()
	if era == s.era {
		s.record(f)
	}
}

// Emit records a finding once per session, within the limits per site, per
// domain and per session.
func (s *Sink) Emit(f detect.Finding) {
	f.Scrub(nil) // findings that did not come through Set.Inspect (origins, enrichment)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.record(f)
}

func (s *Sink) record(f detect.Finding) {
	k := dedupeKey(f)
	if s.seen[k] {
		return
	}
	site, source := f.Unscrubbed()
	domain := domainOf(site)
	name, domainName, whose := f.Host, domainOf(f.Host), "this site" // to be read
	if source != "" {
		site, domain = source, source
		name, domainName, whose = f.Source, f.Source, f.Source
	}
	host, dom := groupOf(site, f.Detector), groupOf(domain)
	limit := func(key, what string, n int, setting string) {
		log.Printf("findings: %s reached %d %s in this session; further ones are counted, not recorded", name, n, what)
		f = detect.Finding{Detector: f.Detector, MessageID: f.MessageID, MessageTime: f.MessageTime, URL: f.URL, Host: f.Host, Key: key + ":" + site, Risk: detect.Info, Confidence: detect.ConfHigh,
			Name:        "Finding Limit Reached",
			Description: fmt.Sprintf("%d %s were recorded in this session, the limit%s. Further ones are not recorded or raised until the session rotates. A site that produces this many distinct findings may be doing so deliberately.", n, what, setting)}
		k = dedupeKey(f)
	}
	switch h, d := s.perHost[host], s.perDomain[dom]; {
	case len(s.seen) >= s.seenMax:
		if !s.full {
			s.full = true
			log.Printf("findings: %d recorded in this session, the limit; further findings are counted, not recorded, until the session rotates", len(s.seen))
		}
		s.capped++
		return
	case h > s.perHostMax, d > s.perDomainMax:
		s.capped++
		return
	// The last one recorded says that a limit was reached.
	case h == s.perHostMax:
		limit("limit", "findings of the "+f.Detector+" detector for "+whose, h, " (SIDECAR_MAX_FINDINGS_PER_HOST)")
	case d == s.perDomainMax:
		limit("domain-limit", "findings for "+domainName+" and its subdomains", d, "")
	}
	s.perHost[host]++
	s.perDomain[dom]++
	s.seen[k] = true

	// In this order a crash in between can repeat a finding, but not lose it.
	// One that can't be written is found again after a restart.
	var errs []error
	rec := Record{Time: time.Now().UTC(), Session: s.session, Detector: f.Detector, Name: f.Name, Risk: f.Risk.String(), Confidence: int(f.Confidence),
		MessageID: f.MessageID, URL: f.URL, Host: f.Host, Param: f.Param, Evidence: f.Evidence, OtherInfo: f.OtherInfo, CWE: f.CWE, Data: f.Data}
	if err := s.write(rec); err != nil {
		errs = append(errs, err)
		s.dropped++
	} else {
		s.recorded++
	}
	if s.api != nil && f.MessageID > 0 {
		a := queued{Key: hex.EncodeToString(k[:]), Alert: s.alertText(f)}
		if !f.MessageTime.IsZero() {
			a.At = f.MessageTime.UnixMilli()
		}
		n, err := s.queue.add(a)
		s.dropped += n
		errs = append(errs, err)
		s.signal()
	}
	if errors.Join(errs...) == nil {
		errs = append(errs, s.remember(k, host, dom))
	}
	s.report(errs...)
}

// report logs that the data directory can't be written: once, and again
// every hour while it lasts.
func (s *Sink) report(errs ...error) {
	if err := errors.Join(errs...); err != nil {
		s.trouble.log("findings: WARNING: %s can't be written, so findings are raised in ZAP but not all are kept: %s", s.dir, oneLine(err))
	}
}

// Stats returns counters for the log. dropped counts findings that were not
// raised in ZAP (the queue was full), not written (the disk was full) or not
// recorded at all (the limits).
func (s *Sink) Stats() (recorded, raised, dropped, queued int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recorded, s.raised, s.dropped + s.capped, s.queue.len()
}

func (s *Sink) alertText(f detect.Finding) zapapi.NewAlert {
	other := f.OtherInfo
	if other != "" {
		other += "\n\n"
	}
	other += "Raised by geophone-sidecar (" + f.Detector + " detector)."
	return zapapi.NewAlert{
		MessageID: f.MessageID, Name: s.prefix + f.Name, Risk: int(f.Risk), Confidence: int(f.Confidence),
		Description: f.Description, Param: f.Param, OtherInfo: other, Solution: f.Solution,
		References: strings.Join(f.References, "\n"), Evidence: f.Evidence, CWE: f.CWE, WASC: f.WASC,
	}
}

var errOtherSession = errors.New("ZAP is on another session")

// check makes sure that the message an alert is about is the one that ZAP has
// under its ID. Message IDs start at 1 in each session and, with
// ZAP_SESSION=none, whenever ZAP starts; in another history, the alert would
// land on an unrelated message.
func (s *Sink) check(ctx context.Context, session string, a queued) error {
	// ZAP reads the whole message for this, so for the next alerts about it
	// the session is enough, for less time than ZAP takes to start: 5 s on a
	// fast PC. A ZAP that goes on running has a new history in the same place
	// only if somebody makes one through its API. Within that time, and in
	// the moment between this check and raise, an alert can then land on an
	// unrelated message.
	id := a.Alert.MessageID
	known := id == s.last.id && a.At == s.last.at && time.Since(s.last.looked) < 3*time.Second
	for again := false; ; again = true {
		if !known {
			at, err := s.api.MessageTime(ctx, id)
			if err == nil && (at.UnixMilli() == a.At || at.IsZero() && a.At == 0) {
				s.last.id, s.last.at, s.last.looked = id, a.At, time.Now()
				return nil
			}
			if err != nil && !errors.Is(err, zapapi.ErrNotExist) {
				return err
			}
		}
		loc, err := s.api.SessionLocation(ctx)
		switch {
		case err != nil:
			return err
		case loc != session:
			return errOtherSession
		case known:
			return nil
		case again:
			return zapapi.ErrNotExist
		}
		// When ZAP changes sessions, its messages are those of the new one a
		// moment before it says so.
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(raiseRetry / 5):
		}
	}
}

// raise adds an alert in ZAP.
func (s *Sink) raise(ctx context.Context, session string, a queued) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// ZAP may have acted on a request that is cut off, and would get the same
	// alert once more after a restart. So when the sidecar stops, this
	// request has five seconds more.
	add, stop := context.WithCancel(context.WithoutCancel(ctx))
	defer stop()
	defer context.AfterFunc(ctx, func() { time.AfterFunc(5*time.Second, stop) })()
	for range 2 {
		if err := s.check(ctx, session, a); err != nil {
			return err
		}
		if _, err := s.api.AddAlert(add, a.Alert); !errors.Is(err, zapapi.ErrNotExist) {
			return err
		}
		s.last.id = 0 // it was there a moment ago: did ZAP change sessions?
	}
	return zapapi.ErrNotExist
}

// next returns the alert to raise next, and the era and session it is from.
func (s *Sink) next() (era int, session string, a queued, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok = s.queue.next()
	return s.era, s.session, a, ok
}

// finish takes an alert out of the queue. If ZAP has gone to another session
// since, it stays in that session's file and is raised once more when ZAP is
// back on it; ZAP lists equal alerts once.
func (s *Sink) finish(era int, key string, raised bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if raised {
		s.raised++
	}
	if era == s.era {
		s.report(s.queue.done(key))
	}
}

// raiseRetry is the wait after a first failure to raise an alert. It grows to
// twelve times as long.
var raiseRetry = 5 * time.Second

// RaiseLoop raises the queued findings in ZAP, at most perMin a minute. They
// wait while ZAP doesn't answer, or is on another session. One that ZAP
// refuses is given up after three tries.
func (s *Sink) RaiseLoop(ctx context.Context) {
	if s.api == nil {
		return
	}
	tick := time.NewTicker(time.Minute / time.Duration(max(1, s.perMin)))
	defer tick.Stop()
	var trouble repeated
	failed, refused := 0, 0
	for {
		era, session, a, ok := s.next()
		if !ok {
			select {
			case <-ctx.Done():
				return
			case <-s.wake:
			}
			continue
		}
		err := s.raise(ctx, session, a)
		if err != nil && ctx.Err() != nil {
			return
		}
		if err != nil && !errors.Is(err, zapapi.ErrNotExist) { // the message is gone
			failed++
			if zapapi.Answered(err) {
				refused++
			}
			if refused < 3 {
				if !errors.Is(err, errOtherSession) { // the poll loop sees and logs that
					trouble.log("raising %q on message %d: %v; trying again", a.Alert.Name, a.Alert.MessageID, err)
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Duration(min(failed, 12)) * raiseRetry):
				}
				continue
			}
			log.Printf("raising %q on message %d: %v; given up", a.Alert.Name, a.Alert.MessageID, err)
		}
		failed, refused = 0, 0
		s.finish(era, a.Key, err == nil)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// Close closes the files.
func (s *Sink) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeSession()
	if s.out != nil {
		s.out.close()
		s.out = nil
	}
}
