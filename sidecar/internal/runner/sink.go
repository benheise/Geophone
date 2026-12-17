package runner

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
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
type Sink struct {
	dir    string
	prefix string
	perMin int
	api    *zapapi.Client // nil: log only (scan-har)
	stdout *json.Encoder  // scan-har output

	mu      sync.Mutex
	session string
	seen    map[string]bool
	perHost map[string]int // host + detector -> findings this session
	capped  int            // findings left out by the limits below
	full    bool
	// perHostMax bounds what one detector records for one site in a session,
	// and seenMax all findings of a session: a site chooses how many distinct
	// findings its pages produce (3,000 small responses made 69,000), and
	// each one is a line in findings.jsonl, an entry in memory and an alert
	// queued for ZAP ahead of everyone else's.
	perHostMax int
	seenMax    int
	seenFile   *os.File
	out        *os.File
	outSize    int64
	queue      chan detect.Finding
	dropped    int
	raised     int
	recorded   int
}

const (
	findingsMax  = 32 << 20
	findingsKeep = 3
	queueLen     = 5000
)

func NewSink(dir, prefix string, perMin int, api *zapapi.Client) *Sink {
	return &Sink{dir: dir, prefix: prefix, perMin: perMin, api: api, seen: map[string]bool{}, perHost: map[string]int{},
		perHostMax: 200, seenMax: 200000, queue: make(chan detect.Finding, queueLen)}
}

func dedupeKey(f detect.Finding) string {
	h := sha256.Sum256([]byte(f.Detector + "\x00" + f.Host + "\x00" + f.Name + "\x00" + f.Key))
	return hex.EncodeToString(h[:12])
}

func sessionTag(session string) string {
	h := sha256.Sum256([]byte(session))
	return hex.EncodeToString(h[:6])
}

// SetSession switches the dedupe set to a ZAP session (loading what was
// already raised in it) and deletes the sets of older sessions.
func (s *Sink) SetSession(session string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if session == s.session && s.seenFile != nil {
		return nil
	}
	if s.seenFile != nil {
		s.seenFile.Close()
		s.seenFile = nil
	}
	s.session = session
	s.seen = map[string]bool{}
	s.perHost = map[string]int{}
	s.full = false
	if s.dir == "" {
		return nil
	}
	name := filepath.Join(s.dir, "seen-"+sessionTag(session)+".txt")
	if old, _ := filepath.Glob(filepath.Join(s.dir, "seen-*.txt")); len(old) > 0 {
		for _, p := range old {
			if p != name {
				os.Remove(p)
			}
		}
	}
	if f, err := os.Open(name); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			s.seen[sc.Text()] = true
		}
		f.Close()
	}
	f, err := os.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	s.seenFile = f
	return nil
}

func (s *Sink) openOut() error {
	if s.out != nil || s.dir == "" {
		return nil
	}
	p := filepath.Join(s.dir, "findings.jsonl")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	st, _ := f.Stat()
	s.out, s.outSize = f, st.Size()
	return nil
}

func (s *Sink) rotate() {
	s.out.Close()
	s.out = nil
	p := filepath.Join(s.dir, "findings.jsonl")
	for i := findingsKeep - 1; i >= 1; i-- {
		os.Rename(fmt.Sprintf("%s.%d", p, i), fmt.Sprintf("%s.%d", p, i+1))
	}
	os.Rename(p, p+".1")
}

// Emit records a finding once per session, within the limits per site and
// per session.
func (s *Sink) Emit(f detect.Finding) {
	f.Scrub(nil) // findings that did not come through Set.Inspect (origins, enrichment)
	k := dedupeKey(f)
	s.mu.Lock()
	if s.seen[k] {
		s.mu.Unlock()
		return
	}
	hk := f.Host + "\x00" + f.Detector
	switch n := s.perHost[hk]; {
	case len(s.seen) >= s.seenMax:
		if !s.full {
			s.full = true
			log.Printf("findings: %d recorded in this session, the limit; further findings are counted, not recorded, until the session rotates", len(s.seen))
		}
		s.capped++
		s.mu.Unlock()
		return
	case n > s.perHostMax:
		s.capped++
		s.mu.Unlock()
		return
	case n == s.perHostMax:
		// The last one recorded for this site and detector says so.
		s.perHost[hk]++
		log.Printf("findings: %s reached %d %s findings in this session; further ones are counted, not recorded", detect.CleanText(f.Host), n, f.Detector)
		f = detect.Finding{Detector: f.Detector, MessageID: f.MessageID, URL: f.URL, Host: f.Host, Key: "limit", Risk: detect.Info, Confidence: detect.ConfHigh,
			Name:        "Finding Limit Reached",
			Description: fmt.Sprintf("The %s detector recorded %d findings for this site in this session, the limit (SIDECAR_MAX_FINDINGS_PER_HOST). Further ones are not recorded or raised until the session rotates. A site that produces this many distinct findings may be doing so deliberately.", f.Detector, n)}
		k = dedupeKey(f)
	default:
		s.perHost[hk]++
	}
	s.seen[k] = true
	if s.seenFile != nil {
		fmt.Fprintln(s.seenFile, k)
	}
	rec := Record{Time: time.Now().UTC(), Session: s.session, Detector: f.Detector, Name: f.Name, Risk: f.Risk.String(), Confidence: int(f.Confidence),
		MessageID: f.MessageID, URL: f.URL, Host: f.Host, Param: f.Param, Evidence: f.Evidence, OtherInfo: f.OtherInfo, CWE: f.CWE, Data: f.Data}
	s.recorded++
	if s.stdout != nil {
		s.stdout.Encode(rec)
	}
	if err := s.openOut(); err == nil && s.out != nil {
		b, _ := json.Marshal(rec)
		b = append(b, '\n')
		if n, err := s.out.Write(b); err == nil {
			s.outSize += int64(n)
		}
		if s.outSize > findingsMax {
			s.rotate()
		}
	}
	s.mu.Unlock()
	if s.api == nil || f.MessageID <= 0 {
		return
	}
	select {
	case s.queue <- f:
	default:
		s.mu.Lock()
		s.dropped++
		s.mu.Unlock()
	}
}

// Stats returns counters for the log. dropped counts findings that were not
// raised in ZAP (the queue was full) or not recorded at all (the limits).
func (s *Sink) Stats() (recorded, raised, dropped, queued int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recorded, s.raised, s.dropped + s.capped, len(s.queue)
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

// RaiseLoop sends queued findings to ZAP, at most perMin a minute.
func (s *Sink) RaiseLoop(ctx context.Context) {
	if s.api == nil {
		return
	}
	interval := time.Minute / time.Duration(max(1, s.perMin))
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		var f detect.Finding
		select {
		case <-ctx.Done():
			return
		case f = <-s.queue:
		}
		for attempt := 0; attempt < 3; attempt++ {
			cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			_, err := s.api.AddAlert(cctx, s.alertText(f))
			cancel()
			if err == nil {
				s.mu.Lock()
				s.raised++
				s.mu.Unlock()
				break
			}
			if err == zapapi.ErrNotExist {
				break // the message went with a rotated session
			}
			log.Printf("raising %q on message %d: %v", f.Name, f.MessageID, err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Duration(attempt+1) * 5 * time.Second):
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// Close flushes files.
func (s *Sink) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seenFile != nil {
		s.seenFile.Close()
	}
	if s.out != nil {
		s.out.Close()
	}
}
