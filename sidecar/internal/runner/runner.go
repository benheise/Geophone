// Package runner follows ZAP's history and the egress guard's origins log,
// runs the detectors and enrichment, and raises what they find in ZAP.
package runner

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/benheise/geophone/sidecar/internal/detect"
	"github.com/benheise/geophone/sidecar/internal/enrich"
	"github.com/benheise/geophone/sidecar/internal/har"
	"github.com/benheise/geophone/sidecar/internal/tephra"
	"github.com/benheise/geophone/sidecar/internal/zapapi"
)

// Config is the sidecar's configuration (see main.go for the variables).
type Config struct {
	ZAPAddr      string
	ShareDir     string
	DataDir      string
	FilesDir     string // pinned data files and the fingerprint database
	Online       bool
	NVDKey       string
	Detectors    map[string]bool // nil: all
	Poll         time.Duration
	MaxBody      int
	MaxHAR       int64
	AlertsPerMin int
	AlertPrefix  string
	Heartbeat    string
	// CVEPlugins are the ZAP scan rules whose alerts get KEV and EPSS
	// context (enrich.Config.AlertPlugins; nil: Retire.js only).
	CVEPlugins map[string]bool
	// MaxPerHost caps the findings of one detector for one site in a
	// session (0: the default).
	MaxPerHost int
}

// AllDetectors lists every detector name, for SIDECAR_DETECTORS.
var AllDetectors = []string{"tech", "tephra", "secrets", "leaks", "jwt", "oauth", "cors", "bigip", "params", "exposure", "refs", "js-endpoints", "favicon", "takeover", "tls", "cdn", "enrich"}

func (c *Config) on(name string) bool { return c.Detectors == nil || c.Detectors[name] }

// Set holds the detectors built from the data files.
type Set struct {
	Message []detect.Detector
	Origin  []detect.OriginDetector
	Enrich  *enrich.Enricher
}

func lookupCNAME(ctx context.Context, host string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return net.DefaultResolver.LookupCNAME(ctx, host)
}

// hmacKey returns the key secrets are fingerprinted with, creating it on
// first use. It never leaves the data directory.
func hmacKey(dir string) ([]byte, error) {
	if dir == "" {
		k := make([]byte, 32)
		_, err := rand.Read(k)
		return k, err
	}
	p := filepath.Join(dir, "hmac.key")
	if b, err := os.ReadFile(p); err == nil && len(b) >= 32 {
		return b, nil
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return k, os.WriteFile(p, k, 0o600)
}

// Build loads the data files and makes the enabled detectors.
func Build(c *Config) (*Set, error) {
	s := &Set{}
	var cname func(context.Context, string) (string, error)
	if c.Online {
		cname = lookupCNAME
	}
	file := func(n string) string { return filepath.Join(c.FilesDir, n) }
	if c.on("tech") {
		db, err := detect.LoadTechDB(file("technologies.json"))
		if err != nil {
			return nil, err
		}
		s.Message = append(s.Message, &detect.TechDetector{DB: db})
	}
	if c.on("tephra") {
		lib, err := tephra.Default()
		if err != nil {
			return nil, err
		}
		s.Message = append(s.Message, detect.NewTephraDetector(lib))
	}
	var secrets *detect.SecretsDetector
	if c.on("secrets") || c.on("leaks") {
		rules, err := detect.LoadSecretRules(file("gitleaks.toml"))
		if err != nil {
			return nil, err
		}
		key, err := hmacKey(c.DataDir)
		if err != nil {
			return nil, err
		}
		if c.on("secrets") {
			secrets = &detect.SecretsDetector{Rules: rules, HMACKey: key}
			s.Message = append(s.Message, secrets)
		}
		if c.on("leaks") {
			s.Message = append(s.Message, detect.NewLeaksDetector(rules, key))
		}
	}
	simple := map[string]detect.Detector{
		"jwt": detect.JWTDetector{}, "oauth": detect.OAuthDetector{}, "cors": detect.CORSDetector{}, "bigip": detect.BigIPDetector{},
		"params": detect.ParamsDetector{}, "exposure": detect.ExposureDetector{}, "refs": detect.ReferencesDetector{},
		"js-endpoints": detect.JSEndpointsDetector{Secrets: secrets}, "favicon": detect.FaviconDetector{},
	}
	for _, n := range AllDetectors {
		if d, ok := simple[n]; ok && c.on(n) {
			s.Message = append(s.Message, d)
		}
	}
	if c.on("takeover") {
		db, err := detect.LoadTakeoverDB(file("fingerprints.json"))
		if err != nil {
			return nil, err
		}
		s.Message = append(s.Message, detect.TakeoverDetector{DB: db, LookupCNAME: cname})
	}
	if c.on("tls") {
		s.Origin = append(s.Origin, detect.TLSDetector{})
	}
	if c.on("cdn") {
		r, err := detect.LoadCDNRanges(file("sources_data.json"))
		if err != nil {
			return nil, err
		}
		s.Origin = append(s.Origin, detect.CDNDetector{Ranges: r, LookupCNAME: cname})
	}
	if c.on("enrich") {
		dir := ""
		if c.DataDir != "" {
			dir = filepath.Join(c.DataDir, "cache")
		}
		s.Enrich = enrich.New(enrich.Config{Dir: dir, Online: c.Online, NVDKey: c.NVDKey, AlertPlugins: c.CVEPlugins, UserAgent: "geophone-sidecar (+https://github.com/benheise/Geophone)"})
	}
	return s, nil
}

// Inspect runs every detector over a message. Findings are passed on when
// all detectors are done, with the secret values any of them found removed
// (detect.Finding.Scrub): a token in the URL is in every finding's URL.
func (s *Set) Inspect(ctx context.Context, m *detect.Message, emit detect.Emit) {
	var found []detect.Finding
	for _, d := range s.Message {
		inspect(ctx, d, m, func(f detect.Finding) {
			f.Shorten()
			found = append(found, f)
		})
	}
	mask := m.Mask()
	for i := range found {
		found[i].Scrub(mask)
		emit(found[i])
	}
}

// Mask returns the mask for the secrets the detectors find in a message.
func (s *Set) Mask(ctx context.Context, m *detect.Message) *detect.Mask {
	for _, d := range s.Message {
		if _, dns := d.(detect.TakeoverDetector); !dns {
			inspect(ctx, d, m, func(detect.Finding) {})
		}
	}
	return m.Mask()
}

// inspect runs one detector. A panic in it is logged, so that one bad
// detector or message can't stop the sidecar.
func inspect(ctx context.Context, d detect.Detector, m *detect.Message, emit detect.Emit) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("detector %s panicked on message %d (%s): %v", d.Name(), m.ID, m.Host(), r)
		}
	}()
	d.Inspect(ctx, m, emit)
}

// --------------------------------------------------------------- runner --

type hostMsg struct {
	id   int
	at   time.Time
	url  string
	mask *detect.Mask // for a token in the host's name
}

type pendingOrigin struct {
	o     detect.Origin
	since time.Time
}

type Runner struct {
	c    *Config
	api  *zapapi.Client
	set  *Set
	sink *Sink

	// Only the poll loop touches these.
	st           state
	saved        string // state.json as this process last wrote it
	stateTrouble repeated
	opened       bool               // a session was opened in this process
	checked      bool               // the history was checked since ZAP last failed to answer
	lastCheck    time.Time          // and when
	careful      int                // up to which message begin is asked
	unreadable   int                // failed tries at the next message
	readable     int                // a later one that ZAP could give (skippable)
	look, list   pacer              // for messages after a gap (laterMessage)
	alerts       pacer              // for ZAP's alerts
	maskTries    int                // failed tries at the message of the next one (inspectAlert)
	later        pacer              // for those left for later
	hosts        map[string]hostMsg // scheme://host:port -> newest message
	pending      []pendingOrigin
	origins      *os.File
	originsRd    *bufio.Reader
	messages     int
	lastSummary  time.Time
	lastBeat     time.Time

	// Shared with the enrichment loop.
	started    time.Time
	gate       *enrichGate
	enrichQ    chan lookup
	unfinished []lookup // cut off when the sidecar stopped
	feedsTried atomic.Bool
}

func New(c *Config, set *Set) *Runner {
	api := zapapi.New(c.ZAPAddr, filepath.Join(c.ShareDir, "api-key"), filepath.Join(c.ShareDir, "zap-root-ca.crt"), c.MaxHAR)
	api.MaxString = har.MaxString(c.MaxBody)
	sink := NewSink(c.DataDir, c.AlertPrefix, c.AlertsPerMin, api)
	if c.MaxPerHost > 0 {
		sink.setLimits(c.MaxPerHost)
	}
	return &Runner{c: c, api: api, set: set, sink: sink,
		look:   pacer{least: c.Poll, most: time.Minute, share: 20},
		list:   pacer{least: time.Minute, most: 30 * time.Minute, share: 50},
		alerts: pacer{least: c.Poll, most: 30 * time.Minute, share: 20},
		later:  pacer{least: time.Minute, most: 30 * time.Minute, share: 20},
		hosts:  map[string]hostMsg{}, gate: newEnrichGate(), enrichQ: make(chan lookup, 2000), started: time.Now()}
}

// Run polls until ctx ends.
func (r *Runner) Run(ctx context.Context) error {
	if r.c.Heartbeat != "" {
		os.Remove(r.c.Heartbeat) // the last run's says nothing about this one
	}
	r.loadState()
	var trouble repeated
	for {
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		v, err := r.api.Version(cctx)
		cancel()
		if err == nil {
			log.Printf("connected to ZAP %s at %s", v, r.c.ZAPAddr)
			break
		}
		if ctx.Err() != nil {
			return nil
		}
		trouble.log("waiting for ZAP at %s: %v%s", r.c.ZAPAddr, err, closedHint(err))
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(5 * time.Second):
		}
	}
	trouble.over()
	r.lastSummary = time.Now()

	var others sync.WaitGroup
	others.Go(func() { r.sink.RaiseLoop(ctx) })
	others.Go(func() { r.enrichLoop(ctx) })
	defer func() {
		others.Wait() // they use the sink
		r.saveLookups()
		r.saveState()
		r.sink.Close()
	}()
	t := time.NewTicker(r.c.Poll)
	defer t.Stop()
	for {
		err := r.tick(ctx)
		switch {
		case ctx.Err() != nil:
			return nil
		case err != nil:
			trouble.log("poll: %s", oneLine(err))
		case trouble.over():
			log.Print("poll: ZAP answers again")
		}
		r.summary()
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// alive marks that ZAP answered, for the healthcheck.
func (r *Runner) alive() {
	now := time.Now()
	if r.c.Heartbeat == "" || now.Sub(r.lastBeat) < 15*time.Second {
		return
	}
	if os.Chtimes(r.c.Heartbeat, now, now) != nil && os.WriteFile(r.c.Heartbeat, nil, 0o600) != nil {
		return
	}
	r.lastBeat = now
}

// summary logs what was done, every fifteen minutes.
func (r *Runner) summary() {
	if time.Since(r.lastSummary) < 15*time.Minute {
		return
	}
	rec, raised, dropped, queued := r.sink.Stats()
	if r.messages > 0 || rec > 0 {
		log.Printf("%d messages inspected, %d findings recorded, %d raised in ZAP, %d queued, %d left out (alert queue or disk full, or a limit per site or session)", r.messages, rec, raised, queued, dropped)
	}
	r.lastSummary = time.Now()
}

// tick reads what is new in ZAP and in the guard's log.
func (r *Runner) tick(ctx context.Context) error {
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	loc, err := r.api.SessionLocation(cctx)
	cancel()
	if err != nil {
		r.checked = false // ZAP may come back with another history
		return err
	}
	if !r.opened || loc != r.st.Session {
		r.openSession(loc)
	}
	if !r.checked || time.Since(r.lastCheck) > 10*time.Minute {
		if err := r.checkHistory(ctx); err != nil {
			return fmt.Errorf("history: %w", err)
		}
		r.careful = min(r.careful, r.st.LastID+perPoll) // it can have gone back
		if !r.checked {
			r.look.now()
			r.list.now()
			r.alerts.now()
			r.loadLookups()
		}
		r.checked, r.lastCheck = true, time.Now()
	}
	errM := r.pollMessages(ctx)
	if errM == nil {
		r.alive()
	}
	errA := r.pollAlerts(ctx)
	for _, err := range []error{errM, errA} {
		if err != nil && !zapapi.Answered(err) {
			r.checked = false
		}
	}
	errO := r.pollOrigins(ctx)
	r.saveState()
	return errors.Join(errM, errA, errO)
}

// ------------------------------------------------------------- origins ---

// pollOrigins reads new lines of the guard's origins log. The launcher
// renames a full log to origins.jsonl.1 and starts a new one; the open file
// follows the rename, so its tail is read before switching.
func (r *Runner) pollOrigins(ctx context.Context) error {
	if len(r.set.Origin) == 0 {
		return nil
	}
	p := filepath.Join(r.c.ShareDir, "origins.jsonl")
	if r.origins == nil {
		f, err := os.Open(p)
		if err != nil {
			if os.IsNotExist(err) {
				return nil // the guard is off, or nothing yet
			}
			return err
		}
		fi, err := f.Stat()
		if err != nil {
			f.Close()
			return err
		}
		if inode(fi) != r.st.OriginsInode || r.st.OriginsOff > fi.Size() {
			r.st.OriginsOff = 0
		}
		if _, err := f.Seek(r.st.OriginsOff, io.SeekStart); err != nil {
			f.Close()
			return err
		}
		r.st.OriginsInode = inode(fi)
		r.origins, r.originsRd = f, bufio.NewReaderSize(f, 64<<10)
	}
	// A log that has another name by now is complete: this reads the rest of
	// it, and the next poll the new one.
	fi, err := os.Stat(p)
	cur, _ := r.origins.Stat()
	r.readOrigins()
	if err == nil && cur != nil && !os.SameFile(fi, cur) {
		r.origins.Close()
		r.origins, r.st.OriginsInode, r.st.OriginsOff = nil, 0, 0
	}
	r.flushOrigins(ctx)
	return nil
}

func (r *Runner) readOrigins() {
	for {
		line, err := r.originsRd.ReadBytes('\n')
		if err != nil {
			// A partial last line: rewind so it's read whole next time.
			if len(line) > 0 {
				r.origins.Seek(r.st.OriginsOff, io.SeekStart)
				r.originsRd.Reset(r.origins)
			}
			return
		}
		r.st.OriginsOff += int64(len(line))
		var o detect.Origin
		if json.Unmarshal(line, &o) != nil || o.Host == "" {
			continue
		}
		r.pending = append(r.pending, pendingOrigin{o: o, since: time.Now()})
	}
}

// flushOrigins inspects origin records once ZAP has a message for the site
// to attach findings to. The guard logs before ZAP stores the message, so
// records wait up to ten minutes.
func (r *Runner) flushOrigins(ctx context.Context) {
	keep := r.pending[:0]
	for _, p := range r.pending {
		h, ok := r.hosts[p.o.Key()]
		switch {
		case ok:
			for _, d := range r.set.Origin {
				d.InspectOrigin(ctx, &p.o, h.id, h.url, func(f detect.Finding) {
					f.MessageTime = h.at
					f.Scrub(h.mask)
					r.sink.Emit(f)
				})
			}
		case time.Since(p.since) < 10*time.Minute:
			keep = append(keep, p)
		}
	}
	if len(keep) > 10000 {
		keep = append([]pendingOrigin(nil), keep[len(keep)-10000:]...)
	}
	r.pending = keep
}

// ------------------------------------------------------------- scan-har --

// ScanHAR runs the message detectors (and enrichment) over a HAR file and
// writes findings to w as JSON lines.
func ScanHAR(ctx context.Context, set *Set, path string, maxBody int, w io.Writer) (int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	var l har.Log
	if err := json.Unmarshal(b, &l); err != nil {
		return 0, fmt.Errorf("%s: %w", path, err)
	}
	sink := NewSink("", "", 0, nil)
	sink.stdout = json.NewEncoder(w)
	if err := sink.SetSession(path); err != nil {
		return 0, err
	}
	var trouble repeated
	if set.Enrich != nil {
		if err := set.Enrich.Refresh(ctx); err != nil {
			trouble.log("enrichment feeds: %s", oneLine(err))
		}
	}
	n := 0
	for i := range l.Log.Entries {
		e := &l.Log.Entries[i]
		if e.Response.Status == 0 {
			continue
		}
		m, err := e.Message(maxBody)
		if err != nil {
			log.Printf("entry %d: %v", i, err)
			continue
		}
		if m.ID == 0 {
			m.ID = i + 1
		}
		n++
		set.Inspect(ctx, m, func(f detect.Finding) {
			sink.Emit(f)
			if f.Detector == "tech" && set.Enrich != nil {
				if err := set.Enrich.Component(ctx, f, sink.Emit); err != nil && !enrich.IsOffline(err) {
					trouble.log("enrichment: %s", oneLine(err))
				}
			}
		})
	}
	return n, nil
}
