package runner

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/benheise/geophone/sidecar/internal/detect"
	"github.com/benheise/geophone/sidecar/internal/enrich"
)

// feedEvery is how often the KEV and EPSS feeds are refreshed (each is
// downloaded once a day). After a failure the wait is feedRetry, and twice as
// long each time after that. For feedGrace after the start, versions and
// ZAP's alerts wait for both feeds: what is rated without them is rated too
// low. A lookup that failed is made again when the version is seen after
// lookupRetry.
var (
	feedEvery   = 6 * time.Hour
	feedRetry   = time.Minute
	feedGrace   = 30 * time.Minute
	lookupRetry = 10 * time.Minute
)

// lookup is a technology finding whose version is to be looked up.
type lookup struct {
	era int // the history that it is from (Sink.Era)
	f   detect.Finding
}

// The versions that are still to be looked up when the sidecar stops are kept
// for its next start: they can be half an hour's.
type savedLookups struct {
	Session  string           `json:"session"`
	Findings []detect.Finding `json:"findings"`
}

func (r *Runner) saveLookups() {
	left := savedLookups{Session: r.st.Session}
	era := r.sink.Era()
	for _, l := range append(r.unfinished, r.waitingLookups()...) {
		if l.era == era {
			left.Findings = append(left.Findings, l.f)
		}
	}
	if len(left.Findings) == 0 || r.c.DataDir == "" {
		return
	}
	b, err := json.Marshal(left)
	if err == nil {
		err = os.WriteFile(r.lookupsFile(), b, 0o600)
	}
	if err != nil {
		log.Printf("enrichment: %d versions that wait for a lookup can't be kept: %v", len(left.Findings), err)
	}
}

func (r *Runner) waitingLookups() (list []lookup) {
	for len(r.enrichQ) > 0 {
		list = append(list, <-r.enrichQ)
	}
	return list
}

// loadLookups takes up what saveLookups has left, once ZAP is known to have
// the same history still.
func (r *Runner) loadLookups() {
	if r.set.Enrich == nil || r.c.DataDir == "" {
		return
	}
	b, err := os.ReadFile(r.lookupsFile())
	if err != nil {
		return
	}
	os.Remove(r.lookupsFile())
	var left savedLookups
	if json.Unmarshal(b, &left) != nil || left.Session != r.st.Session || r.st.LastID == 0 {
		return
	}
	for _, f := range left.Findings {
		r.lookUp(f)
	}
}

func (r *Runner) lookupsFile() string { return filepath.Join(r.c.DataDir, "lookups.json") }

// feedsSettled reports whether findings can be rated: with both feeds, or
// with what there is.
func (r *Runner) feedsSettled() bool {
	return r.feedsTried.Load() && (r.set.Enrich.Complete() || !r.set.Enrich.Online() || time.Since(r.started) >= feedGrace)
}

// emit sends a finding to the sink, and a technology finding with a version
// to enrichment as well.
func (r *Runner) emit(f detect.Finding) {
	r.sink.Emit(f)
	if f.Detector != "tech" || r.set.Enrich == nil {
		return
	}
	if v, _ := f.Data["version"].(string); v != "" {
		r.lookUp(f)
	}
}

// lookUp queues a technology finding for enrichment.
func (r *Runner) lookUp(f detect.Finding) {
	host, _ := f.Unscrubbed()
	ok, over := r.gate.admit(host, f.Key)
	if over {
		log.Printf("enrichment: %s showed more than %d component versions; no more are looked up for it for now", detect.CleanText(f.Host), enrichPerHost)
	}
	if !ok {
		return
	}
	select {
	case r.enrichQ <- lookup{r.sink.Era(), f}:
	default:
		r.gate.retry(host, f.Key, 0)
	}
}

// enrichLoop keeps the feeds fresh and looks up the versions the detectors
// find.
func (r *Runner) enrichLoop(ctx context.Context) {
	if r.set.Enrich == nil {
		return
	}
	var trouble, limited repeated
	wait := feedRetry
	due := time.NewTimer(0)
	defer due.Stop()
	grace := time.NewTimer(feedGrace)
	defer grace.Stop()
	for {
		queue := r.enrichQ
		if !r.feedsSettled() {
			queue = nil
		}
		select {
		case <-ctx.Done():
			return
		case <-grace.C: // look again whether the queue can move
		case <-due.C:
			before := r.set.Enrich.Status()
			ok := r.refreshFeeds(ctx, &trouble)
			r.feedsTried.Store(true)
			if ok || r.set.Enrich.Status() != before {
				// Versions seen again are rated again, with the new data.
				r.gate.reset()
				limited.over()
			}
			if ok {
				wait = feedRetry
				due.Reset(feedEvery)
			} else {
				due.Reset(wait)
				wait = min(2*wait, feedEvery)
			}
			if n := r.set.Enrich.Prune(); n > 0 {
				log.Printf("enrichment: %d old cached lookups deleted", n)
			}
		case l := <-queue:
			cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
			err := r.set.Enrich.Component(cctx, l.f, func(f detect.Finding) { r.sink.EmitIn(l.era, f) })
			cancel()
			host, _ := l.f.Unscrubbed()
			switch {
			case ctx.Err() != nil:
				r.unfinished = append(r.unfinished, l)
			case err == nil, enrich.IsOffline(err):
			case enrich.IsLimited(err):
				limited.log("enrichment: lookup limit reached: the versions come from pages, so at most %d answers an hour are fetched; the rest are looked up when they are seen again", enrich.LookupsPerHour)
				r.gate.retry(host, l.f.Key, lookupRetry)
			default:
				trouble.log("enrichment: %s", oneLine(err))
				r.gate.retry(host, l.f.Key, lookupRetry)
			}
		}
	}
}

// refreshFeeds loads what is new in the feeds, and reports whether there is
// nothing left to try again soon.
func (r *Runner) refreshFeeds(ctx context.Context, trouble *repeated) bool {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	before := r.set.Enrich.Status()
	err := r.set.Enrich.Refresh(cctx)
	switch {
	case ctx.Err() != nil:
		return true
	case !r.set.Enrich.Online() && !r.set.Enrich.Ready():
		log.Printf("enrichment: offline, and no KEV or EPSS feed cached in %s yet; versions and ZAP's CVE alerts are not enriched", filepath.Join(r.c.DataDir, "cache"))
		return true
	case err != nil:
		trouble.log("enrichment feeds: %s", oneLine(err))
	case trouble.over():
		log.Print("enrichment feeds: up to date again")
	}
	if s := r.set.Enrich.Status(); s != before {
		log.Printf("enrichment: %s", s)
	}
	return err == nil || !r.set.Enrich.Online()
}

// enrichPerHost is how many component versions of one site are looked up
// between feed refreshes (six hours).
var enrichPerHost = 40

// enrichGate decides which technology findings are looked up. A page chooses
// the versions it shows (a script URL is enough), and each new one is a
// request to OSV or the NVD and a cache file. So a site gets enrichPerHost
// versions looked up between feed refreshes; the enricher also limits
// lookups per hour and deletes old cache files.
type enrichGate struct {
	mu      sync.Mutex
	done    map[string]time.Time // site and version -> when to look it up again; zero: not before a reset
	perHost map[string]int
}

func newEnrichGate() *enrichGate {
	g := &enrichGate{}
	g.reset()
	return g
}

func (g *enrichGate) reset() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.done, g.perHost = map[string]time.Time{}, map[string]int{}
}

// admit reports whether to look the finding up, and whether its site has
// just gone over the limit (to log it once).
func (g *enrichGate) admit(host, key string) (ok, over bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	k := host + "|" + key
	if again, seen := g.done[k]; seen {
		if again.IsZero() || time.Now().Before(again) {
			return false, false
		}
		g.done[k] = time.Time{}
		return true, false
	}
	if g.perHost[host] >= enrichPerHost {
		over = g.perHost[host] == enrichPerHost
		g.perHost[host]++
		return false, over
	}
	if len(g.done) >= 20000 {
		clear(g.done)
	}
	g.done[k] = time.Time{}
	g.perHost[host]++
	return true, false
}

// retry lets a lookup that failed be tried again when the version is seen
// after a while.
func (g *enrichGate) retry(host, key string, after time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.done[host+"|"+key]; ok {
		g.done[host+"|"+key] = time.Now().Add(after)
	}
}
