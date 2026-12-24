package runner

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/benheise/geophone/sidecar/internal/detect"
	"github.com/benheise/geophone/sidecar/internal/enrich"
)

func records(t *testing.T, data string) (recs []Record) {
	t.Helper()
	d := json.NewDecoder(strings.NewReader(findings(data)))
	for {
		var r Record
		if err := d.Decode(&r); err == io.EOF || err == io.ErrUnexpectedEOF {
			return recs // the last line may be on its way
		} else if err != nil {
			t.Fatal(err)
		}
		recs = append(recs, r)
	}
}

// jquery finds jQuery 1.8.1 on every page.
type jquery struct{}

func (jquery) Name() string { return "tech" }
func (jquery) Inspect(_ context.Context, m *detect.Message, emit detect.Emit) {
	f := detect.Base("tech", m, "jquery@1.8.1")
	f.Name = "Technology Detected: jQuery"
	f.Data = map[string]any{"name": "jQuery", "version": "1.8.1", "cpe": []string{"cpe:2.3:a:jquery:jquery:1.8.1:*:*:*:*:*:*:*"}}
	emit(f)
}

// sources serves the feeds and the NVD; until up is set they fail.
func sources(t *testing.T) (e enrich.Endpoints, up *atomic.Bool) {
	up = &atomic.Bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !up.Load() {
			http.Error(w, "not yet", http.StatusServiceUnavailable)
			return
		}
		switch r.URL.Path {
		case "/kev":
			io.WriteString(w, kevFeed)
		case "/epss":
			var b bytes.Buffer
			zw := gzip.NewWriter(&b)
			io.WriteString(zw, "#model_version:x,score_date:2026-12-23T00:00:00Z\ncve,epss,percentile\nCVE-2020-11023,0.31,0.98\n")
			zw.Close()
			w.Write(b.Bytes())
		case "/nvd":
			io.WriteString(w, `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2020-11023","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"XSS"}],`+
				`"metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":6.1,"baseSeverity":"MEDIUM"}}]}}}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return enrich.Endpoints{KEV: srv.URL + "/kev", EPSS: srv.URL + "/epss", NVD: srv.URL + "/nvd", OSV: srv.URL + "/osv", EOL: srv.URL + "/eol/"}, up
}

func setTo[T any](t *testing.T, v *T, to T) {
	old := *v
	*v = to
	t.Cleanup(func() { *v = old })
}

// The feeds often fail at boot, before there is a network. They are tried
// again soon, and versions wait for them: rated without KEV, one under
// attack would stay "Medium" for the session.
func TestVersionsWaitForTheFeeds(t *testing.T) {
	logged := captureLog(t)
	setTo(t, &feedRetry, 5*time.Millisecond)
	z := newFakeZAP(t)
	z.message(1, "https://shop.example/", "text/html", "x")
	z.do(func() { z.alerts = []string{zapAlert(0, "10003", "1", "https://shop.example/", "CVE-2020-11023")} })
	data := t.TempDir()
	endpoints, up := sources(t)
	set := &Set{Message: []detect.Detector{jquery{}}, Enrich: enrich.New(enrich.Config{Dir: filepath.Join(data, "cache"), Online: true, NVDKey: "k", Endpoints: endpoints})}
	start(t, testConfig(z, data), set)
	eventually(t, "the detection", func() bool { return len(records(t, data)) == 1 })
	z.polls(t, 20)
	if recs := records(t, data); len(recs) != 1 {
		t.Errorf("rated before the feeds were there: %+v", recs)
	}
	if n := strings.Count(logged.String(), "enrichment feeds: "); n != 1 {
		t.Errorf("the failure was logged %d times:\n%s", n, logged)
	}
	up.Store(true)
	eventually(t, "the rating, and ZAP's alert", func() bool { return len(records(t, data)) == 4 })
	kev := 0
	for _, r := range records(t, data) {
		if r.Name == "Vulnerable Component: jQuery" && r.Risk != "High" {
			t.Errorf("rated %s", r.Risk)
		}
		if strings.HasPrefix(r.Name, "Known Exploited Vulnerability") {
			kev++
		}
	}
	if kev != 2 { // from the version, and from ZAP's alert
		t.Errorf("%d KEV findings in %+v", kev, records(t, data))
	}
}

// After half an hour without a feed, versions are rated with what there is.
func TestVersionsDoNotWaitForEver(t *testing.T) {
	setTo(t, &feedGrace, 200*time.Millisecond)
	z := newFakeZAP(t)
	z.message(1, "https://shop.example/", "text/html", "x")
	data := t.TempDir()
	endpoints, up := sources(t)
	up.Store(true)
	endpoints.EPSS += "-gone"
	set := &Set{Message: []detect.Detector{jquery{}}, Enrich: enrich.New(enrich.Config{Dir: filepath.Join(data, "cache"), Online: true, NVDKey: "k", Endpoints: endpoints})}
	start(t, testConfig(z, data), set)
	eventually(t, "the rating", func() bool { return strings.Contains(findings(data), "Vulnerable Component: jQuery") })
}

// Reaching the limit of lookups an hour is logged once, not for each version.
func TestLookupLimitIsLoggedOnce(t *testing.T) {
	logged := captureLog(t)
	setTo(t, &enrich.LookupsPerHour, 0)
	z := newFakeZAP(t)
	for i := 1; i <= 30; i++ {
		z.message(i, fmt.Sprintf("https://%d.example/", i), "text/html", "x")
	}
	data := t.TempDir()
	endpoints, up := sources(t)
	up.Store(true)
	set := &Set{Message: []detect.Detector{jquery{}}, Enrich: enrich.New(enrich.Config{Dir: filepath.Join(data, "cache"), Online: true, NVDKey: "k", Endpoints: endpoints})}
	r := New(testConfig(z, data), set)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	eventually(t, "the limit", func() bool { return strings.Contains(logged.String(), "lookup limit reached") })
	eventually(t, "all versions", func() bool { return len(records(t, data)) == 30 && len(r.enrichQ) == 0 })
	cancel()
	<-done
	if n := strings.Count(logged.String(), "enrichment:"); n != 2 { // the feeds' status is the other
		t.Errorf("%d lines about enrichment:\n%s", n, logged)
	}
}

// The versions of each host are counted, also if a site has had the names of
// two hosts hidden, one of its own and one that isn't.
func TestLookupsForHiddenHosts(t *testing.T) {
	logged := captureLog(t)
	data := t.TempDir()
	r := New(testConfig(newFakeZAP(t), data), &Set{Enrich: offlineFeeds(t, data)})
	defer r.sink.Close()
	const own, others = "h1x2.evil-site.example", "cdn7.static-shop.example"
	show := func(host string, versions int) (queued int) {
		before := len(r.enrichQ)
		for i := range versions {
			m := testMsg(1, "https://"+host+"/", "text/html", "")
			m.Hide(host)
			f := detect.Base("tech", m, fmt.Sprintf("jquery:3.%d.0", i))
			if f.Scrub(m.Mask()); strings.Contains(f.Host, host) {
				t.Fatalf("host %q", f.Host)
			}
			r.lookUp(f)
		}
		return len(r.enrichQ) - before
	}
	if n := show(own, enrichPerHost+5); n != enrichPerHost {
		t.Errorf("%d versions of one host are looked up", n)
	}
	q := r.enrichQ
	r.enrichQ = make(chan lookup) // full
	show(others, 1)
	r.enrichQ = q
	if n := show(others, 1); n != 1 {
		t.Errorf("%d versions of the other one are looked up", n)
	}
	if s := logged.String(); strings.Contains(s, own) || !strings.Contains(s, "https://[redacted]:443 showed more than 40") {
		t.Errorf("log:\n%s", s)
	}
}

// ZAP's own alerts are compared with the feeds once each, whatever happens
// to ZAP's list of them.
func TestZAPAlerts(t *testing.T) {
	z := newFakeZAP(t)
	for i := 1; i <= 3; i++ {
		z.message(i, fmt.Sprintf("https://%d.example/jquery.js", i), "application/javascript", "x")
	}
	z.do(func() {
		for i := range 2500 { // more than two pages
			z.alerts = append(z.alerts, zapAlert(i, "10020", "1", "https://1.example/", ""))
		}
		z.alerts = append(z.alerts, zapAlert(2500, "10003", "1", "https://1.example/jquery.js", "CVE-2020-11023"),
			zapAlert(2501, "-1", "1", "https://1.example/jquery.js", "CVE-2020-11023")) // one raised through the API
	})
	data := t.TempDir()
	set := &Set{Enrich: offlineFeeds(t, data)}
	stop := start(t, testConfig(z, data), set)
	hosts := func() (l []string) {
		for _, r := range records(t, data) {
			l = append(l, r.Host)
		}
		return l
	}
	eventually(t, "the first alert", func() bool { return len(hosts()) == 1 })
	eventually(t, "the position", func() bool { st := savedState(t, data); return st.AlertOffset == 2502 && st.NextAlert == 2502 })

	// The user deletes alerts; those that come later have new IDs.
	z.do(func() {
		z.alerts = append(z.alerts[2000:], zapAlert(2502, "10003", "2", "https://2.example/jquery.js", "CVE-2020-11023"))
	})
	eventually(t, "the alert after a deletion", func() bool { return len(hosts()) == 2 })
	stop()
	z.do(func() {
		z.alerts = []string{zapAlert(2503, "10003", "3", "https://3.example/jquery.js", "CVE-2020-11023")}
	})
	start(t, testConfig(z, data), &Set{Enrich: offlineFeeds(t, data)})
	eventually(t, "the alert after a restart", func() bool { return len(hosts()) == 3 })
	z.polls(t, 5)
	if got := fmt.Sprint(hosts()); got != "[https://1.example:443 https://2.example:443 https://3.example:443]" {
		t.Errorf("findings for %s", got)
	}
}

// secretInURL finds the value of a "key" parameter.
type secretInURL struct{}

func (secretInURL) Name() string { return "secrets" }
func (secretInURL) Inspect(_ context.Context, m *detect.Message, _ detect.Emit) {
	if v := m.URL.Query().Get("key"); v != "" {
		m.Hide(v)
	}
}

// originStub reports every origin.
type originStub struct{}

func (originStub) Name() string { return "tls" }
func (originStub) InspectOrigin(_ context.Context, o *detect.Origin, id int, url string, emit detect.Emit) {
	emit(detect.Finding{Detector: "tls", MessageID: id, URL: url, Host: o.Key(), Name: "Origin"})
}

// A secret in a page's URL must not be stored with what other detectors, the
// origin log and ZAP's own alerts say about the page.
func TestSecretsInURLsAreNotStored(t *testing.T) {
	const secret = "tok_R3v1ewOnlyNotARealT0ken9"
	z := newFakeZAP(t)
	z.message(1, "https://shop.example/a?key="+secret, "text/html", "x")
	z.do(func() {
		z.alerts = []string{zapAlert(0, "10003", "1", "https://shop.example/a?key="+secret, "CVE-2020-11023")}
	})
	data := t.TempDir()
	origin, err := json.Marshal(detect.Origin{Time: time.Now(), Scheme: "https", Host: "shop.example", Port: "443"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(z.share, "origins.jsonl"), append(origin, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	set := &Set{Message: []detect.Detector{newStub(1), secretInURL{}}, Origin: []detect.OriginDetector{originStub{}}, Enrich: offlineFeeds(t, data)}
	stop := start(t, testConfig(z, data), set)
	eventually(t, "three findings", func() bool { return len(records(t, data)) == 3 && len(z.raised()) == 3 })
	stop()
	for _, r := range records(t, data) {
		if r.URL != "https://shop.example/a?key=[redacted]" {
			t.Errorf("%s: %s", r.Name, r.URL)
		}
	}
	files, err := filepath.Glob(filepath.Join(data, "*"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range files {
		if b, _ := os.ReadFile(p); bytes.Contains(b, []byte(secret)) { // the cache is a directory
			t.Errorf("%s holds the secret", filepath.Base(p))
		}
	}
}

// online returns the detector jquery with an enricher that gets its data from
// sources.
func online(data string, e enrich.Endpoints) *Set {
	return &Set{Message: []detect.Detector{jquery{}}, Enrich: enrich.New(enrich.Config{Dir: filepath.Join(data, "cache"), Online: true, NVDKey: "k", Endpoints: e})}
}

// What a version was found to be in one history is found in the next as well.
func TestVersionsAreRatedInEachHistory(t *testing.T) {
	z := newFakeZAP(t)
	z.newSession("")
	data := t.TempDir()
	endpoints, up := sources(t)
	up.Store(true)
	set := online(data, endpoints)
	start(t, testConfig(z, data), set)
	eventually(t, "the feeds", set.Enrich.Complete)
	page := func(host string) { z.message(1, "https://"+host+"/", "text/html", "x") }
	page("shop.example")
	eventually(t, "3 findings", func() bool { return len(z.raised()) == 3 })
	for i, next := range []string{"", "/s/w1"} { // a new history under the same name, and another session
		z.restart(t, func() {
			z.newSession(next)
			page("shop.example")
		})
		eventually(t, "the same in a new history", func() bool { return len(z.raised()) == 3*(i+2) })
	}
}

// Versions that wait for the feeds when the sidecar stops are looked up when
// it is back, unless ZAP has a new history then.
func TestWaitingVersionsSurviveARestart(t *testing.T) {
	setTo(t, &feedRetry, 5*time.Millisecond)
	for _, same := range []bool{true, false} {
		z := newFakeZAP(t)
		z.message(1, "https://shop.example/", "text/html", "x")
		data := t.TempDir()
		endpoints, up := sources(t)
		stop := start(t, testConfig(z, data), online(data, endpoints))
		eventually(t, "the detection", func() bool { return len(records(t, data)) == 1 })
		eventually(t, "the position", func() bool { return savedState(t, data).LastID == 1 })
		stop()
		if !same {
			z.newSession("/s/w52")
			z.message(1, "https://other.example/", "text/html", "x")
		}
		up.Store(true)
		want := 3 // the version, its rating, KEV
		stop = start(t, testConfig(z, data), online(data, endpoints))
		if !same {
			want = 4
		}
		eventually(t, "the ratings", func() bool { return len(records(t, data)) == want })
		z.polls(t, 5)
		stop()
		for _, r := range records(t, data)[1:] {
			if other := r.Host == "https://other.example:443"; other == same {
				t.Errorf("same history: %v; %s about %s", same, r.Name, r.Host)
			}
		}
		if _, err := os.Stat(filepath.Join(data, "lookups.json")); !os.IsNotExist(err) {
			t.Errorf("lookups.json: %v", err)
		}
	}
}

// A lookup that failed, or found the queue full, is made when the version is
// seen again, and with newer feeds all are.
func TestLookupsAreMadeAgain(t *testing.T) {
	setTo(t, &lookupRetry, 0)
	var asked atomic.Int32
	nvd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		http.Error(w, "down", http.StatusInternalServerError)
	}))
	defer nvd.Close()
	data := t.TempDir()
	endpoints, up := sources(t)
	endpoints.NVD = nvd.URL
	r := New(testConfig(newFakeZAP(t), data), online(data, endpoints))
	defer r.sink.Close()
	see := func() {
		m := &detect.Message{ID: 1, URL: &url.URL{Scheme: "https", Host: "a.example"}}
		r.set.Message[0].Inspect(t.Context(), m, r.emit)
	}
	see()
	see()
	if n := len(r.enrichQ); n != 1 {
		t.Fatalf("queued %d times", n)
	}
	<-r.enrichQ
	q := r.enrichQ
	r.gate.reset()
	r.enrichQ = make(chan lookup) // full
	see()
	r.enrichQ = q
	see()
	if n := len(r.enrichQ); n != 1 {
		t.Fatalf("after the queue was full: queued %d times", n)
	}

	r.gate.admit("rated before", "x")
	up.Store(true) // before the loop: it tries again only after a minute
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { r.enrichLoop(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	eventually(t, "versions to be rated with the new feeds", func() bool { ok, _ := r.gate.admit("rated before", "x"); return ok })
	eventually(t, "a lookup", func() bool { see(); return asked.Load() > 0 })
	for i := range int32(3) {
		eventually(t, "another one after it failed", func() bool { see(); return asked.Load() > i+1 })
	}
}

// A lookup that is cut off when the sidecar stops is not lost.
func TestLookupCutOffAtAStop(t *testing.T) {
	asked := make(chan bool, 1)
	nvd := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		asked <- true
		<-r.Context().Done()
	}))
	defer nvd.Close()
	z := newFakeZAP(t)
	z.message(1, "https://shop.example/", "text/html", "x")
	data := t.TempDir()
	endpoints, up := sources(t)
	up.Store(true)
	hangs := endpoints
	hangs.NVD = nvd.URL
	stop := start(t, testConfig(z, data), online(data, hangs))
	<-asked
	eventually(t, "the position", func() bool { return savedState(t, data).LastID == 1 })
	stop()
	start(t, testConfig(z, data), online(data, endpoints))
	eventually(t, "the rating", func() bool { return strings.Contains(findings(data), "Vulnerable Component: jQuery") })
}
