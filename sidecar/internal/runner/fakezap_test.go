package runner

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/benheise/geophone/sidecar/internal/detect"
	"github.com/benheise/geophone/sidecar/internal/enrich"
)

// fakeZAP serves the part of ZAP's API the sidecar uses, the way Geophone
// does: over TLS with a certificate for "zap" from a CA in the share
// directory, with the API key in a header. It answers as ZAP 2.17.1 does.
type fakeZAP struct {
	srv   *httptest.Server
	share string

	mu      sync.Mutex
	away    bool // connections and requests get no answer
	missed  int  // how many did not
	session string
	msgs    map[int]string // ID -> HAR entry, "!code" for an error, "!cut" for an answer cut short
	missing func()         // if set, is called once, when a message was asked for that is not there
	urls    map[int]string // of the messages in ZAP's list
	alerts  []string       // JSON objects, in the order of their IDs
	added   []addedAlert   // alerts raised through the API
	refuse  map[string]int // alert name or path -> HTTP status to answer with
	hold    chan struct{}  // if set, an alert is answered when it is closed
	before  func()         // if set, is called once, before an alert is added
	asked   map[string]int // requests by path, and "har:ID"
	clock   time.Time
}

type addedAlert struct {
	session string // the session ZAP was on
	id      int    // the message, and its URL
	url     string
	name    string
}

func newFakeZAP(t *testing.T) *fakeZAP {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "zap"}, DNSNames: []string{"zap"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)

	z := &fakeZAP{share: t.TempDir(), refuse: map[string]int{}, asked: map[string]int{}, clock: time.Date(2026, 12, 24, 1, 0, 0, 0, time.UTC)}
	z.newSession("/s/w52")
	z.srv = httptest.NewUnstartedServer(http.HandlerFunc(z.serve))
	z.srv.Listener = door{z.srv.Listener, z}
	z.srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	z.srv.StartTLS()
	t.Cleanup(z.srv.Close)
	os.WriteFile(filepath.Join(z.share, "api-key"), []byte("k1\n"), 0o600)
	os.WriteFile(filepath.Join(z.share, "zap-root-ca.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o644)
	return z
}

// door lets nobody in while ZAP is away. If ZAP hung up only when a request
// has arrived, Go's HTTP client could send the request again and again, on a
// new connection each time, until ZAP is back, and the sidecar would see none
// of it.
type door struct {
	net.Listener
	z *fakeZAP
}

func (d door) Accept() (net.Conn, error) {
	for {
		c, err := d.Listener.Accept()
		closed := false
		d.z.do(func() {
			if closed = err == nil && d.z.away; closed {
				d.z.missed++
			}
		})
		if !closed {
			return c, err
		}
		c.Close()
	}
}

// do changes the fake while it is serving.
func (z *fakeZAP) do(f func()) {
	z.mu.Lock()
	defer z.mu.Unlock()
	f()
}

// newSession is what ZAP does when it starts a session: another location (or
// the same one), message IDs from 1, no alerts.
func (z *fakeZAP) newSession(loc string) {
	z.do(func() { z.session, z.msgs, z.urls, z.alerts = loc, map[int]string{}, map[int]string{}, nil })
}

// restart is ZAP going away, for long enough that the sidecar sees it, and
// coming back after change.
func (z *fakeZAP) restart(t *testing.T, change func()) {
	t.Helper()
	z.do(func() { z.away, z.missed = true, 0 })
	eventually(t, "polls without an answer", func() (enough bool) {
		z.do(func() { enough = z.missed >= 20 }) // each poll tries up to four times
		return enough
	})
	change()
	z.do(func() { z.away = false })
}

func (z *fakeZAP) message(id int, rawurl, mime, body string) {
	z.do(func() { z.store(id, rawurl, mime, body) })
}

// store is message for functions that z calls while it is serving.
func (z *fakeZAP) store(id int, rawurl, mime, body string) {
	z.clock = z.clock.Add(time.Second) // no two messages have the same time
	b, _ := json.Marshal(body)
	u, _ := json.Marshal(rawurl)
	z.msgs[id] = fmt.Sprintf(`{"startedDateTime":%q,"request":{"method":"GET","url":%s,"headers":[]},`+
		`"response":{"status":200,"headers":[{"name":"Content-Type","value":%q}],"content":{"size":%d,"mimeType":%q,"text":%s}},`+
		`"_zapMessageId":"%d","_zapMessageType":"1"}`, z.clock.Format("2006-01-02T15:04:05.000-07:00"), u, mime, len(body), mime, b, id)
	z.urls[id] = rawurl
}

// placeholder adds a node of ZAP's site tree: it takes an ID, but the list of
// messages leaves it out.
func (z *fakeZAP) placeholder(id int) {
	z.do(func() {
		z.msgs[id] = fmt.Sprintf(`{"startedDateTime":"1970-01-01T00:00:00.000+00:00","request":{"method":"GET","url":"http://a.example/dir","headers":[]},`+
			`"response":{"status":0,"headers":[],"content":{"size":0,"mimeType":"","text":""}},"_zapMessageId":"%d","_zapMessageType":"0"}`, id)
	})
}

func zapAlert(id int, plugin, message, rawurl, other string) string {
	b, _ := json.Marshal(map[string]any{"id": strconv.Itoa(id), "pluginId": plugin, "name": "Vulnerable JS Library", "url": rawurl, "param": "", "evidence": "jquery-1.8.1.min.js",
		"messageId": message, "description": "d", "other": other, "reference": "", "tags": map[string]string{}})
	return string(b)
}

// page cuts a list as ZAP does: start counts from 1, and 0 means the same.
func page(list []string, q url.Values) string {
	start, _ := strconv.Atoi(q.Get("start"))
	count, _ := strconv.Atoi(q.Get("count"))
	start = min(max(start, 1)-1, len(list))
	return strings.Join(list[start:min(len(list), start+count)], ",")
}

func (z *fakeZAP) serve(w http.ResponseWriter, r *http.Request) {
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.away {
		z.missed++
		panic(http.ErrAbortHandler)
	}
	z.asked[r.URL.Path]++
	if r.Host != "zap" || r.Header.Get("X-ZAP-API-Key") != "k1" {
		http.Error(w, `{"code":"bad_api_key","message":"Bad API Key"}`, http.StatusForbidden)
		return
	}
	if status := z.refuse[r.URL.Path]; status != 0 {
		http.Error(w, "refused by the test", status)
		return
	}
	notExist := func() { io.WriteString(w, `{"code":"does_not_exist","message":"Does Not Exist"}`) }
	q := r.URL.Query()
	switch r.URL.Path {
	case "/JSON/core/view/version/":
		io.WriteString(w, `{"version":"2.17.1"}`)
	case "/JSON/core/view/sessionLocation/":
		b, _ := json.Marshal(map[string]string{"sessionLocation": z.session})
		w.Write(b)
	case "/OTHER/core/other/messageHar/":
		id, _ := strconv.Atoi(q.Get("id"))
		z.asked["har:"+q.Get("id")]++
		switch e, ok := z.msgs[id]; {
		case !ok:
			notExist()
			if f := z.missing; f != nil {
				z.missing = nil
				f()
			}
		case e == "!cut":
			io.WriteString(w, `{"log":`)
			http.NewResponseController(w).Flush()
			panic(http.ErrAbortHandler)
		case strings.HasPrefix(e, "!"):
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintf(w, `{"code":%q,"message":"Internal Error"}`, e[1:])
		default:
			io.WriteString(w, `{"log":{"version":"1.2","creator":{"name":"ZAP","version":"2.17.1"},"entries":[`+e+`]}}`)
		}
	case "/JSON/core/view/numberOfMessages/":
		fmt.Fprintf(w, `{"numberOfMessages":"%d"}`, len(z.urls))
	case "/JSON/core/view/messages/":
		var list []string
		for _, id := range slices.Sorted(maps.Keys(z.urls)) {
			list = append(list, fmt.Sprintf(`{"id":"%d"}`, id))
		}
		io.WriteString(w, `{"messages":[`+page(list, q)+`]}`)
	case "/JSON/alert/view/alerts/":
		io.WriteString(w, `{"alerts":[`+page(z.alerts, q)+`]}`)
	case "/JSON/alert/action/addAlert/":
		r.ParseForm()
		name := r.PostForm.Get("name")
		if status := z.refuse[name]; status != 0 {
			z.asked["alert:"+name]++
			w.WriteHeader(status)
			io.WriteString(w, `{"code":"illegal_parameter","message":"Provided parameter has illegal or unrecognized value"}`)
			return
		}
		if z.before != nil {
			z.before()
			z.before = nil
		}
		id, _ := strconv.Atoi(r.PostForm.Get("messageId"))
		if _, ok := z.msgs[id]; !ok {
			notExist()
			return
		}
		z.added = append(z.added, addedAlert{z.session, id, z.urls[id], name})
		if hold := z.hold; hold != nil {
			z.mu.Unlock()
			<-hold
			z.mu.Lock()
		}
		fmt.Fprintf(w, `{"addAlert":"%d"}`, len(z.added))
	default:
		http.NotFound(w, r)
	}
}

func (z *fakeZAP) raised() []addedAlert {
	z.mu.Lock()
	defer z.mu.Unlock()
	return append([]addedAlert(nil), z.added...)
}

func (z *fakeZAP) requests(k string) int {
	z.mu.Lock()
	defer z.mu.Unlock()
	return z.asked[k]
}

// stub emits n Medium findings for each message, and records the messages it
// was given.
type stub struct {
	n   int
	mu  *sync.Mutex
	ids *[]int
}

func newStub(n int) stub { return stub{n, &sync.Mutex{}, &[]int{}} }

func (stub) Name() string { return "stub" }

func (d stub) Inspect(_ context.Context, m *detect.Message, emit detect.Emit) {
	d.mu.Lock()
	*d.ids = append(*d.ids, m.ID)
	d.mu.Unlock()
	for i := range d.n {
		f := detect.Base("stub", m, fmt.Sprint(i))
		f.Name, f.Risk = fmt.Sprintf("Stub %d about %s", i, m.URL.Hostname()), detect.Medium
		emit(f)
	}
}

func (d stub) seen() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return fmt.Sprint(*d.ids)
}

func testConfig(z *fakeZAP, data string) *Config {
	return &Config{ZAPAddr: strings.TrimPrefix(z.srv.URL, "https://"), ShareDir: z.share, DataDir: data, Poll: 10 * time.Millisecond, MaxBody: 4 << 20, MaxHAR: 64 << 20,
		AlertsPerMin: 60000, AlertPrefix: "Sidecar: ", Heartbeat: filepath.Join(data, ".heartbeat")}
}

// start runs a sidecar. The returned function stops it as docker stop does,
// and returns when it has ended; it can be called more than once.
func start(t *testing.T, c *Config, set *Set) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	r := New(c, set)
	go func() { r.Run(ctx); close(done) }()
	stop = func() {
		cancel()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			t.Error("the sidecar did not stop")
		}
	}
	t.Cleanup(stop)
	return stop
}

// eventually waits until ok returns true.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// polls waits until ZAP has been polled n more times.
func (z *fakeZAP) polls(t *testing.T, n int) {
	t.Helper()
	const path = "/JSON/core/view/sessionLocation/"
	n += z.requests(path)
	eventually(t, "more polls", func() bool { return z.requests(path) >= n })
}

func findings(data string) string {
	b, _ := os.ReadFile(filepath.Join(data, "findings.jsonl"))
	return string(b)
}

const kevFeed = `{"vulnerabilities":[{"cveID":"CVE-2020-11023","vulnerabilityName":"jQuery XSS","dateAdded":"2025-01-23","requiredAction":"Patch."}]}`

// offlineFeeds is an enricher that has a KEV feed in its cache and no
// network.
func offlineFeeds(t *testing.T, data string) *enrich.Enricher {
	t.Helper()
	cache := filepath.Join(data, "cache")
	if err := os.MkdirAll(cache, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cache, "kev.json"), []byte(kevFeed), 0o600); err != nil {
		t.Fatal(err)
	}
	return enrich.New(enrich.Config{Dir: cache})
}

// syncBuffer collects the log.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func captureLog(t *testing.T) *syncBuffer {
	b := &syncBuffer{}
	log.SetOutput(b)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return b
}
