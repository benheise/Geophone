package main

// The egress guard is a small forward proxy on loopback that ZAP uses as its
// upstream proxy. ZAP does not verify the certificates of the servers it
// connects to (CVE-2022-27820), and re-signs whatever it receives with the
// root CA the browser trusts. The guard closes that gap and two others:
//
//   - It verifies every origin certificate (chain, expiry, hostname) against
//     the system roots plus ZAP_TLS_CA_FILE, except for hosts listed in
//     ZAP_TLS_SKIP_VERIFY. A failure becomes a 502 page naming the reason, so
//     the browser fails closed instead of showing a padlock.
//   - It caps every response at ZAP_MAX_RESPONSE_MB after decoding, so neither
//     a large download nor a compression bomb can exhaust ZAP's heap. It asks
//     origins for gzip only and decodes it here; encodings it cannot decode
//     are refused rather than passed to ZAP. WebSocket messages from origins
//     get the same cap, applied at the frame header (wsLimiter).
//   - It is a clean HTTP client: hop-by-hop headers are dropped, HTTP/2 is
//     used where the origin offers it. Everything else the browser asked for
//     reaches the site as it was (rewriteOutbound).
//
// ZAP accepts any certificate from its upstream proxy, so the guard presents
// one ephemeral self-signed certificate, generated in memory at start. Its
// key never touches disk. By default the guard does not restrict
// destinations: anything ZAP may reach, it may reach (the proxy is meant for
// the LAN as well). ZAP_EGRESS_PUBLIC_ONLY refuses addresses that are not
// public (publicOnly), and ZAP_EGRESS_READ_ONLY every method but GET and HEAD
// (RoundTrip).

import (
	"bufio"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// GuardAddrFile records the guard's loopback address for the healthcheck.
var GuardAddrFile = os.TempDir() + "/zap-egress-guard.addr"

// Guard is the egress guard. Start it with StartGuard.
type Guard struct {
	Addr     string // 127.0.0.1:port
	maxBody  int64
	inflight *budget
	skip     []*regexp.Regexp
	readOnly bool

	verified *http.Transport
	insecure *http.Transport
	proxy    *httputil.ReverseProxy
	cert     tls.Certificate

	outer   *http.Server
	inner   *http.Server
	tunnels *chanListener
	origins *originLog // nil unless ZAP_SHARE_DIR is set
	down    chan error // a server that ended although nobody closed the guard
}

type ctxKey int

const authorityKey ctxKey = 1

// refusal is a response the guard declines to pass on.
type refusal struct{ msg string }

func (r *refusal) Error() string { return r.msg }

var (
	errTooLarge = errors.New("response body exceeds ZAP_MAX_RESPONSE_MB")
	errBusy     = errors.New("in-flight limit (ZAP_MAX_INFLIGHT_MB) still reached after waiting")
)

// budgetWait is how long a response waits for in-flight room before the
// guard gives up on it.
var budgetWait = time.Minute

// stallGrace is how long a response waits for in-flight room before the guard
// drops the response that made the least progress in that time. Without it, a
// page could fill the budget with responses that stop just under the cap and
// then trickle, and every other site's responses would wait out budgetWait
// and fail for as long as the page stayed open.
var stallGrace = 5 * time.Second

// holder is one response (or WebSocket connection) the budget accounts for.
type holder struct {
	held    int64
	mark    int64  // held when the current wait began
	host    string // for the log
	cancel  func() // aborts it; nil: cannot be dropped
	waiting bool   // blocked in acquire: it has bytes to pass and no room
	evicted bool
}

// budget bounds the bytes of all responses the guard is still passing to
// ZAP. ZAP holds each response in memory until it is complete, so this bounds
// what a page can make ZAP buffer at once, however many requests it opens:
// responses beyond the budget wait instead of piling up. The oldest active
// response that holds anything may always continue, so streams that each hold
// part of the budget cannot wait on one another for ever; the overshoot is at
// most one response. When something has waited stallGrace, one holder is
// dropped to make room (see stalledLocked).
type budget struct {
	mu      sync.Mutex
	used    int64
	max     int64
	wake    chan struct{}
	next    uint64
	active  map[uint64]*holder
	waiters int
	sampled time.Time // when the holders' marks were taken; zero: no wait in progress
}

func newBudget(max int64) *budget {
	return &budget{max: max, wake: make(chan struct{}), active: map[uint64]*holder{}}
}

// register starts accounting for one response and returns its ticket.
// cancel aborts the response; the budget calls it to drop a stalled one.
func (b *budget) register(host string, cancel func()) uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.next++
	b.active[b.next] = &holder{host: host, cancel: cancel}
	return b.next
}

// oldestLocked returns the oldest response that holds part of the budget.
// One that holds nothing (an idle WebSocket) blocks nobody and gets no
// privilege.
func (b *budget) oldestLocked() uint64 {
	var min uint64
	for id, h := range b.active {
		if h.held > 0 && (min == 0 || id < min) {
			min = id
		}
	}
	return min
}

// markLocked records what every holder holds now, to measure progress from.
func (b *budget) markLocked() {
	for _, h := range b.active {
		h.mark = h.held
	}
	b.sampled = time.Now()
}

// stalledLocked picks the holder to drop for a waiter. Idle holders come
// first: they passed nothing since the marks were taken and are not waiting
// for room themselves, so the origin has stopped sending. Otherwise the one
// holding the most, which frees the most room and is what a page that parks
// responses just under the cap looks like. The oldest holder is only dropped
// when idle (it never waits, so it is either moving or stalled).
func (b *budget) stalledLocked(waiter uint64) *holder {
	oldest := b.oldestLocked()
	idle := func(h *holder) bool { return !h.waiting && h.held == h.mark }
	var pick *holder
	for id, h := range b.active {
		if id == waiter || h.evicted || h.cancel == nil || h.held == 0 || id == oldest && !idle(h) {
			continue
		}
		if pick == nil || idle(h) && !idle(pick) || idle(h) == idle(pick) && h.held > pick.held {
			pick = h
		}
	}
	return pick
}

// acquire accounts n more bytes to a response, waiting for room if the
// budget is full. It returns false when the response should be aborted: no
// room after budgetWait, or the response was dropped to make room.
func (b *budget) acquire(id uint64, n int64) bool {
	deadline := time.Now().Add(budgetWait)
	waiting := false
	defer func() {
		if waiting {
			b.mu.Lock()
			if h := b.active[id]; h != nil {
				h.waiting = false
			}
			b.waiters--
			if b.waiters == 0 {
				b.sampled = time.Time{}
			}
			b.mu.Unlock()
		}
	}()
	for {
		b.mu.Lock()
		h := b.active[id]
		if h == nil || h.evicted {
			b.mu.Unlock()
			return false
		}
		if b.used+n <= b.max || id == b.oldestLocked() {
			b.used += n
			h.held += n
			b.mu.Unlock()
			return true
		}
		if !waiting {
			waiting = true
			h.waiting = true
			b.waiters++
		}
		if b.sampled.IsZero() {
			b.markLocked()
		}
		var drop *holder
		grace := stallGrace - time.Since(b.sampled)
		if grace <= 0 {
			if drop = b.stalledLocked(id); drop != nil {
				drop.evicted = true
			}
			b.markLocked()
			grace = stallGrace
		}
		wake := b.wake
		b.mu.Unlock()
		if drop != nil {
			logf("egress guard: dropped a response from %s to make room: others had waited %s for ZAP_MAX_INFLIGHT_MB", drop.host, stallGrace)
			drop.cancel()
		}
		left := time.Until(deadline)
		if left <= 0 {
			return false
		}
		if grace < left {
			left = grace
		}
		t := time.NewTimer(left)
		select {
		case <-wake:
			t.Stop()
		case <-t.C:
		}
	}
}

// release frees n bytes a response no longer makes ZAP hold (a WebSocket
// message that is complete) without ending its accounting.
func (b *budget) release(id uint64, n int64) {
	b.mu.Lock()
	if h := b.active[id]; h != nil {
		if n > h.held {
			n = h.held
		}
		h.held -= n
		b.used -= n
		b.wakeLocked()
	}
	b.mu.Unlock()
}

// wakeLocked lets the responses waiting in acquire look again. A waiter
// counts itself in waiters before it reads wake, under the same lock, so
// with none there is nobody to wake and no channel to replace (a WebSocket
// otherwise allocated one for every message it carried).
func (b *budget) wakeLocked() {
	if b.waiters > 0 {
		close(b.wake)
		b.wake = make(chan struct{})
	}
}

// done ends accounting for a response and frees what it held.
func (b *budget) done(id uint64) {
	b.mu.Lock()
	if h := b.active[id]; h != nil {
		delete(b.active, id)
		b.used -= h.held
		b.wakeLocked()
	}
	b.mu.Unlock()
}

// SkipVerifyRegex turns a ZAP_TLS_SKIP_VERIFY entry into a regex matched
// against the lower-case host name (no port). A domain covers itself and its
// subdomains; an IP address matches exactly; re:<regex> must match up to the
// end of the name, whether or not it ends with $: anyone can register a name
// that only begins like one of yours (nas1.home.attacker.example).
func SkipVerifyRegex(item string) (string, error) {
	if strings.HasPrefix(item, "re:") {
		re := strings.TrimPrefix(item, "re:")
		if _, err := regexp.Compile(re); err != nil || re == "" {
			return "", fmt.Errorf("ZAP_TLS_SKIP_VERIFY: invalid regex %q", re)
		}
		re = "(?:" + re + ")$"
		rx, err := regexp.Compile(re)
		if err != nil {
			return "", fmt.Errorf("ZAP_TLS_SKIP_VERIFY: invalid regex %q", item)
		}
		if name := strangerMatched(rx); name != "" {
			return "", fmt.Errorf("ZAP_TLS_SKIP_VERIFY: %q would turn verification off everywhere (it even matches %s); set ZAP_EGRESS_GUARD=off instead if you really mean that", item, name)
		}
		return re, nil
	}
	d := strings.ToLower(strings.TrimPrefix(item, "*."))
	if ip := net.ParseIP(strings.Trim(d, "[]")); ip != nil {
		return "^" + regexp.QuoteMeta(ip.String()) + "$", nil
	}
	if !hostnameRule.MatchString(d) {
		return "", fmt.Errorf("ZAP_TLS_SKIP_VERIFY: %q is not a domain, IP address or re:<regex>", item)
	}
	return `^(?:.*\.)?` + regexp.QuoteMeta(d) + `$`, nil
}

// rootPool returns the system roots plus any certificates in extraFile.
func rootPool(extraFile string) (*x509.CertPool, int, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if extraFile == "" {
		return pool, 0, nil
	}
	data, err := os.ReadFile(extraFile)
	if err != nil {
		return nil, 0, fmt.Errorf("ZAP_TLS_CA_FILE: %w", err)
	}
	n := 0
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, 0, fmt.Errorf("ZAP_TLS_CA_FILE: %w", err)
		}
		pool.AddCert(cert)
		n++
	}
	if n == 0 {
		return nil, 0, fmt.Errorf("ZAP_TLS_CA_FILE %s holds no certificates", extraFile)
	}
	return pool, n, nil
}

func guardCert() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "Geophone egress guard"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// publicOnly is a net.Dialer Control function: it refuses a connection to an
// address that is not public. It sees the address actually dialled, after
// name resolution, so a name that resolves to a private address (or changes
// its answer between a check and the connection) is refused too.
func publicOnly(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !publicAddr(ip) {
		return &refusal{fmt.Sprintf("the destination address %s is not a public address, and ZAP_EGRESS_PUBLIC_ONLY is set.", host)}
	}
	return nil
}

var nonPublic = func() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		"64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "fec0::/10",
	} {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

// publicAddr reports whether ip is a globally routable unicast address. An
// IPv4 address carried inside an IPv6 one (IPv4-mapped, NAT64, 6to4) is
// judged as that IPv4 address.
func publicAddr(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if ip.Is6() {
		b := ip.As16()
		switch {
		case netip.MustParsePrefix("64:ff9b::/96").Contains(ip):
			return publicAddr(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
		case netip.MustParsePrefix("2002::/16").Contains(ip):
			return publicAddr(netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}))
		}
	}
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func newTransport(pool *x509.CertPool, skipVerify, public bool) *http.Transport {
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	if public {
		dialer.Control = publicOnly
	}
	return &http.Transport{
		Proxy:                  nil,
		DialContext:            dialer.DialContext,
		ForceAttemptHTTP2:      true,
		MaxIdleConns:           256,
		MaxIdleConnsPerHost:    16,
		IdleConnTimeout:        90 * time.Second,
		TLSHandshakeTimeout:    20 * time.Second,
		ExpectContinueTimeout:  time.Second,
		MaxResponseHeaderBytes: 1 << 20,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			RootCAs:            pool,
			InsecureSkipVerify: skipVerify, // #nosec G402 -- only for hosts the operator lists in ZAP_TLS_SKIP_VERIFY
		},
	}
}

// NewGuard builds a guard from the configuration without starting it.
func NewGuard(c *Config) (*Guard, error) {
	pool, _, err := rootPool(c.TLSCAFile)
	if err != nil {
		return nil, err
	}
	cert, err := guardCert()
	if err != nil {
		return nil, err
	}
	g := &Guard{
		down:     make(chan error, 2),
		maxBody:  int64(c.MaxResponseMB) << 20,
		inflight: newBudget(int64(c.MaxInflightMB) << 20),
		verified: newTransport(pool, false, c.PublicOnly),
		insecure: newTransport(pool, true, c.PublicOnly),
		readOnly: c.ReadOnly,
		cert:     cert,
	}
	for _, re := range c.SkipVerify {
		g.skip = append(g.skip, regexp.MustCompile(re))
	}
	if c.ShareDir != "" {
		if g.origins, err = openOriginLog(c.ShareDir); err != nil {
			return nil, fmt.Errorf("origins log in ZAP_SHARE_DIR: %w", err)
		}
	}
	g.proxy = &httputil.ReverseProxy{
		Rewrite:        rewriteOutbound,
		Transport:      g,
		FlushInterval:  -1,
		BufferPool:     &copyBuffers,
		ModifyResponse: g.checkResponse,
		ErrorHandler:   g.errorPage,
		ErrorLog:       log.New(io.Discard, "", 0),
	}
	return g, nil
}

// copyBufferLen is the size httputil.ReverseProxy copies a response with.
const copyBufferLen = 32 << 10

// copyBufferPool lends httputil.ReverseProxy its copy buffers. Without a
// pool it allocates one for every response it passes on.
type copyBufferPool struct{ pool sync.Pool }

var copyBuffers copyBufferPool

func (p *copyBufferPool) Get() []byte {
	if b, ok := p.pool.Get().(*[copyBufferLen]byte); ok {
		return b[:]
	}
	return make([]byte, copyBufferLen)
}

func (p *copyBufferPool) Put(b []byte) {
	if cap(b) >= copyBufferLen {
		p.pool.Put((*[copyBufferLen]byte)(b[:copyBufferLen]))
	}
}

// rewriteOutbound prepares the request the guard sends to a site.
func rewriteOutbound(pr *httputil.ProxyRequest) {
	// The transport then asks for gzip itself and decodes it, so the
	// decoded size is what the cap measures.
	pr.Out.Header.Del("Accept-Encoding")
	// No WebSocket extensions (ZAP offers none; this keeps it so): with
	// permessage-deflate a frame's length says nothing about what it
	// inflates to.
	pr.Out.Header.Del("Sec-WebSocket-Extensions")
	// ZAP names the port in every request it hands its upstream proxy, the
	// default one included, and that would go out as "Host: example.com:80".
	// A browser never sends the default port (RFC 9110, section 7.2), and
	// applications that compare Host with their own address treat the two
	// as different: WordPress answers such a request with a redirect to the
	// same URL, without end.
	pr.Out.Host = withoutDefaultPort(pr.Out.URL.Scheme, pr.Out.Host)
	// ReverseProxy is written for a proxy in front of a server: before it
	// calls this it drops every query parameter it can't parse (one with a
	// ";" or a stray "%") and the forwarding headers it got. This proxy
	// stands in front of a browser, and passes on what the browser asked for:
	// fonts.googleapis.com/css2?family=Roboto:wght@400;700&display=swap is an
	// ordinary request.
	pr.Out.URL.RawQuery = pr.In.URL.RawQuery
	for _, k := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
		if v, ok := pr.In.Header[k]; ok {
			pr.Out.Header[k] = v
		}
	}
}

// withoutDefaultPort drops ":80" from an http authority and ":443" from an
// https one. Any other port, and an IPv6 literal, is left as it is.
func withoutDefaultPort(scheme, authority string) string {
	host, port, err := net.SplitHostPort(authority)
	if err != nil {
		return authority
	}
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return authority
}

// StartGuard listens on a random loopback port and serves until Close.
func StartGuard(c *Config) (*Guard, error) {
	g, err := NewGuard(c)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	g.Addr = ln.Addr().String()
	problems := log.New(serverLog{}, "", 0)
	g.tunnels = newChanListener(ln.Addr())
	g.inner = &http.Server{
		Handler:           http.HandlerFunc(g.serveTunnel),
		ReadHeaderTimeout: time.Minute,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          problems,
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			if t, ok := conn.(*tunnelConn); ok {
				return context.WithValue(ctx, authorityKey, t.authority)
			}
			return ctx
		},
	}
	g.outer = &http.Server{
		Handler:           http.HandlerFunc(g.serveProxy),
		ReadHeaderTimeout: time.Minute,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          problems,
	}
	serve := func(s *http.Server, l net.Listener) {
		if err := s.Serve(l); !errors.Is(err, http.ErrServerClosed) {
			g.down <- err
		}
	}
	go serve(g.inner, g.tunnels)
	go serve(g.outer, ln)
	_ = writeFileAtomic(GuardAddrFile, []byte(g.Addr+"\n"), 0o644)
	return g, nil
}

// serverLog passes on what net/http's servers report: a panic in a handler,
// with its stack, or connections that can't be accepted. Each line becomes a
// log line of its own.
type serverLog struct{}

func (serverLog) Write(p []byte) (int, error) {
	for line := range strings.Lines(string(p)) {
		logf("egress guard: %s", strings.TrimRight(line, "\r\n"))
	}
	return len(p), nil
}

// Close stops the guard.
func (g *Guard) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = g.outer.Shutdown(ctx)
	_ = g.inner.Shutdown(ctx)
	g.tunnels.Close()
	if g.origins != nil {
		g.origins.Close()
	}
	_ = os.Remove(GuardAddrFile)
}

func (g *Guard) skipVerify(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, re := range g.skip {
		if re.MatchString(host) {
			return true
		}
	}
	return false
}

// RoundTrip sends a request with the verifying transport, or the
// non-verifying one for hosts in ZAP_TLS_SKIP_VERIFY. With
// ZAP_EGRESS_READ_ONLY it sends GET and HEAD only: this is the one place that
// sees the method of every request, those inside TLS included.
func (g *Guard) RoundTrip(req *http.Request) (*http.Response, error) {
	if g.readOnly && req.Method != http.MethodGet && req.Method != http.MethodHead {
		return nil, &refusal{fmt.Sprintf("the method is %s, and ZAP_EGRESS_READ_ONLY is set: only GET and HEAD are passed on.", req.Method)}
	}
	skip := req.URL.Scheme == "https" && g.skipVerify(req.URL.Hostname())
	t := g.verified
	if skip {
		t = g.insecure
	}
	if g.origins == nil {
		return t.RoundTrip(req)
	}
	var remote connAddr
	trace := &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) {
		if i.Conn != nil {
			remote.set(i.Conn.RemoteAddr())
		}
	}}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	resp, err := t.RoundTrip(req)
	g.origins.observe(req, resp, err, remote.get(), skip)
	return resp, err
}

// serveProxy handles what ZAP sends to its upstream proxy: CONNECT for HTTPS,
// absolute-form requests for plain HTTP.
func (g *Guard) serveProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		g.connect(w, r)
		return
	}
	if r.URL.Scheme != "http" || r.URL.Host == "" {
		http.Error(w, "Geophone egress guard: expected a proxy request", http.StatusBadRequest)
		return
	}
	g.proxy.ServeHTTP(w, r)
}

// connect accepts every CONNECT, then terminates TLS from ZAP and serves the
// requests inside the tunnel. Errors are reported per request, inside the
// tunnel: ZAP mishandles a refused CONNECT (it fails with an internal error).
func (g *Guard) connect(w http.ResponseWriter, r *http.Request) {
	authority := r.Host
	if _, _, err := net.SplitHostPort(authority); err != nil {
		http.Error(w, "Geophone egress guard: CONNECT needs host:port", http.StatusBadRequest)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "Geophone egress guard: cannot tunnel", http.StatusInternalServerError)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		conn.Close()
		return
	}
	var raw net.Conn = conn
	if brw != nil && brw.Reader.Buffered() > 0 {
		raw = &bufferedConn{Conn: conn, r: brw.Reader}
	}
	tlsConn := tls.Server(raw, &tls.Config{
		Certificates: []tls.Certificate{g.cert},
		NextProtos:   []string{"http/1.1"},
		MinVersion:   tls.VersionTLS12,
	})
	if !g.tunnels.Offer(&tunnelConn{Conn: tlsConn, authority: authority}) {
		tlsConn.Close()
	}
}

// serveTunnel handles a request that arrived inside a CONNECT tunnel.
func (g *Guard) serveTunnel(w http.ResponseWriter, r *http.Request) {
	authority, _ := r.Context().Value(authorityKey).(string)
	if authority == "" {
		http.Error(w, "Geophone egress guard: no tunnel", http.StatusBadRequest)
		return
	}
	r.URL.Scheme = "https"
	r.URL.Host = authority
	g.proxy.ServeHTTP(w, r)
}

// checkResponse refuses what ZAP must not see: bodies over the cap and
// encodings the guard cannot decode. It decodes gzip and deflate that the
// transport left encoded, so the cap always counts decoded bytes.
func (g *Guard) checkResponse(resp *http.Response) error {
	// What the budget closes to abort a response. Never a decoder put in
	// front of it below: another goroutine may be inside the decoder's Read.
	wire := resp.Body
	if resp.StatusCode == http.StatusSwitchingProtocols {
		return g.checkUpgrade(resp)
	}
	if resp.Request != nil && resp.Request.Method == http.MethodHead ||
		resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified {
		return nil
	}
	// Every Content-Encoding header counts, not only the first: with
	// "identity" then "gzip" the body is gzip, and passing it on as it is
	// would cap its encoded size, not what it decodes to.
	enc := strings.ToLower(strings.TrimSpace(strings.Join(resp.Header.Values("Content-Encoding"), ",")))
	switch enc {
	case "", "identity":
		if resp.ContentLength > g.maxBody {
			resp.Body.Close()
			return &refusal{fmt.Sprintf("the response is %d MiB, over the %d MiB limit (ZAP_MAX_RESPONSE_MB). ZAP buffers whole responses in memory; fetch large files outside the proxied container.",
				resp.ContentLength>>20, g.maxBody>>20)}
		}
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(resp.Body)
		if err != nil {
			resp.Body.Close()
			return &refusal{"the gzip-encoded response could not be decoded: " + err.Error()}
		}
		resp.Body = &decodedBody{Reader: zr, orig: resp.Body}
		g.markDecoded(resp)
	case "deflate":
		br := bufio.NewReader(resp.Body)
		var dr io.Reader
		if h, err := br.Peek(2); err == nil && h[0]&0x0f == 8 && (int(h[0])<<8|int(h[1]))%31 == 0 {
			zr, err := zlib.NewReader(br)
			if err != nil {
				resp.Body.Close()
				return &refusal{"the deflate-encoded response could not be decoded: " + err.Error()}
			}
			dr = zr
		} else {
			dr = flate.NewReader(br)
		}
		resp.Body = &decodedBody{Reader: dr, orig: resp.Body}
		g.markDecoded(resp)
	default:
		resp.Body.Close()
		return &refusal{fmt.Sprintf("the server sent Content-Encoding %q, which was not requested and which the guard cannot decode to check its size.", enc)}
	}
	resp.Body = &capReader{rc: resp.Body, left: g.maxBody, host: hostOf(resp.Request), budget: g.inflight,
		ticket: g.inflight.register(hostOf(resp.Request), func() { wire.Close() })}
	return nil
}

// checkUpgrade handles a 101. Only WebSocket is passed on, through wsLimiter:
// ZAP allocates a frame's declared length as soon as it reads the frame
// header, and joins the fragments of a message in memory, so one frame header
// is enough to exhaust its heap unless the guard checks frames first.
func (g *Guard) checkUpgrade(resp *http.Response) error {
	if resp.Request == nil || !strings.EqualFold(resp.Request.Header.Get("Upgrade"), "websocket") {
		resp.Body.Close()
		return &refusal{"the server switched protocols although the request did not ask for that."}
	}
	if !strings.EqualFold(strings.TrimSpace(resp.Header.Get("Upgrade")), "websocket") {
		resp.Body.Close()
		return &refusal{fmt.Sprintf("the server switched protocols to %q, which the guard cannot check; only WebSocket is passed on.", resp.Header.Get("Upgrade"))}
	}
	if resp.Header.Get("Sec-WebSocket-Extensions") != "" {
		resp.Body.Close()
		return &refusal{"the server chose a WebSocket extension that was not offered; with one, the guard cannot tell how large a message is."}
	}
	rwc, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		resp.Body.Close()
		return &refusal{"the WebSocket connection could not be taken over."}
	}
	host := hostOf(resp.Request)
	l := &wsLimiter{ReadWriteCloser: rwc, host: host, max: g.maxBody, budget: g.inflight}
	l.ticket = g.inflight.register(host, func() { rwc.Close() })
	resp.Body = l
	// ReverseProxy has checks of its own after this one (it refuses a protocol
	// name with a non-breaking space at its end, for example) and answers 502
	// when one fails, without closing the connection. The request's context
	// ends with the exchange, however it ends.
	context.AfterFunc(resp.Request.Context(), func() { l.Close() })
	return nil
}

func (g *Guard) markDecoded(resp *http.Response) {
	resp.Header.Del("Content-Encoding")
	resp.Header.Del("Content-Length")
	resp.ContentLength = -1
}

func hostOf(r *http.Request) string {
	if r == nil || r.URL == nil {
		return "?"
	}
	return r.URL.Host
}

// errorPage answers ZAP with a 502 that says why the guard did not fetch the
// page. Only the scheme and host are logged: paths and queries can carry
// tokens.
func (g *Guard) errorPage(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, context.Canceled) {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	target := r.URL.Scheme + "://" + r.URL.Host
	msg := describe(err)
	logf("egress guard: blocked %s %s: %s", r.Method, target, msg)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusBadGateway)
	fmt.Fprintf(w, "Geophone egress guard: %s was not fetched.\n\n%s\n", target, msg)
}

func describe(err error) string {
	var ref *refusal
	if errors.As(err, &ref) {
		return ref.msg
	}
	var verr *tls.CertificateVerificationError
	var unk x509.UnknownAuthorityError
	var host x509.HostnameError
	var inv x509.CertificateInvalidError
	switch {
	case errors.As(err, &host):
		return "certificate verification failed: " + host.Error()
	case errors.As(err, &unk):
		return "certificate verification failed: " + unk.Error() + ". For an internal CA set ZAP_TLS_CA_FILE; for a lab host set ZAP_TLS_SKIP_VERIFY."
	case errors.As(err, &inv):
		return "certificate verification failed: " + inv.Error()
	case errors.As(err, &verr):
		return "certificate verification failed: " + verr.Err.Error()
	}
	return err.Error()
}

// capReader passes at most left bytes, then fails, which aborts the
// response to ZAP mid-stream instead of letting it buffer without limit.
// Every byte it passes is counted against the shared in-flight budget until
// the response is closed.
type capReader struct {
	rc       io.ReadCloser
	left     int64
	host     string
	exceeded bool
	budget   *budget
	ticket   uint64
	once     sync.Once
}

func (c *capReader) Read(p []byte) (int, error) {
	if c.exceeded {
		return 0, errTooLarge
	}
	if int64(len(p)) > c.left+1 {
		p = p[:c.left+1]
	}
	n, err := c.rc.Read(p)
	if int64(n) > c.left {
		c.exceeded = true
		logf("egress guard: cut off a response from %s over the ZAP_MAX_RESPONSE_MB limit (after decoding)", c.host)
		n = int(c.left)
		err = errTooLarge
	}
	if n > 0 && c.budget != nil {
		if !c.budget.acquire(c.ticket, int64(n)) {
			logf("egress guard: gave up on a response from %s: %v", c.host, errBusy)
			return 0, errBusy
		}
	}
	c.left -= int64(n)
	return n, err
}

func (c *capReader) Close() error {
	c.once.Do(func() {
		if c.budget != nil {
			c.budget.done(c.ticket)
		}
	})
	return c.rc.Close()
}

// wsLimiter checks the WebSocket frames a server sends before ZAP reads them.
// It refuses a frame, by closing the connection before the frame's header is
// passed on, when the frame or the message it continues is larger than
// ZAP_MAX_RESPONSE_MB. A data frame's declared length is counted against the
// in-flight budget from its header (that is when ZAP allocates it) until its
// message is complete. ZAP also keeps an object for every frame of an
// unfinished message, so a message may have maxFragments frames at most, and
// each after the first counts fragmentCost bytes more against the budget: a
// message of nothing but empty frames made ZAP's memory grow without end. What
// ZAP sends to the server passes unchanged.
type wsLimiter struct {
	io.ReadWriteCloser
	host   string
	max    int64
	budget *budget
	ticket uint64

	hdr     []byte // header bytes of the frame being read, not yet passed on
	payload int64  // payload bytes of the current frame still to come
	fin     bool   // the current frame ends its message
	control bool   // the current frame is a control frame
	msg     int64  // declared bytes of the data message in progress
	frames  int64  // data frames of it so far
	out     []byte // checked bytes; those from off on are not yet returned
	off     int
	buf     []byte
	err     error
	once    sync.Once
	closed  atomic.Bool
}

const (
	maxFragments = 1 << 16
	fragmentCost = 128
)

// wsHeaderLen returns the full length of a frame header from its first two
// bytes.
func wsHeaderLen(b0, b1 byte) int {
	n := 2
	switch b1 & 0x7f {
	case 126:
		n += 2
	case 127:
		n += 8
	}
	if b1&0x80 != 0 {
		n += 4
	}
	return n
}

func (l *wsLimiter) refuse(format string, a ...any) {
	if l.closed.Load() { // by the browser, for example: nothing to report
		l.err = net.ErrClosed
		return
	}
	msg := fmt.Sprintf(format, a...)
	logf("egress guard: closed a WebSocket from %s: %s", l.host, msg)
	l.err = errors.New("WebSocket closed by the egress guard: " + msg)
}

// endMessage frees what a finished data message held.
func (l *wsLimiter) endMessage() {
	if !l.control && l.fin {
		l.budget.release(l.ticket, l.msg+max(0, l.frames-1)*fragmentCost)
		l.msg, l.frames = 0, 0
	}
}

// header checks a complete frame header and queues it to be passed on.
func (l *wsLimiter) header() {
	b0, b1 := l.hdr[0], l.hdr[1]
	var n uint64
	switch b1 & 0x7f {
	case 126:
		n = uint64(l.hdr[2])<<8 | uint64(l.hdr[3])
	case 127:
		for _, c := range l.hdr[2:10] {
			n = n<<8 | uint64(c)
		}
	default:
		n = uint64(b1 & 0x7f)
	}
	l.fin, l.control = b0&0x80 != 0, b0&0x08 != 0
	switch {
	case b0&0x70 != 0:
		l.refuse("a frame uses an extension that was not negotiated")
		return
	case l.control && (n > 125 || !l.fin):
		l.refuse("malformed control frame")
		return
	case n > uint64(l.max) || !l.control && int64(n) > l.max-l.msg:
		l.refuse("a message is over the %d MiB limit (ZAP_MAX_RESPONSE_MB)", l.max>>20)
		return
	case !l.control && l.frames >= maxFragments:
		l.refuse("a message is split into more than %d frames", maxFragments)
		return
	}
	if !l.control {
		cost := int64(n)
		if l.frames > 0 {
			cost += fragmentCost
		}
		if cost > 0 && !l.budget.acquire(l.ticket, cost) {
			l.refuse("%v", errBusy)
			return
		}
		l.msg += int64(n)
		l.frames++
	}
	l.payload = int64(n)
	l.out = append(l.out, l.hdr...)
	l.hdr = l.hdr[:0]
	if l.payload == 0 {
		l.endMessage()
	}
}

// feed checks bytes from the server and queues what may be passed on.
func (l *wsLimiter) feed(p []byte) {
	for len(p) > 0 && l.err == nil {
		if l.payload > 0 {
			n := int64(len(p))
			if n > l.payload {
				n = l.payload
			}
			l.out = append(l.out, p[:n]...)
			p = p[n:]
			if l.payload -= n; l.payload == 0 {
				l.endMessage()
			}
			continue
		}
		need := 2
		if len(l.hdr) >= 2 {
			need = wsHeaderLen(l.hdr[0], l.hdr[1])
		}
		take := need - len(l.hdr)
		if take > len(p) {
			take = len(p)
		}
		l.hdr = append(l.hdr, p[:take]...)
		p = p[take:]
		if len(l.hdr) >= 2 && len(l.hdr) == wsHeaderLen(l.hdr[0], l.hdr[1]) {
			l.header()
		}
	}
}

func (l *wsLimiter) Read(p []byte) (int, error) {
	for l.off == len(l.out) {
		if l.err != nil {
			return 0, l.err
		}
		if len(l.buf) < len(p) {
			l.buf = make([]byte, len(p))
		}
		// Start again at the front of out: slicing it forward instead
		// (out = out[n:]) gave away its capacity, and every read then
		// allocated a new array.
		l.out, l.off = l.out[:0], 0
		n, err := l.ReadWriteCloser.Read(l.buf[:len(p)])
		l.feed(l.buf[:n])
		if err != nil && l.err == nil {
			l.err = err
		}
	}
	n := copy(p, l.out[l.off:])
	l.off += n
	return n, nil
}

func (l *wsLimiter) Close() error {
	l.closed.Store(true)
	l.once.Do(func() { l.budget.done(l.ticket) })
	return l.ReadWriteCloser.Close()
}

type decodedBody struct {
	io.Reader
	orig io.Closer
}

func (d *decodedBody) Close() error {
	if c, ok := d.Reader.(io.Closer); ok {
		c.Close()
	}
	return d.orig.Close()
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

type tunnelConn struct {
	net.Conn
	authority string
}

// chanListener feeds tunnel connections to the inner HTTP server.
type chanListener struct {
	addr   net.Addr
	conns  chan net.Conn
	done   chan struct{}
	closer sync.Once
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{addr: addr, conns: make(chan net.Conn), done: make(chan struct{})}
}

func (l *chanListener) Offer(c net.Conn) bool {
	select {
	case l.conns <- c:
		return true
	case <-l.done:
		return false
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.closer.Do(func() { close(l.done) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return l.addr }
