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
//     are refused rather than passed to ZAP.
//   - It is a clean HTTP client: hop-by-hop headers are dropped, HTTP/2 is
//     used where the origin offers it.
//
// ZAP accepts any certificate from its upstream proxy, so the guard presents
// one ephemeral self-signed certificate, generated in memory at start. Its
// key never touches disk. The guard does not restrict destinations: anything
// ZAP may reach, it may reach (the proxy is meant for the LAN as well).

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
	"os"
	"regexp"
	"strings"
	"sync"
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

	verified *http.Transport
	insecure *http.Transport
	proxy    *httputil.ReverseProxy
	cert     tls.Certificate

	outer   *http.Server
	inner   *http.Server
	tunnels *chanListener
	origins *originLog // nil unless ZAP_SHARE_DIR is set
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

// budget bounds the bytes of all responses the guard is still passing to
// ZAP. ZAP holds each response in memory until it is complete, so this bounds
// what a page can make ZAP buffer at once, however many requests it opens:
// responses beyond the budget wait instead of piling up. The oldest active
// response may always continue, so streams that each hold part of the budget
// cannot wait on one another for ever; the overshoot is at most one response.
type budget struct {
	mu     sync.Mutex
	used   int64
	max    int64
	wake   chan struct{}
	next   uint64
	active map[uint64]struct{}
}

func newBudget(max int64) *budget {
	return &budget{max: max, wake: make(chan struct{}), active: map[uint64]struct{}{}}
}

// register starts accounting for one response and returns its ticket.
func (b *budget) register() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.next++
	b.active[b.next] = struct{}{}
	return b.next
}

func (b *budget) oldestLocked() uint64 {
	var min uint64
	for id := range b.active {
		if min == 0 || id < min {
			min = id
		}
	}
	return min
}

func (b *budget) acquire(id uint64, n int64) bool {
	deadline := time.Now().Add(budgetWait)
	for {
		b.mu.Lock()
		if b.used+n <= b.max || id == b.oldestLocked() {
			b.used += n
			b.mu.Unlock()
			return true
		}
		wake := b.wake
		b.mu.Unlock()
		left := time.Until(deadline)
		if left <= 0 {
			return false
		}
		t := time.NewTimer(left)
		select {
		case <-wake:
			t.Stop()
		case <-t.C:
		}
	}
}

// done ends accounting for a response and frees what it held.
func (b *budget) done(id uint64, held int64) {
	b.mu.Lock()
	delete(b.active, id)
	b.used -= held
	close(b.wake)
	b.wake = make(chan struct{})
	b.mu.Unlock()
}

// SkipVerifyRegex turns a ZAP_TLS_SKIP_VERIFY entry into a regex matched
// against the lower-case host name (no port). A domain covers itself and its
// subdomains; an IP address matches exactly; re:<regex> is used as given.
func SkipVerifyRegex(item string) (string, error) {
	if strings.HasPrefix(item, "re:") {
		re := strings.TrimPrefix(item, "re:")
		if _, err := regexp.Compile(re); err != nil || re == "" {
			return "", fmt.Errorf("ZAP_TLS_SKIP_VERIFY: invalid regex %q", re)
		}
		if re == ".*" || re == "^.*$" || re == ".+" {
			return "", fmt.Errorf("ZAP_TLS_SKIP_VERIFY: %q would turn verification off everywhere; set ZAP_EGRESS_GUARD=off instead if you really mean that", item)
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

func newTransport(pool *x509.CertPool, skipVerify bool) *http.Transport {
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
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
		maxBody:  int64(c.MaxResponseMB) << 20,
		inflight: newBudget(int64(c.MaxInflightMB) << 20),
		verified: newTransport(pool, false),
		insecure: newTransport(pool, true),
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
		ModifyResponse: g.checkResponse,
		ErrorHandler:   g.errorPage,
		ErrorLog:       log.New(io.Discard, "", 0),
	}
	return g, nil
}

// rewriteOutbound prepares the request the guard sends to a site.
func rewriteOutbound(pr *httputil.ProxyRequest) {
	// The transport then asks for gzip itself and decodes it, so the
	// decoded size is what the cap measures.
	pr.Out.Header.Del("Accept-Encoding")
	// ZAP names the port in every request it hands its upstream proxy, the
	// default one included, and that would go out as "Host: example.com:80".
	// A browser never sends the default port (RFC 9110, section 7.2), and
	// applications that compare Host with their own address treat the two
	// as different: WordPress answers such a request with a redirect to the
	// same URL, without end.
	pr.Out.Host = withoutDefaultPort(pr.Out.URL.Scheme, pr.Out.Host)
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
	quiet := log.New(io.Discard, "", 0)
	g.tunnels = newChanListener(ln.Addr())
	g.inner = &http.Server{
		Handler:           http.HandlerFunc(g.serveTunnel),
		ReadHeaderTimeout: time.Minute,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          quiet,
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
		ErrorLog:          quiet,
	}
	go func() { _ = g.inner.Serve(g.tunnels) }()
	go func() { _ = g.outer.Serve(ln) }()
	_ = writeFileAtomic(GuardAddrFile, []byte(g.Addr+"\n"), 0o644)
	return g, nil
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
// non-verifying one for hosts in ZAP_TLS_SKIP_VERIFY.
func (g *Guard) RoundTrip(req *http.Request) (*http.Response, error) {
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
	if resp.StatusCode == http.StatusSwitchingProtocols {
		return nil
	}
	if resp.Request != nil && resp.Request.Method == http.MethodHead ||
		resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified {
		return nil
	}
	enc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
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
	resp.Body = &capReader{rc: resp.Body, left: g.maxBody, host: hostOf(resp.Request), budget: g.inflight, ticket: g.inflight.register()}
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
	held     int64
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
		c.held += int64(n)
	}
	c.left -= int64(n)
	return n, err
}

func (c *capReader) Close() error {
	c.once.Do(func() {
		if c.budget != nil {
			c.budget.done(c.ticket, c.held)
		}
	})
	return c.rc.Close()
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
