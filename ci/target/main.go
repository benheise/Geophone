// Test target for ci/smoke-test.sh. HTTP on 8080; HTTPS (HTTP/2 capable) on
// 8443 and 9443 with a certificate for "target" from a test CA generated at
// start, printed to the log and served at /test-ca.pem, so ZAP's egress
// guard can be told to
// trust it. Three more HTTPS ports must be refused by the guard: 8444 is
// self-signed, 8445 is for the wrong name, 8446 has expired. 8080 also
// serves a gzip bomb, oversized bodies, an unrequested encoding, a header
// echo and a WebSocket echo. Responses trip well-known passive scan rules:
// missing security headers, a cookie without HttpOnly/Secure/SameSite, Server
// and X-Powered-By version leaks, a private IP, a suspicious comment, an old
// jQuery (Retire.js), technology fingerprints (Technology Detection), a JPEG
// with GPS coordinates in its Exif data (Image Location and Privacy Scanner)
// and an error page that names a server path (Full Path Disclosure). The page
// also carries a long base64 string and the requests come without Fetch
// Metadata headers, which the two rules disabled by default would flag.
//
// Under /sc/ it serves what geophone-sidecar's detectors look for
// (ci/sidecar-smoke.sh): a GitHub token and a .env password generated at
// start (printed to the log so the test can check they never reach a
// finding), exposed .git, .env, Actuator, OpenAPI, GraphQL and source-map
// documents, a Werkzeug debugger page, script references to endpoints,
// cloud storage and an internal host, a favicon, an unsigned JWT, a BIG-IP
// persistence cookie, CORS that reflects any origin with credentials, and an
// OAuth implicit-flow endpoint. Requests that send a page's credentials to
// another site go to the same container under another name.
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- RFC 6455 handshake, not a security use
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"sort"
	"sync"
	"time"
)

const page = `<html><head><title>smoke target</title>
<meta name="generator" content="WordPress 6.4.2">
<link rel="stylesheet" href="/wp-content/themes/twentytwentyfour/style.css">
<script src="/js/jquery-1.8.1.min.js"></script></head>
<body><form action="/login" method="post"><input type="password" name="p">
<input type="hidden" name="state" value="U29tZSBsb25nIGJhc2U2NCBzdHJpbmcgZm9yIHRlc3RpbmcgcHVycG9zZXM="></form>
<img src="/img/photo.jpg">
<!-- TODO: remove debug account before release -->10.0.0.12</body></html>`

const errorPage = `<html><body><b>Warning</b>: include(/var/www/html/includes/config.php):
failed to open stream: No such file or directory in /var/www/html/index.php on line 12</body></html>`

// photo is a small JPEG with an Exif GPS block (40°41'21"N 74°2'40"W, a
// public landmark), built at start so the repository holds no binary file.
var photo = gpsJPEG()

func gpsJPEG() []byte {
	img := image.NewRGBA(image.Rect(0, 0, 8, 8))
	for i := range img.Pix {
		img.Pix[i] = 0x80
	}
	img.Set(0, 0, color.Black)
	var enc bytes.Buffer
	if err := jpeg.Encode(&enc, img, nil); err != nil {
		log.Fatal(err)
	}
	// TIFF, little endian: IFD0 holds one entry pointing at the GPS IFD.
	le := binary.LittleEndian
	t := make([]byte, 128)
	copy(t, "II")
	le.PutUint16(t[2:], 42)
	le.PutUint32(t[4:], 8)
	entry := func(off int, tag, typ uint16, count, value uint32) {
		le.PutUint16(t[off:], tag)
		le.PutUint16(t[off+2:], typ)
		le.PutUint32(t[off+4:], count)
		le.PutUint32(t[off+8:], value)
	}
	le.PutUint16(t[8:], 1)
	entry(10, 0x8825, 4, 1, 26) // GPSInfo IFD at offset 26
	// GPS IFD at 26: four entries, then next-IFD 0, then the rationals at 80.
	le.PutUint16(t[26:], 4)
	entry(28, 0x0001, 2, 2, uint32('N')) // GPSLatitudeRef "N"
	entry(40, 0x0002, 5, 3, 80)          // GPSLatitude
	entry(52, 0x0003, 2, 2, uint32('W')) // GPSLongitudeRef "W"
	entry(64, 0x0004, 5, 3, 104)         // GPSLongitude
	for i, v := range []uint32{40, 41, 21, 74, 2, 40} {
		le.PutUint32(t[80+8*i:], v)
		le.PutUint32(t[84+8*i:], 1)
	}
	app1 := append([]byte("Exif\x00\x00"), t...)
	seg := []byte{0xFF, 0xE1, 0, 0}
	binary.BigEndian.PutUint16(seg[2:], uint16(len(app1)+2))
	out := append([]byte{}, enc.Bytes()[:2]...) // SOI
	out = append(out, seg...)
	out = append(out, app1...)
	return append(out, enc.Bytes()[2:]...)
}

func handler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", "Apache/2.2.15 (CentOS)")
	w.Header().Set("X-Powered-By", "PHP/5.3.3")
	w.Header().Set("X-Proto", r.Proto)
	http.SetCookie(w, &http.Cookie{Name: "SESSIONID", Value: "abc123", Path: "/"})
	switch r.URL.Path {
	case "/img/photo.jpg":
		w.Header().Set("Content-Type", "image/jpeg")
		_, _ = w.Write(photo)
		return
	case "/error":
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(errorPage))
		return
	}
	if r.URL.Path == "/js/jquery-1.8.1.min.js" {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte("/*! jQuery v1.8.1 jquery.com | jquery.org/license */\nvar a=1;"))
		return
	}
	w.Header().Set("Content-Type", "text/html")
	_, _ = w.Write([]byte(page))
}

// bomb is 1 GiB of zeros, gzip-compressed to about 1 MB. Built on first use.
var (
	bombOnce sync.Once
	bomb     []byte
)

func gzipBomb() []byte {
	bombOnce.Do(func() {
		var b bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
		zero := make([]byte, 1<<20)
		for i := 0; i < 1024; i++ {
			_, _ = zw.Write(zero)
		}
		_ = zw.Close()
		bomb = b.Bytes()
	})
	return bomb
}

// Planted secrets, generated at start: GitHub push protection rejects
// committed tokens, and the test must not depend on a fixed value.
var (
	plantedToken = "ghp_" + randAlnum(36)
	plantedPass  = randAlnum(24)
)

func randAlnum(n int) string {
	const set = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, n)
	for i := range b {
		k, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
		if err != nil {
			log.Fatal(err)
		}
		b[i] = set[k.Int64()]
	}
	return string(b)
}

// unsignedJWT is a token with "alg": "none" and no signature.
func unsignedJWT() string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none","typ":"JWT"}`)) + "." +
		enc([]byte(fmt.Sprintf(`{"sub":"smoke","exp":%d}`, time.Now().Add(time.Hour).Unix()))) + "."
}

// sidecarFixture serves /sc/; it reports whether it handled r.
func sidecarFixture(w http.ResponseWriter, r *http.Request) bool {
	h := w.Header()
	body := ""
	switch r.URL.Path {
	case "/sc/":
		h.Set("Content-Type", "text/html")
		body = `<html><head><title>sidecar fixtures</title><link rel="icon" href="/sc/favicon.ico">
<script src="/sc/app.js"></script><script>var gh = "` + plantedToken + `";</script></head><body>ok</body></html>`
	case "/sc/app.js":
		h.Set("Content-Type", "application/javascript")
		body = "const api = \"/api/v1/users?active=1\";\n" +
			"function lines(id) { return fetch(`/api/orders/${id}/lines`); }\n" +
			"const logo = \"https://assets-prod.s3.amazonaws.com/logo.png\";\n" +
			"const billing = \"http://billing.corp:8080/v1/invoices\";\n" +
			"//# sourceMappingURL=app.js.map\n"
	case "/sc/app.js.map":
		h.Set("Content-Type", "application/json")
		body = `{"version":3,"file":"app.js","sources":["webpack:///src/app.ts","webpack:///src/api/orders.ts"],"names":[],"mappings":"AAAA"}`
	case "/sc/.git/config":
		h.Set("Content-Type", "text/plain")
		body = "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n[remote \"origin\"]\n\turl = git@example.com:shop/web.git\n"
	case "/sc/.env":
		h.Set("Content-Type", "text/plain")
		body = "APP_ENV=production\nDB_HOST=db.internal\nDB_USER=shop\nDB_PASSWORD=" + plantedPass + "\n"
	case "/sc/actuator/env":
		h.Set("Content-Type", "application/json")
		body = `{"activeProfiles":["prod"],"propertySources":[{"name":"systemEnvironment","properties":{}}]}`
	case "/sc/openapi.json":
		h.Set("Content-Type", "application/json")
		body = `{"openapi":"3.0.3","info":{"title":"Shop API","version":"1"},"paths":{"/api/v1/users":{},"/api/orders/{id}":{}}}`
	case "/sc/graphql":
		h.Set("Content-Type", "application/json")
		body = `{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"Query"},{"name":"User"}]}}}`
	case "/sc/console":
		h.Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusInternalServerError)
		body = `<html><head><title>ZeroDivisionError // Werkzeug Debugger</title></head><body>The debugger caught an exception in your WSGI application.</body></html>`
	case "/sc/favicon.ico":
		h.Set("Content-Type", "image/x-icon")
		_, _ = w.Write(photo)
		return true
	case "/sc/api/me":
		h.Set("Content-Type", "application/json")
		if o := r.Header.Get("Origin"); o != "" {
			h.Set("Access-Control-Allow-Origin", o)
			h.Set("Access-Control-Allow-Credentials", "true")
		}
		http.SetCookie(w, &http.Cookie{Name: "BIGipServerweb_pool", Value: "1677787402.20480.0000", Path: "/"})
		body = `{"user":"smoke","token":"` + unsignedJWT() + `"}`
	case "/sc/authorize":
		h.Set("Content-Type", "text/html")
		body = "<html><body>sign in</body></html>"
	default:
		return false
	}
	_, _ = io.WriteString(w, body)
	return true
}

// special serves the guard test endpoints; it reports whether it handled r.
func special(w http.ResponseWriter, r *http.Request) bool {
	if sidecarFixture(w, r) {
		return true
	}
	switch r.URL.Path {
	case "/test-ca.pem":
		_, _ = w.Write(caPEM)
	case "/echo":
		h := map[string]string{}
		keys := make([]string, 0, len(r.Header))
		for k := range r.Header {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			h[k] = r.Header.Get(k)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"proto": r.Proto, "headers": h})
	case "/bomb":
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(gzipBomb())
	case "/big":
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", fmt.Sprint(64<<20))
		_, _ = w.Write(make([]byte, 64<<20))
	case "/br":
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Encoding", "br")
		_, _ = w.Write([]byte("not really brotli"))
	case "/ws":
		websocketEcho(w, r, false)
	case "/ws-big":
		websocketEcho(w, r, true)
	default:
		return false
	}
	return true
}

// websocketEcho is a minimal RFC 6455 server: it echoes one text frame. With
// big, it answers instead with the header of a 1.5 GiB frame and the start
// of its payload: ZAP allocates a frame's declared length when it reads the
// header, so the egress guard must stop that header.
func websocketEcho(w http.ResponseWriter, r *http.Request, big bool) {
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		http.Error(w, "not a websocket request", http.StatusBadRequest)
		return
	}
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")) // #nosec G401 -- RFC 6455
	conn, brw, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
		base64.StdEncoding.EncodeToString(sum[:]))
	_ = brw.Flush()
	payload, err := readFrame(brw.Reader)
	if err != nil {
		return
	}
	if big {
		_, _ = conn.Write([]byte{0x82, 127, 0, 0, 0, 0, 0x60, 0, 0, 0})
		_, _ = conn.Write(make([]byte, 64<<10))
		_, _ = io.Copy(io.Discard, conn) // until the guard hangs up, or the deadline
		return
	}
	frame := append([]byte{0x81, byte(len(payload))}, payload...)
	_, _ = conn.Write(frame)
}

func readFrame(r *bufio.Reader) ([]byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	n := int(h[1] & 0x7f)
	if n > 125 {
		return nil, fmt.Errorf("frame too long for this test")
	}
	var mask [4]byte
	if h[1]&0x80 != 0 {
		if _, err := io.ReadFull(r, mask[:]); err != nil {
			return nil, err
		}
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		return nil, err
	}
	for i := range p {
		p[i] ^= mask[i%4]
	}
	return p, nil
}

var caPEM []byte

func mustKey() *ecdsa.PrivateKey {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	return key
}

func issue(tmpl, parent *x509.Certificate, pub, signer any) []byte {
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		log.Fatal(err)
	}
	return der
}

func leaf(serial int64, name string, from, to time.Time) *x509.Certificate {
	return &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		DNSNames: []string{name}, NotBefore: from, NotAfter: to,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
}

func main() {
	now := time.Now()
	caKey := mustKey()
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Geophone smoke test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER := issue(caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		log.Fatal(err)
	}
	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	// The smoke test reads the CA from the log before it starts ZAP.
	_, _ = os.Stderr.Write(caPEM)
	fmt.Fprintf(os.Stderr, "planted-token %s\nplanted-password %s\n", plantedToken, plantedPass)

	key := mustKey()
	pair := func(der ...[]byte) *tls.Config {
		return &tls.Config{Certificates: []tls.Certificate{{Certificate: der, PrivateKey: key}}}
	}
	good := pair(issue(leaf(2, "target", now.Add(-time.Hour), now.Add(24*time.Hour)), caCert, &key.PublicKey, caKey))
	selfTmpl := leaf(3, "target", now.Add(-time.Hour), now.Add(24*time.Hour))
	self := pair(issue(selfTmpl, selfTmpl, &key.PublicKey, key))
	wrong := pair(issue(leaf(4, "other", now.Add(-time.Hour), now.Add(24*time.Hour)), caCert, &key.PublicKey, caKey))
	expired := pair(issue(leaf(5, "target", now.Add(-48*time.Hour), now.Add(-24*time.Hour)), caCert, &key.PublicKey, caKey))

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if !special(w, r) {
			handler(w, r)
		}
	})
	for addr, cfg := range map[string]*tls.Config{":8443": good, ":9443": good, ":8444": self, ":8445": wrong, ":8446": expired} {
		srv := &http.Server{Addr: addr, Handler: mux, TLSConfig: cfg, ReadHeaderTimeout: 10 * time.Second}
		go func() { log.Fatal(srv.ListenAndServeTLS("", "")) }()
	}
	srv := &http.Server{Addr: ":8080", Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}
