package main

// The launcher from start to stop, against a stand-in for ZAP: this test
// binary, started as "java", which serves the few API calls the launcher
// makes, on the port and with the CA the launcher gave it.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if os.Getenv("FAKE_ZAP_DIR") != "" {
		fakeZAP(os.Getenv("FAKE_ZAP_DIR"), os.Args[1:])
	}
	os.Exit(m.Run())
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "fake ZAP:", err)
		os.Exit(70)
	}
}

func rootCA(notAfter time.Time) []byte {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	must(err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	must(err)
	k8, err := x509.MarshalPKCS8PrivateKey(key)
	must(err)
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k8})...)
}

// fakeZAP never returns. Files in dir steer it: with "hold" it does not
// listen yet, with "deaf" it ignores the shutdown call and SIGTERM, with
// "hang" it answers only the calls that waitReady and the healthcheck make,
// with "exit" it ends with status 3. It appends every API call to "calls".
func fakeZAP(dir string, args []string) {
	arg := func(name string) string {
		if i := slices.Index(args, name); i >= 0 && i+1 < len(args) {
			return args[i+1]
		}
		return ""
	}
	exists := func(name string) bool { _, err := os.Stat(filepath.Join(dir, name)); return err == nil }
	if out := arg("-certfulldump"); out != "" { // ZAP run once to make its root CA
		must(os.WriteFile(out, rootCA(time.Now().Add(365*24*time.Hour)), 0o600))
		os.Exit(0)
	}
	if exists("deaf") {
		signal.Ignore(syscall.SIGTERM)
	}
	must(os.WriteFile(filepath.Join(dir, "args"), []byte(strings.Join(args, "\n")), 0o600))
	props, err := os.ReadFile(arg("-configfile"))
	must(err)
	must(os.WriteFile(filepath.Join(dir, "props"), props, 0o600))
	for _, set := range strings.Split(string(props), "\n") { // as ZAP does
		if name, value, is := strings.Cut(set, "="); is {
			fmt.Printf("5 [main] INFO  org.parosproxy.paros.common.AbstractParam - Setting config %s = %s was %s-before\n", name, value, name)
		}
	}
	for exists("hold") {
		time.Sleep(5 * time.Millisecond)
	}
	if exists("exit") {
		fmt.Print("no line's end")
		os.Exit(3)
	}

	data, err := os.ReadFile(arg("-certload"))
	must(err)
	ca, err := tls.X509KeyPair(data, data)
	must(err)
	caCert, err := x509.ParseCertificate(ca.Certificate[0])
	must(err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "zap"}, DNSNames: []string{"zap"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, caCert, &key.PublicKey, ca.PrivateKey)
	must(err)
	calls, err := os.OpenFile(filepath.Join(dir, "calls"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	must(err)
	srv := &http.Server{
		Addr:      "127.0.0.1:" + arg("-port"),
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.Contains(string(props), "api.key="+r.Header.Get("X-ZAP-API-Key")+"\n") {
				http.Error(w, "bad_api_key", http.StatusForbidden)
				return
			}
			fmt.Fprintln(calls, r.URL.RequestURI())
			switch {
			case strings.HasSuffix(r.URL.Path, "/version/"):
				_, _ = io.WriteString(w, `{"version":"2.17.1-fake"}`)
			case strings.HasSuffix(r.URL.Path, "/recordsToScan/"):
				_, _ = io.WriteString(w, `{"recordsToScan":"7"}`)
			case exists("hang"):
				<-r.Context().Done()
			case strings.HasSuffix(r.URL.Path, "/shutdown/") && !exists("deaf"):
				_, _ = io.WriteString(w, `{"Result":"OK"}`)
				go func() { os.Exit(0) }()
			default:
				_, _ = io.WriteString(w, `{"Result":"OK"}`)
			}
		}),
	}
	must(srv.ListenAndServeTLS("", ""))
}

// world gives the launcher a volume, a free port and the fake ZAP. It returns
// the directory that steers the fake.
func world(t *testing.T) string {
	t.Helper()
	home, fake := t.TempDir(), t.TempDir()
	port := func() int {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		return ln.Addr().(*net.TCPAddr).Port
	}()
	for _, v := range []struct {
		p   *string
		val string
	}{
		{&Home, home}, {&ZapDir, home + "/.ZAP"}, {&CADir, home + "/ca"}, {&CAFile, home + "/ca/zap-root-ca.pem"},
		{&CACertFile, home + "/ca/zap-root-ca.crt"}, {&SessionDir, home + "/session"}, {&KeyFile, home + "/api-key"},
		{&javaCmd, os.Args[0]}, {&GuardAddrFile, filepath.Join(fake, "guard.addr")},
	} {
		old := *v.p
		*v.p = v.val
		t.Cleanup(func() { *v.p = old })
	}
	oldPort, oldPoll, oldNotice, oldKill, oldRotate := ProxyPort, readyPoll, readyNotice, killAfter, rotateEvery
	ProxyPort, readyPoll, rotateEvery = port, 10*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() {
		ProxyPort, readyPoll, readyNotice, killAfter, rotateEvery = oldPort, oldPoll, oldNotice, oldKill, oldRotate
	})
	t.Setenv("FAKE_ZAP_DIR", fake)
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("ZAP_API_ALLOW", "192.168.1.0/24")
	if err := os.MkdirAll(CADir, 0o700); err != nil {
		t.Fatal(err)
	}
	return fake
}

func touch(t *testing.T, dir, name string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

func contents(dir, name string) string {
	b, _ := os.ReadFile(filepath.Join(dir, name))
	return string(b)
}

// eventually waits for a condition; it is a failure if that takes 20 seconds.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("still waiting for: %s", what)
		}
	}
}

func optionFiles() []string {
	m, _ := filepath.Glob(filepath.Join(os.TempDir(), "zap-launcher-*.properties"))
	return m
}

// start runs the launcher; the function it returns waits for its exit code.
func start(t *testing.T) (wait func() int) {
	t.Helper()
	code := make(chan int, 1)
	go func() { code <- Run(nil) }()
	return func() int {
		t.Helper()
		select {
		case c := <-code:
			return c
		case <-time.After(30 * time.Second):
			t.Fatal("the launcher did not end")
			return -1
		}
	}
}

func terminate(t *testing.T) {
	t.Helper()
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
}

func TestRunFromStartToStop(t *testing.T) {
	fake := world(t)
	t.Setenv("ZAP_PASSTHROUGH", "bank.example")
	t.Setenv("ZAP_SHARE_DIR", t.TempDir())
	for i := 1; i <= 5; i++ { // five old sessions; four are kept, the current one included
		touch(t, func() string { _ = os.MkdirAll(SessionDir, 0o700); return SessionDir }(), fmt.Sprintf("passive-2026-W0%d.session", i))
	}
	touch(t, fake, "hold")
	readyNotice = 50 * time.Millisecond
	code := -1
	out := captureStderr(t, func() {
		wait := start(t)
		eventually(t, "ZAP to start", func() bool { return contents(fake, "props") != "" })
		if len(optionFiles()) != 1 {
			t.Errorf("options files while ZAP starts: %v", optionFiles())
		}
		time.Sleep(4 * readyNotice) // ZAP takes longer than the launcher expects
		if err := os.Remove(filepath.Join(fake, "hold")); err != nil {
			t.Fatal(err)
		}
		eventually(t, "what follows the start", func() bool {
			old, _ := rotatedSessions(SessionDir, "passive")
			return strings.Contains(contents(fake, "calls"), "excludeFromProxy") && len(old) == 3
		})
		if left := optionFiles(); len(left) != 0 {
			t.Errorf("the options file, with the API key in it, is still there while ZAP runs: %v", left)
		}
		if c := Healthcheck(); c != 0 {
			t.Errorf("healthcheck: %d", c)
		}
		terminate(t)
		code = wait()
	})
	if code != 0 {
		t.Errorf("exit code %d", code)
	}
	calls := contents(fake, "calls")
	for _, want := range []string{"/JSON/pscan/action/disableScanners/?ids=10094,90005", "/JSON/core/action/excludeFromProxy/?regex=", "/JSON/core/action/shutdown/"} {
		if !strings.Contains(calls, want) {
			t.Errorf("ZAP was not asked for %s:\n%s", want, calls)
		}
	}
	for _, want := range []string{"generating one valid for 730 days", "still waiting", "ZAP is ready", "passive rules disabled: 10094,90005", "removed 2 old session(s)",
		"received terminated: asking ZAP to shut down", "ZAP stopped (exit 0)"} {
		if !strings.Contains(out, want) {
			t.Errorf("not logged: %q\n%s", want, out)
		}
	}
	if left := optionFiles(); len(left) != 0 {
		t.Errorf("the options file, with the API key in it, was left behind: %v", left)
	}
	key := strings.TrimSpace(contents(Home, "api-key"))
	if args := contents(fake, "args"); key == "" || strings.Contains(args, key) || !strings.Contains(args, "-newsession") {
		t.Errorf("ZAP's arguments: %s", args)
	}
	if share := os.Getenv("ZAP_SHARE_DIR"); strings.TrimSpace(contents(share, "api-key")) != key || strings.Contains(contents(share, "zap-root-ca.crt"), "PRIVATE") {
		t.Error("the shared directory does not hold the API key and the public CA")
	}
}

func TestRunPassesOnZAPsExitCode(t *testing.T) {
	fake := world(t)
	touch(t, fake, "exit")
	var code int
	var log string
	out := captureStderr(t, func() {
		log = capture(t, &os.Stdout, func() { code = start(t)() })
	})
	if code != 3 || !strings.Contains(out, "ZAP exited (exit 3)") {
		t.Errorf("exit code %d\n%s", code, out)
	}
	if !strings.HasSuffix(log, "no line's end") {
		t.Errorf("ZAP's last words are missing:\n%s", log)
	}
	if key := strings.TrimSpace(contents(Home, "api-key")); key == "" || strings.Contains(log, key) || !strings.Contains(log, " api.key = (hidden)\n") || !strings.Contains(log, "-before\n") {
		t.Errorf("the API key is in the log:\n%s", log)
	}
	if left := optionFiles(); len(left) != 0 {
		t.Errorf("options file left behind: %v", left)
	}
}

// A signal that arrives while ZAP is still starting.
func TestStopBeforeReady(t *testing.T) {
	fake := world(t)
	touch(t, fake, "hold")
	var code int
	out := captureStderr(t, func() {
		wait := start(t)
		eventually(t, "ZAP to start", func() bool { return contents(fake, "props") != "" })
		terminate(t)
		code = wait()
	})
	if code != 128+int(syscall.SIGTERM) || !strings.Contains(out, "API shutdown failed") {
		t.Errorf("exit code %d\n%s", code, out)
	}
}

// ZAP hangs: the whole stop has to fit in ZAP_STOP_TIMEOUT and killAfter.
func TestStopKillsAHangingZAP(t *testing.T) {
	fake := world(t)
	touch(t, fake, "deaf")
	t.Setenv("ZAP_STOP_TIMEOUT", "5")
	killAfter = 500 * time.Millisecond
	var code int
	var took time.Duration
	out := captureStderr(t, func() {
		wait := start(t)
		eventually(t, "ZAP to be ready", func() bool { return strings.Contains(contents(fake, "calls"), "disableScanners") })
		begin := time.Now()
		terminate(t)
		code = wait()
		took = time.Since(begin)
	})
	if code != 128+int(syscall.SIGKILL) || !strings.Contains(out, "killing it") {
		t.Errorf("exit code %d\n%s", code, out)
	}
	if took > 8*time.Second {
		t.Errorf("the stop took %s, want 5.5 s", took)
	}
}

// ZAP answers nothing after its start, neither what the launcher asks it to do
// then nor the call to shut down: that is no reason for a longer stop.
func TestStopWhileZAPDoesNotAnswer(t *testing.T) {
	fake := world(t)
	touch(t, fake, "hang")
	touch(t, fake, "deaf")
	t.Setenv("ZAP_STOP_TIMEOUT", "5")
	t.Setenv("ZAP_PASSTHROUGH", "bank.example")
	killAfter = 500 * time.Millisecond
	var took time.Duration
	out := captureStderr(t, func() {
		wait := start(t)
		eventually(t, "the first call after the start", func() bool { return strings.Contains(contents(fake, "calls"), "disableScanners") })
		begin := time.Now()
		terminate(t)
		wait()
		took = time.Since(begin)
	})
	if took > 8*time.Second {
		t.Errorf("the stop took %s, want 5.5 s", took)
	}
	if strings.Contains(out, "WARNING") {
		t.Errorf("calls that the stop cut short are reported as failures:\n%s", out)
	}
}

// Without its guard ZAP can't fetch anything, so the launcher ends, and Docker
// starts the container again.
func TestTheGuardsEndEndsTheLauncher(t *testing.T) {
	world(t)
	guards := make(chan *Guard, 1)
	launchGuard = func(c *Config) (*Guard, error) {
		g, err := StartGuard(c)
		guards <- g
		return g, err
	}
	t.Cleanup(func() { launchGuard = StartGuard })
	var code int
	out := captureStderr(t, func() {
		wait := start(t)
		(<-guards).tunnels.Close()
		code = wait()
	})
	if code != 1 || !strings.Contains(out, "the egress guard ended") {
		t.Errorf("exit code %d\n%s", code, out)
	}
}

func TestRunRefusesAnExpiredCA(t *testing.T) {
	world(t)
	if err := os.WriteFile(CAFile, rootCA(time.Now().Add(-time.Minute)), 0o600); err != nil {
		t.Fatal(err)
	}
	var code int
	if out := captureStderr(t, func() { code = start(t)() }); code != 1 || !strings.Contains(out, "root CA expired on") {
		t.Errorf("exit code %d\n%s", code, out)
	}
}

func TestRotationSwitchesSessions(t *testing.T) {
	fake := world(t)
	out := captureStderr(t, func() {
		wait := start(t)
		eventually(t, "ZAP to be ready", func() bool { return strings.Contains(contents(fake, "calls"), "disableScanners") })
		api, err := NewAPI(strings.TrimSpace(contents(Home, "api-key")), true)
		if err != nil {
			t.Fatal(err)
		}
		c := &Config{Session: "passive", Rotate: "daily", KeepSessions: 2, ExcludeURLs: []string{"^https?://bank"}}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { rotateSessions(ctx, api, c, "passive-2026-01-01"); close(done) }()
		eventually(t, "the switch", func() bool { return strings.Contains(contents(fake, "calls"), "excludeFromProxy") })
		cancel()
		<-done
		terminate(t)
		wait()
	})
	name := "passive-" + periodStamp("daily", time.Now())
	if calls := contents(fake, "calls"); !strings.Contains(calls, "/JSON/core/action/newSession/?name=") || !strings.Contains(calls, name) {
		t.Errorf("no new session: %s", calls)
	}
	if !strings.Contains(out, "session rotated: now "+name) {
		t.Errorf("not logged:\n%s", out)
	}
}

// The healthcheck has to notice each part that is missing.
func TestHealthcheckNoticesWhatIsMissing(t *testing.T) {
	world(t)
	t.Setenv("ZAP_API_KEY", "0123456789abcdef")
	if Healthcheck() == 0 {
		t.Error("healthy without a root CA")
	}
	if err := os.WriteFile(CAFile, rootCA(time.Now().Add(time.Hour)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(CACertFile, rootCA(time.Now().Add(time.Hour)), 0o600); err != nil {
		t.Fatal(err)
	}
	if Healthcheck() == 0 {
		t.Error("healthy without ZAP")
	}
}
