package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"time"
)

// JVM options. MaxRAMPercentage sizes the heap from the container memory
// limit; set JDK_JAVA_OPTIONS (for example -Xmx1g) to override. The heap
// leaves room for metaspace, threads, Netty's off-heap buffers (capped in
// javaArgs) and the launcher's egress guard: at 75% with uncapped direct
// memory the kernel killed ZAP under concurrent large responses.
var jvmArgs = []string{
	"-XX:MaxRAMPercentage=70",
	"-XX:+ExitOnOutOfMemoryError",
	"-XX:-UsePerfData",
	"-Djava.awt.headless=true",
	"-Djava.util.prefs.userRoot=" + Home + "/.java",
	// Netty (network add-on) still uses sun.misc.Unsafe; JDK 24+ warns.
	"--sun-misc-unsafe-memory-access=allow",
}

func apiURL(path string) string { return fmt.Sprintf("http://127.0.0.1:%d%s", ProxyPort, path) }

// API calls ZAP's API over loopback with the key in a header. With
// ZAP_API_HTTPS on (the default) it uses HTTPS and checks ZAP's certificate
// for the name "zap" against the persisted root CA.
type API struct {
	key    string
	base   string
	client *http.Client
}

// NewAPI builds a client for the launcher's own API calls.
func NewAPI(key string, secure bool) (*API, error) {
	tr := &http.Transport{Proxy: nil}
	base := apiURL("")
	if secure {
		ca, err := LoadPublicCA()
		if err != nil {
			return nil, fmt.Errorf("the HTTPS API needs the root CA: %w", err)
		}
		pool := x509.NewCertPool()
		pool.AddCert(ca.Cert)
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, ServerName: "zap", MinVersion: tls.VersionTLS12}
		base = fmt.Sprintf("https://127.0.0.1:%d", ProxyPort)
	}
	return &API{key: key, base: base, client: &http.Client{Transport: tr}}, nil
}

// Get calls an API path (with its query string, if any).
func (a *API) Get(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.base+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-ZAP-API-Key", a.key)
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return body, fmt.Errorf("%s: HTTP %d", path, resp.StatusCode)
	}
	return body, nil
}

// GetQ calls an API path with query parameters.
func (a *API) GetQ(ctx context.Context, path string, q url.Values) ([]byte, error) {
	return a.Get(ctx, path+"?"+q.Encode())
}

func checkWritable(dir string) error {
	f, err := os.CreateTemp(dir, ".write-test-*")
	if err != nil {
		return err
	}
	name := f.Name()
	f.Close()
	return os.Remove(name)
}

func prepareDirs() error {
	if err := checkWritable(Home); err != nil {
		return fmt.Errorf("%s is not writable (mount a volume owned by UID 65532 there): %w", Home, err)
	}
	if err := checkWritable(os.TempDir()); err != nil {
		return fmt.Errorf("%s is not writable (with a read-only root filesystem, mount a tmpfs there): %w", os.TempDir(), err)
	}
	for _, d := range []string{ZapDir, CADir, SessionDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	return nil
}

// sessionArgs opens the named session if it exists and creates it otherwise,
// so history and alerts survive restarts.
func sessionArgs(name string) []string {
	if name == "" {
		return nil
	}
	path := filepath.Join(SessionDir, name)
	if _, err := os.Stat(path + ".session"); err == nil {
		return []string{"-session", path}
	}
	return []string{"-newsession", path}
}

// Run prepares the volume, starts ZAP and supervises it until it exits.
func Run(args []string) int {
	if err := prepareDirs(); err != nil {
		logf("%v", err)
		return 1
	}
	c, err := LoadConfig(args, true)
	if err != nil {
		logf("%v", err)
		return 1
	}
	// Until ZAP runs, a stop signal just ends the launcher (and cancels the
	// one-time CA generation). As PID 1 it would otherwise be ignored.
	prepCtx, prepDone := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	ca, err := EnsureCA(prepCtx, c, jvmArgs)
	interrupted := prepCtx.Err() != nil
	prepDone()
	sigs := make(chan os.Signal, 2)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	if interrupted {
		logf("stopped before ZAP started")
		return 0
	}
	if err != nil {
		logf("root CA: %v", err)
		return 1
	}
	now := time.Now()
	logf("root CA %q, SHA-256 %s", ca.Cert.Subject.CommonName, ca.Fingerprint)
	switch left := ca.DaysLeft(now); {
	case !now.Before(ca.Cert.NotAfter):
		logf("root CA expired on %s. Browsers reject every certificate ZAP issues. Delete %s (and re-import the new CA) or set ZAP_CA_FILE.", ca.Cert.NotAfter.Format(time.DateOnly), c.CAFile)
		return 1
	case left < 30:
		logf("WARNING: root CA expires in %d days (%s). Plan a replacement.", left, ca.Cert.NotAfter.Format(time.DateOnly))
	default:
		logf("root CA valid until %s; public copy in %s", ca.Cert.NotAfter.Format(time.DateOnly), CACertFile)
	}
	logf("API key from %s; API allowed for %d address entries; %d pass-through rule(s)", c.KeySource, len(c.Allow), len(c.PassThrough))
	if strings.HasSuffix(c.KeySource, "(generated)") {
		logf("show the generated API key with: docker exec <container> zap-launcher api-key")
	}
	if c.KeyFromEnv {
		logf("WARNING: the API key comes from ZAP_API_KEY, which docker inspect and Portainer show to anyone who can see the container. Prefer the generated key file or ZAP_API_KEY_FILE.")
	}
	if c.AllowDefault {
		logf("WARNING: ZAP_API_ALLOW is not set, so every private address (including Docker networks) may use the API with the key. Set it to your LAN, for example 192.168.1.0/24.")
	}
	if c.APIHTTPS {
		logf("API over HTTPS only: use https://zap/ through the proxy")
	} else {
		logf("WARNING: ZAP_API_HTTPS=false: the API key travels in plaintext whenever http://zap/ is used")
	}

	if c.ShareDir != "" {
		if err := writeShare(c, ca); err != nil {
			logf("ZAP_SHARE_DIR: %v", err)
			return 1
		}
		logf("sharing the API key, the public root CA and the origins log in %s (for geophone-sidecar)", c.ShareDir)
	}

	if c.Guard {
		g, err := StartGuard(c)
		if err != nil {
			logf("egress guard: %v", err)
			return 1
		}
		defer g.Close()
		c.GuardAddr = g.Addr
		_, extra, _ := rootPool(c.TLSCAFile)
		logf("egress guard on %s: origin certificates verified (system roots + %d from ZAP_TLS_CA_FILE), %d host rule(s) not verified (ZAP_TLS_SKIP_VERIFY), responses capped at %d MiB each and %d MiB in flight",
			g.Addr, extra, len(c.SkipVerify), c.MaxResponseMB, c.MaxInflightMB)
		if c.PublicOnly {
			logf("egress guard: ZAP_EGRESS_PUBLIC_ONLY is set: connections to private, loopback and link-local addresses are refused")
		}
		// The guard's own buffers are small; keep the Go heap from growing
		// into the room the JVM needs.
		debug.SetMemoryLimit(128 << 20)
	} else {
		logf("WARNING: ZAP_EGRESS_GUARD=false: ZAP connects to sites directly and does not verify their certificates (CVE-2022-27820), and a large or compressed response can exhaust its memory")
	}
	session := c.SessionName(time.Now())
	if session != c.Session && c.Rotate != "off" {
		logf("session %s (rotated %s, keeping %d)", session, c.Rotate, c.KeepSessions)
		if _, err := os.Stat(filepath.Join(SessionDir, c.Session+".session")); err == nil {
			logf("note: the unrotated session %s.session is left as it is; delete it from the volume once you no longer need it", c.Session)
		}
	}
	api, err := NewAPI(c.APIKey, c.APIHTTPS)
	if err != nil {
		logf("%v", err)
		return 1
	}

	propsFile, err := os.CreateTemp(os.TempDir(), "zap-launcher-*.properties")
	if err != nil {
		logf("writing ZAP options: %v", err)
		return 1
	}
	propsPath := propsFile.Name()
	defer os.Remove(propsPath)
	if _, err := propsFile.WriteString(c.Properties()); err != nil {
		propsFile.Close()
		logf("writing ZAP options: %v", err)
		return 1
	}
	propsFile.Close()

	javaArgs := append([]string{}, jvmArgs...)
	if c.MemLimit > 0 {
		javaArgs = append(javaArgs, fmt.Sprintf("-XX:MaxDirectMemorySize=%dm", c.MemLimit>>20/8))
	}
	zapArgs := []string{"-jar", ZapJar, "-daemon", "-silent", "-notel",
		"-installdir", ZapInstall, "-dir", ZapDir,
		"-host", "0.0.0.0", "-port", fmt.Sprint(ProxyPort),
		"-certload", c.CAFile, "-configfile", propsPath}
	zapArgs = append(zapArgs, sessionArgs(session)...)
	zapArgs = append(zapArgs, c.ExtraArgs...)

	cmd := exec.Command("java", append(javaArgs, zapArgs...)...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		logf("starting java: %v", err)
		return 1
	}
	logf("started ZAP (pid %d), proxy and API on port %d", cmd.Process.Pid, ProxyPort)

	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	// Delete the options file (it holds the API key) once ZAP has read it.
	ready := make(chan struct{})
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		for ctx.Err() == nil {
			rctx, rcancel := context.WithTimeout(ctx, 3*time.Second)
			_, err := api.Get(rctx, "/JSON/core/view/version/")
			rcancel()
			if err == nil {
				_ = os.Remove(propsPath)
				close(ready)
				return
			}
			time.Sleep(2 * time.Second)
		}
	}()

	select {
	case err := <-exited:
		return exitCode(err, "ZAP exited")
	case <-ready:
		logf("ZAP is ready")
		disableRules(api, c)
		applyExclusions(api, c)
	case sig := <-sigs:
		return stop(cmd, exited, api, c, sig)
	}
	rotCtx, stopRotation := context.WithCancel(context.Background())
	defer stopRotation()
	if session != "" && c.Rotate != "off" {
		pruneSessions(c, session)
		go rotateSessions(rotCtx, api, c, session)
	}
	select {
	case err := <-exited:
		return exitCode(err, "ZAP exited")
	case sig := <-sigs:
		stopRotation()
		return stop(cmd, exited, api, c, sig)
	}
}

// writeShare puts what the sidecar needs in ZAP_SHARE_DIR: the API key
// (0600) and the public root CA. The CA's private key and the sessions stay
// in /home/zap, which the sidecar never mounts.
func writeShare(c *Config, ca *CAInfo) error {
	if err := checkWritable(c.ShareDir); err != nil {
		return fmt.Errorf("%s is not writable (mount a volume owned by UID 65532 there): %w", c.ShareDir, err)
	}
	if err := writeFileAtomic(filepath.Join(c.ShareDir, "api-key"), []byte(c.APIKey+"\n"), 0o600); err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(c.ShareDir, "zap-root-ca.crt"), ca.CertPEM, 0o644)
}

// applyExclusions keeps plain-HTTP requests to pass-through sites out of the
// session (ZAP still forwards them). The list belongs to the session, so it
// is applied at start and after every rotation.
func applyExclusions(api *API, c *Config) {
	if len(c.ExcludeURLs) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	have := map[string]bool{}
	if body, err := api.Get(ctx, "/JSON/core/view/excludedFromProxy/"); err == nil {
		var v struct {
			List []string `json:"excludedFromProxy"`
		}
		if json.Unmarshal(body, &v) == nil {
			for _, r := range v.List {
				have[r] = true
			}
		}
	}
	added := 0
	for _, re := range c.ExcludeURLs {
		if have[re] {
			continue
		}
		if _, err := api.GetQ(ctx, "/JSON/core/action/excludeFromProxy/", url.Values{"regex": {re}}); err != nil {
			logf("WARNING: could not exclude %s from recording: %v", re, err)
			continue
		}
		added++
	}
	logf("pass-through sites excluded from recording over plain HTTP too (%d rule(s), %d added)", len(c.ExcludeURLs), added)
}

func pruneSessions(c *Config, current string) {
	removed, err := PruneSessions(SessionDir, c.Session, current, c.KeepSessions)
	if err != nil {
		logf("WARNING: pruning old sessions: %v", err)
	}
	if len(removed) > 0 {
		logf("removed %d old session(s): %s", len(removed), strings.Join(removed, ", "))
	}
}

// rotateSessions switches ZAP to the next period's session when the period
// changes, then re-applies the exclusions and prunes old sessions.
func rotateSessions(ctx context.Context, api *API, c *Config, current string) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			name := c.SessionName(now)
			if name == current {
				continue
			}
			path := filepath.Join(SessionDir, name)
			action, q := "newSession", url.Values{"name": {path}, "overwrite": {"false"}}
			if _, err := os.Stat(path + ".session"); err == nil {
				action, q = "loadSession", url.Values{"name": {path}}
			}
			actx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			_, err := api.GetQ(actx, "/JSON/core/action/"+action+"/", q)
			cancel()
			if err != nil {
				if ctx.Err() == nil {
					logf("WARNING: switching to session %s failed: %v (retrying in a minute)", name, err)
				}
				continue
			}
			logf("session rotated: now %s", name)
			current = name
			applyExclusions(api, c)
			pruneSessions(c, current)
		}
	}
}

// disableRules turns off the passive rules in ZAP_PSCAN_DISABLE. It runs on
// every start, so a rule stays off whatever the saved settings say; rules not
// listed are left as they are. A failure only costs noise, so it is logged
// and ZAP keeps running.
func disableRules(api *API, c *Config) {
	if len(c.PscanOff) == 0 {
		return
	}
	ids := make([]string, len(c.PscanOff))
	for i, id := range c.PscanOff {
		ids[i] = fmt.Sprint(id)
	}
	list := strings.Join(ids, ",")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := api.Get(ctx, "/JSON/pscan/action/disableScanners/?ids="+list); err != nil {
		logf("WARNING: could not disable passive rules %s: %v", list, err)
		return
	}
	logf("passive rules disabled: %s", list)
}

// stop asks ZAP to shut down through its API, which saves state and closes
// the session database cleanly, then falls back to signals.
func stop(cmd *exec.Cmd, exited chan error, api *API, c *Config, sig os.Signal) int {
	logf("received %v: asking ZAP to shut down (up to %ds)", sig, c.StopTimeout)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	_, err := api.Get(ctx, "/JSON/core/action/shutdown/")
	cancel()
	if err != nil {
		logf("API shutdown failed (%v); sending SIGTERM to ZAP", err)
		_ = cmd.Process.Signal(syscall.SIGTERM)
	}
	select {
	case err := <-exited:
		return exitCode(err, "ZAP stopped")
	case <-time.After(time.Duration(c.StopTimeout) * time.Second):
	}
	logf("ZAP did not stop within %ds; sending SIGTERM", c.StopTimeout)
	_ = cmd.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-exited:
		return exitCode(err, "ZAP stopped")
	case <-time.After(10 * time.Second):
	}
	logf("ZAP still running; killing it")
	_ = cmd.Process.Kill()
	return exitCode(<-exited, "ZAP killed")
}

func exitCode(err error, what string) int {
	if err == nil {
		logf("%s (exit 0)", what)
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			logf("%s on signal %v", what, ws.Signal())
			return 128 + int(ws.Signal())
		}
		logf("%s (exit %d)", what, ee.ExitCode())
		return ee.ExitCode()
	}
	logf("%s: %v", what, err)
	return 1
}
