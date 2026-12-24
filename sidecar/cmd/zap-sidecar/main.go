// zap-sidecar runs next to Geophone. It reads ZAP's history and the
// egress guard's origins log, runs detectors ZAP doesn't have (technology
// fingerprints, secrets, JWT/OAuth/CORS checks, exposed debug pages, TLS
// posture, CDN attribution, subdomain takeover) and vulnerability enrichment
// (KEV, EPSS, OSV, NVD, endoflife.date), and raises what it finds as ZAP
// alerts.
//
//	zap-sidecar [run]           follow ZAP (the default)
//	zap-sidecar scan-har FILE   inspect a HAR file, print findings as JSON lines
//	zap-sidecar healthcheck     exit 0 if ZAP's history was read in the last 2 minutes
//	                            (longer when SIDECAR_POLL_SECONDS is above 30)
//	zap-sidecar version
package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/benheise/geophone/sidecar/internal/runner"
)

var version = "dev"

// heartbeat is touched when ZAP's history was read; healthcheck reads its age.
func heartbeat() string { return filepath.Join(env("SIDECAR_DATA_DIR", "/data"), ".heartbeat") }

func pollEvery() (time.Duration, error) {
	n, err := envInt("SIDECAR_POLL_SECONDS", 3, 1, 300)
	return time.Duration(n) * time.Second, err
}

func healthy() error {
	poll, err := pollEvery()
	if err != nil {
		return err
	}
	limit := max(2*time.Minute, time.Minute+2*poll)
	st, err := os.Stat(heartbeat())
	if errors.Is(err, fs.ErrNotExist) {
		return errors.New("ZAP's history has not been read since the start")
	}
	if err != nil {
		return err
	}
	if age := time.Since(st.ModTime()); age > limit {
		return fmt.Errorf("ZAP's history was last read %s ago", age.Round(time.Second))
	}
	return nil
}

func env(k, def string) string {
	if v, ok := os.LookupEnv(k); ok {
		return v
	}
	return def
}

func envInt(k string, def, lo, hi int) (int, error) {
	v := env(k, "")
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		return 0, fmt.Errorf("%s: %q is not a number from %d to %d", k, v, lo, hi)
	}
	return n, nil
}

func envBool(k string, def bool) (bool, error) {
	v := strings.ToLower(env(k, ""))
	switch v {
	case "":
		return def, nil
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	}
	return false, fmt.Errorf("%s: %q is not true or false", k, v)
}

func config() (*runner.Config, error) {
	c := &runner.Config{
		ZAPAddr:     env("SIDECAR_ZAP_ADDR", "zap:8090"),
		ShareDir:    env("SIDECAR_SHARE_DIR", "/share"),
		DataDir:     env("SIDECAR_DATA_DIR", "/data"),
		FilesDir:    env("SIDECAR_FILES_DIR", "/usr/share/zap-sidecar"),
		AlertPrefix: env("SIDECAR_ALERT_PREFIX", "Sidecar: "),
		Heartbeat:   heartbeat(),
	}
	var err error
	if c.Online, err = envBool("SIDECAR_ONLINE", true); err != nil {
		return nil, err
	}
	if c.Poll, err = pollEvery(); err != nil {
		return nil, err
	}
	body, err := envInt("SIDECAR_MAX_BODY_MB", 4, 1, 64)
	if err != nil {
		return nil, err
	}
	c.MaxBody = body << 20
	harMB, err := envInt("SIDECAR_MAX_HAR_MB", 64, 4, 512)
	if err != nil {
		return nil, err
	}
	c.MaxHAR = int64(harMB) << 20
	if c.AlertsPerMin, err = envInt("SIDECAR_ALERTS_PER_MINUTE", 120, 1, 6000); err != nil {
		return nil, err
	}
	if c.MaxPerHost, err = envInt("SIDECAR_MAX_FINDINGS_PER_HOST", 200, 10, 100000); err != nil {
		return nil, err
	}
	c.CVEPlugins = map[string]bool{}
	for _, id := range strings.Split(env("SIDECAR_CVE_ALERT_PLUGINS", "10003"), ",") {
		if id = strings.TrimSpace(id); id == "" {
			continue
		}
		if n, err := strconv.Atoi(id); err != nil || n <= 0 {
			return nil, fmt.Errorf("SIDECAR_CVE_ALERT_PLUGINS: %q is not a ZAP scan rule ID", id)
		}
		c.CVEPlugins[id] = true
	}
	if d := strings.TrimSpace(env("SIDECAR_DETECTORS", "all")); d != "" && d != "all" {
		c.Detectors, err = parseDetectors(d)
		if err != nil {
			return nil, err
		}
	}
	if p := env("SIDECAR_NVD_API_KEY_FILE", ""); p != "" {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("SIDECAR_NVD_API_KEY_FILE: %w", err)
		}
		c.NVDKey = strings.TrimSpace(string(b))
	}
	for k, v := range map[string]string{"SIDECAR_SHARE_DIR": c.ShareDir, "SIDECAR_DATA_DIR": c.DataDir, "SIDECAR_FILES_DIR": c.FilesDir} {
		if !filepath.IsAbs(v) {
			return nil, fmt.Errorf("%s must be an absolute path", k)
		}
	}
	return c, nil
}

// parseDetectors reads "tech,secrets" (only these) or "-params,-js-endpoints"
// (all but these).
func parseDetectors(s string) (map[string]bool, error) {
	known := map[string]bool{}
	for _, n := range runner.AllDetectors {
		known[n] = true
	}
	out := map[string]bool{}
	items := strings.Split(s, ",")
	neg := strings.HasPrefix(strings.TrimSpace(items[0]), "-")
	if neg {
		for _, n := range runner.AllDetectors {
			out[n] = true
		}
	}
	for _, it := range items {
		it = strings.TrimSpace(it)
		if it == "" {
			continue
		}
		if strings.HasPrefix(it, "-") != neg {
			return nil, fmt.Errorf("SIDECAR_DETECTORS: list detectors to run, or prefix every one with - to leave it out; not both")
		}
		n := strings.TrimPrefix(it, "-")
		if !known[n] {
			return nil, fmt.Errorf("SIDECAR_DETECTORS: unknown detector %q (known: %s)", n, strings.Join(runner.AllDetectors, ", "))
		}
		out[n] = !neg
	}
	return out, nil
}

func checkDirs(c *runner.Config) error {
	for _, f := range []string{"api-key", "zap-root-ca.crt"} {
		p := filepath.Join(c.ShareDir, f)
		if _, err := os.Stat(p); err != nil {
			return fmt.Errorf("%s: %w (mount ZAP's share volume at %s read-only, and set ZAP_SHARE_DIR on the zap container)", p, err, c.ShareDir)
		}
	}
	probe := filepath.Join(c.DataDir, ".write-test")
	if err := os.WriteFile(probe, nil, 0o600); err != nil {
		return fmt.Errorf("%s is not writable (mount a volume owned by UID 65532 there): %w", c.DataDir, err)
	}
	return os.Remove(probe)
}

// limitMemory tells the Go runtime about the container's memory limit, so
// it collects garbage harder as the limit nears instead of growing into it
// and being killed. GOMEMLIMIT, when set, is left alone.
func limitMemory() {
	if os.Getenv("GOMEMLIMIT") != "" {
		return
	}
	for _, p := range []string{"/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"} {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil && n >= 64<<20 && n < 1<<40 {
			debug.SetMemoryLimit(n / 4 * 3)
		}
		return
	}
}

func main() {
	log.SetFlags(0)
	log.SetPrefix("zap-sidecar: ")
	limitMemory()
	cmd := "run"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	switch cmd {
	case "version":
		fmt.Println("zap-sidecar", version)
	case "healthcheck":
		if err := healthy(); err != nil {
			fmt.Fprintln(os.Stderr, "unhealthy:", err)
			os.Exit(1)
		}
	case "scan-har":
		if len(os.Args) < 3 {
			log.Fatal("usage: zap-sidecar scan-har FILE...")
		}
		c, err := config()
		if err != nil {
			log.Fatal(err)
		}
		if _, err := os.Stat(c.DataDir); err != nil {
			c.DataDir = ""
		}
		set, err := runner.Build(c)
		if err != nil {
			log.Fatal(err)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		for _, p := range os.Args[2:] {
			n, err := runner.ScanHAR(ctx, set, p, c.MaxBody, os.Stdout)
			if err != nil {
				log.Fatal(err)
			}
			log.Printf("%s: %d entries inspected", p, n)
		}
	case "run":
		c, err := config()
		if err != nil {
			log.Fatal(err)
		}
		if err := checkDirs(c); err != nil {
			log.Fatal(err)
		}
		set, err := runner.Build(c)
		if err != nil {
			log.Fatal(err)
		}
		mode := "online"
		if !c.Online {
			mode = "offline (no enrichment lookups or DNS)"
		}
		log.Printf("zap-sidecar %s: %d message detectors, %d origin detectors, %s", version, len(set.Message), len(set.Origin), mode)
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := runner.New(c, set).Run(ctx); err != nil {
			log.Fatal(err)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q (run, scan-har, healthcheck, version)\n", cmd)
		os.Exit(2)
	}
}
