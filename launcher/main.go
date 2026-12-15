// zap-launcher is the entrypoint of the Geophone image. The image has no
// shell, so this small static binary does what an entrypoint script would:
//
//	zap-launcher run [ZAP args]  prepare the volume, keep a persistent root CA
//	                             and session, start ZAP in daemon mode and
//	                             shut it down cleanly on SIGTERM (default)
//	zap-launcher healthcheck     check ZAP's API, passive scan queue and CA
//	zap-launcher ca              print the root CA certificate (PEM)
//	zap-launcher api-key         print the API key
//	zap-launcher version         print versions
//
// Configuration comes from environment variables; see the README.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

var version = "dev" // set at build time

// logf writes one log line. Sites choose some of what is logged (host names,
// and the bytes Go quotes in a parse error), so control characters are
// written as escapes: a log line can then neither forge another line nor
// carry terminal escape sequences into `docker logs`.
func logf(format string, a ...any) {
	fmt.Fprintln(os.Stderr, "zap-launcher: "+logSafe(fmt.Sprintf(format, a...)))
}

func logSafe(s string) string {
	clean := true
	for _, r := range s {
		if unsafeLogRune(r) {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if unsafeLogRune(r) {
			fmt.Fprintf(&b, "\\u%04x", r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// unsafeLogRune: C0 and C1 controls, DEL, line and paragraph separators, the
// bidirectional overrides and isolates, and invalid UTF-8.
func unsafeLogRune(r rune) bool {
	return r < 0x20 || r >= 0x7f && r <= 0x9f || r == 0x2028 || r == 0x2029 ||
		r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 || r == 0xfffd
}

func main() {
	cmd, args := "run", os.Args[1:]
	if len(args) > 0 && (args[0] == "run" || args[0] == "healthcheck" || args[0] == "ca" ||
		args[0] == "api-key" || args[0] == "version" || args[0] == "help" || args[0] == "-h" || args[0] == "--help") {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "run":
		os.Exit(Run(args))
	case "healthcheck":
		os.Exit(Healthcheck())
	case "ca":
		ca, err := LoadPublicCA()
		if err != nil {
			logf("%v (has the container started once?)", err)
			os.Exit(1)
		}
		os.Stdout.Write(ca.CertPEM)
	case "api-key":
		key, _, err := ResolveKey(false)
		if err != nil {
			logf("%v", err)
			os.Exit(1)
		}
		fmt.Println(key)
	case "version":
		fmt.Printf("zap-launcher %s\nZAP %s\n", version, os.Getenv("ZAP_VERSION"))
	default:
		fmt.Println("usage: zap-launcher [run [ZAP args] | healthcheck | ca | api-key | version]")
	}
}

// Healthcheck passes when ZAP answers its API with the configured key and
// the root CA has not expired. It prints the passive scan queue length and
// the CA's remaining validity for `docker inspect`.
func Healthcheck() int {
	key, _, err := ResolveKey(false)
	if err != nil {
		fmt.Println("unhealthy:", err)
		return 1
	}
	secure, _ := boolEnv("ZAP_API_HTTPS", true)
	api, err := NewAPI(key, secure)
	if err != nil {
		fmt.Println("unhealthy:", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var v struct {
		Version string `json:"version"`
	}
	body, err := api.Get(ctx, "/JSON/core/view/version/")
	if err == nil {
		err = json.Unmarshal(body, &v)
	}
	if err != nil {
		fmt.Println("unhealthy: ZAP API:", err)
		return 1
	}
	var q struct {
		RecordsToScan string `json:"recordsToScan"`
	}
	queue := "?"
	if body, err := api.Get(ctx, "/JSON/pscan/view/recordsToScan/"); err == nil && json.Unmarshal(body, &q) == nil {
		queue = q.RecordsToScan
	}
	guardNote := "egress guard off"
	if on, _ := boolEnv("ZAP_EGRESS_GUARD", true); on {
		addr, err := os.ReadFile(GuardAddrFile)
		if err != nil {
			fmt.Println("unhealthy: egress guard address unknown:", err)
			return 1
		}
		conn, err := net.DialTimeout("tcp", strings.TrimSpace(string(addr)), 2*time.Second)
		if err != nil {
			fmt.Println("unhealthy: egress guard not listening:", err)
			return 1
		}
		conn.Close()
		guardNote = "egress guard up"
	}
	caNote := "root CA unknown"
	if ca, err := LoadPublicCA(); err == nil {
		now := time.Now()
		if !now.Before(ca.Cert.NotAfter) {
			fmt.Printf("unhealthy: root CA expired on %s\n", ca.Cert.NotAfter.Format(time.DateOnly))
			return 1
		}
		caNote = fmt.Sprintf("root CA expires %s (%d days)", ca.Cert.NotAfter.Format(time.DateOnly), ca.DaysLeft(now))
	}
	fmt.Printf("healthy: ZAP %s, passive scan queue %s, %s, %s\n", v.Version, queue, guardNote, caNote)
	return 0
}
