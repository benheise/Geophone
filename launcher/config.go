package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Fixed layout inside the image. The volume is mounted at Home. These are
// variables only so that the tests can run the launcher outside the image,
// against a stand-in for ZAP.
var (
	Home       = "/home/zap"
	ZapDir     = Home + "/.ZAP"
	CADir      = Home + "/ca"
	CAFile     = CADir + "/zap-root-ca.pem" // certificate + private key (0600)
	CACertFile = CADir + "/zap-root-ca.crt" // public certificate only (0644)
	SessionDir = Home + "/session"
	KeyFile    = Home + "/api-key"
	ProxyPort  = 8090
	javaCmd    = "java"
)

const (
	ZapJar      = "/zap/zap.jar"
	ZapInstall  = "/zap"
	minKeyLen   = 16
	defaultDays = 730
)

// Always permitted, whatever ZAP_API_ALLOW says: the healthcheck connects
// over loopback, and "zap" is the name browsers use through the proxy.
var builtinAllow = []string{"127.0.0.1", "localhost", "zap"}

// Private IPv4 ranges: the default when ZAP_API_ALLOW is unset.
const defaultAllow = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"

// Passive rules disabled at every start when ZAP_PSCAN_DISABLE is unset:
// Base64 Disclosure (10094) flags any long base64-looking string, and
// Fetch Metadata Request Headers (90005) checks the browser's own requests,
// not the site. Both come with the pscanrulesAlpha add-on.
const defaultPscanOff = "10094,90005"

// Per-response cap in the egress guard (after decoding). Without the guard,
// one 400 MB response at 1 GB, or a 1 MB gzip bomb (1 GiB decoded) at 2 GB,
// exhausted ZAP's memory.
const defaultMaxResponseMB = 32

// memLimit reads the container's memory limit (cgroup v2, then v1).
func memLimit() int64 {
	for _, f := range []string{"/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"} {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		v := strings.TrimSpace(string(b))
		if v == "max" {
			return 0
		}
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 || n > 1<<50 {
			return 0
		}
		return n
	}
	return 0
}

// defaultInflightMB is an eighth of the container's memory limit (256 MiB at
// the stack's 2 GB), between 64 and 1024 MiB; 256 MiB without a limit.
func defaultInflightMB(limit int64) int {
	if limit <= 0 {
		return 256
	}
	mb := int(limit >> 20 / 8)
	if mb < 64 {
		mb = 64
	}
	if mb > 1024 {
		mb = 1024
	}
	return mb
}

var (
	keyChars     = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)
	sessionName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	hostnameRule = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
)

// AllowEntry is one entry of ZAP's api.addrs list. ZAP checks both the
// client address and the Host header of API requests against this list.
type AllowEntry struct {
	Name  string
	Regex bool
}

// Config is everything the launcher reads from the environment.
type Config struct {
	APIKey      string
	KeySource   string
	Allow       []AllowEntry
	PassThrough []string // Java regexes matched against host:port
	ExcludeURLs []string // the same sites as URL regexes, excluded from recording
	GuardAddr   string   // set at run time: the egress guard's loopback address
	Session     string   // empty: ZAP's default untitled session
	StopTimeout int      // seconds
	CADays      int
	CAFile      string // CA (cert + key) ZAP loads
	PscanOff    []int  // passive rule IDs disabled at every start
	ExtraArgs   []string

	APIHTTPS      bool     // api.secure: the API answers over HTTPS only
	Guard         bool     // route ZAP's outbound traffic through the egress guard
	PublicOnly    bool     // the guard refuses destinations that are not public addresses
	ReadOnly      bool     // the guard refuses methods other than GET and HEAD
	SkipVerify    []string // host regexes the guard does not verify
	TLSCAFile     string   // extra roots the guard trusts
	MaxResponseMB int      // per-response cap (decoded) in the guard
	MaxInflightMB int      // all responses the guard is passing at once
	MemLimit      int64    // container memory limit in bytes (0: none found)
	ShareDir      string   // shared with the sidecar: API key, public CA, origins log
	Rotate        string   // off, daily, weekly, monthly
	KeepSessions  int      // rotated sessions kept, current included
	KeyFromEnv    bool     // the key came from ZAP_API_KEY (visible in docker inspect)
	AllowDefault  bool     // ZAP_API_ALLOW was not set
}

func splitList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == '\r' })
}

func boolEnv(name string, def bool) (bool, error) {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(name)))
	switch v {
	case "":
		return def, nil
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	}
	return false, fmt.Errorf("%s=%q: use true or false", name, v)
}

func intEnv(name string, def, min, max int) (int, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < min || n > max {
		return 0, fmt.Errorf("%s=%q: need a whole number from %d to %d", name, v, min, max)
	}
	return n, nil
}

// ResolveKey returns the API key and where it came from. With create set it
// generates and persists a key when none is configured; without it (the
// healthcheck and api-key commands) a missing key is an error.
func ResolveKey(create bool) (key, source string, err error) {
	if v, ok := os.LookupEnv("ZAP_API_KEY"); ok && v != "" {
		key, source = strings.TrimSpace(v), "ZAP_API_KEY"
	} else if f := os.Getenv("ZAP_API_KEY_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return "", "", fmt.Errorf("ZAP_API_KEY_FILE: %w", err)
		}
		key, source = strings.TrimSpace(string(b)), f
	} else if b, err := os.ReadFile(KeyFile); err == nil {
		key, source = strings.TrimSpace(string(b)), KeyFile
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", "", fmt.Errorf("%s: %w", KeyFile, err)
	} else if !create {
		return "", "", fmt.Errorf("no API key: set ZAP_API_KEY or ZAP_API_KEY_FILE, or start the container once to generate %s", KeyFile)
	} else {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return "", "", err
		}
		key = hex.EncodeToString(buf)
		if err := writeFileAtomic(KeyFile, []byte(key+"\n"), 0o600); err != nil {
			return "", "", fmt.Errorf("saving generated API key: %w", err)
		}
		source = KeyFile + " (generated)"
	}
	if err := ValidateKey(key); err != nil {
		return "", "", fmt.Errorf("API key from %s: %w", source, err)
	}
	return key, source, nil
}

// ValidateKey rejects short keys and characters that would need escaping in
// a URL query string (browsers pass the key as ?apikey=).
func ValidateKey(key string) error {
	if len(key) < minKeyLen {
		return fmt.Errorf("must be at least %d characters (got %d)", minKeyLen, len(key))
	}
	if !keyChars.MatchString(key) {
		return errors.New("may contain only letters, digits and . _ ~ -")
	}
	return nil
}

// ParseAllow turns ZAP_API_ALLOW into api.addrs entries. Accepted forms:
// an IPv4 or IPv6 address, an IPv4 CIDR range, a hostname, or re:<regex>.
func ParseAllow(s string) ([]AllowEntry, error) {
	var out []AllowEntry
	seen := map[string]bool{}
	add := func(e AllowEntry) {
		k := fmt.Sprintf("%t|%s", e.Regex, strings.ToLower(e.Name))
		if !seen[k] {
			seen[k] = true
			out = append(out, e)
		}
	}
	for _, b := range builtinAllow {
		add(AllowEntry{Name: b})
	}
	for _, item := range splitList(s) {
		switch {
		case strings.HasPrefix(item, "re:"):
			re := strings.TrimPrefix(item, "re:")
			if _, err := regexp.Compile(re); err != nil || re == "" {
				return nil, fmt.Errorf("ZAP_API_ALLOW: invalid regex %q", re)
			}
			if allowsEveryone(re) {
				return nil, fmt.Errorf("ZAP_API_ALLOW: %q would allow every address; list your networks instead", item)
			}
			add(AllowEntry{Name: re, Regex: true})
		case strings.Contains(item, "/"):
			re, err := CIDRRegex(item)
			if err != nil {
				return nil, fmt.Errorf("ZAP_API_ALLOW: %w", err)
			}
			add(AllowEntry{Name: re, Regex: true})
		case net.ParseIP(item) != nil:
			add(AllowEntry{Name: javaAddr(net.ParseIP(item))})
		case hostnameRule.MatchString(item):
			add(AllowEntry{Name: strings.ToLower(item)})
		default:
			return nil, fmt.Errorf("ZAP_API_ALLOW: %q is not an address, IPv4 CIDR, hostname or re:<regex>", item)
		}
	}
	return out, nil
}

// javaAddr writes an address the way ZAP sees a client's, whose text it
// compares with the entries: Java never shortens an IPv6 address.
func javaAddr(ip net.IP) string {
	if ip.To4() != nil {
		return ip.String()
	}
	parts := make([]string, 0, 8)
	for i := 0; i < 16; i += 2 {
		parts = append(parts, strconv.FormatUint(uint64(ip[i])<<8|uint64(ip[i+1]), 16))
	}
	return strings.Join(parts, ":")
}

// Addresses and names that have nothing in common but their form. A pattern
// that matches all the addresses of one kind matches every address of it, and
// no pattern written for real hosts matches one of the names.
var (
	strangeIPv4  = []string{"8.31.207.4", "93.184.215.14", "203.0.113.250"}
	strangeIPv6  = []string{"2001:db8::9f3:1", "2a00:1450:4001:82f:0:0:0:200e", "2606:4700:0:0:0:0:6810:84e5"}
	strangeNames = []string{"qzjxkw.vqhxz", "k3v9q2.w8z4j7.x5n1m6", "a-b.c7-d.zq9w", "xn--4gbrim.w0"}
)

// strangerMatched returns a name from nobody's network that re matches, or "".
func strangerMatched(re *regexp.Regexp) string {
	for _, n := range strangeNames {
		if re.MatchString(n) {
			return n
		}
	}
	return ""
}

// allowsEveryone reports whether a ZAP_API_ALLOW regex lets everyone in,
// however it is written. ZAP matches it against the whole client address and
// the whole Host name.
func allowsEveryone(re string) bool {
	rx, err := regexp.Compile("^(?:" + re + ")$")
	if err != nil {
		return false
	}
	all := func(addrs []string) bool {
		return !slices.ContainsFunc(addrs, func(a string) bool { return !rx.MatchString(a) })
	}
	return all(strangeIPv4) || all(strangeIPv6) || strangerMatched(rx) != ""
}

const octetRe = `(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])`

// CIDRRegex returns an anchored regex that matches exactly the dotted-quad
// IPv4 addresses inside the range, in the canonical form Java prints them.
func CIDRRegex(cidr string) (string, error) {
	ip, n, err := net.ParseCIDR(cidr)
	if err != nil || ip.To4() == nil {
		return "", fmt.Errorf("%q is not an IPv4 CIDR range (IPv6 ranges are not supported; use re:<regex>)", cidr)
	}
	ones, _ := n.Mask.Size()
	if ones == 0 {
		return "", fmt.Errorf("%q would allow every address; list your networks instead", cidr)
	}
	base := n.IP.To4()
	parts := make([]string, 4)
	for i := 0; i < 4; i++ {
		bits := ones - 8*i // network bits that fall in this octet
		switch {
		case bits >= 8:
			parts[i] = strconv.Itoa(int(base[i]))
		case bits <= 0:
			parts[i] = octetRe
		default:
			lo := int(base[i])
			hi := lo + (1 << (8 - bits)) - 1
			alts := make([]string, 0, hi-lo+1)
			for v := lo; v <= hi; v++ {
				alts = append(alts, strconv.Itoa(v))
			}
			parts[i] = "(?:" + strings.Join(alts, "|") + ")"
		}
	}
	return "^" + strings.Join(parts, `\.`) + "$", nil
}

// PassThroughRegex turns a ZAP_PASSTHROUGH entry into the regex ZAP matches
// against a request's host:port. A domain covers itself and its subdomains
// on any port; re:<regex> is used as given.
func PassThroughRegex(item string) (string, error) {
	if strings.HasPrefix(item, "re:") {
		re := strings.TrimPrefix(item, "re:")
		if _, err := regexp.Compile(re); err != nil || re == "" {
			return "", fmt.Errorf("ZAP_PASSTHROUGH: invalid regex %q", re)
		}
		return re, nil
	}
	d := passHost(item)
	if !hostnameRule.MatchString(d) && net.ParseIP(strings.Trim(d, "[]")) == nil {
		return "", fmt.Errorf("ZAP_PASSTHROUGH: %q is not a domain, IP address or re:<regex>", item)
	}
	return `^(?:.*\.)?` + regexp.QuoteMeta(d) + `(?::[0-9]+)?$`, nil
}

// passHost returns the host of a ZAP_PASSTHROUGH entry as it stands in a URL:
// browsers write an IPv6 address in brackets, and in its shortest form.
func passHost(item string) string {
	d := strings.ToLower(strings.TrimPrefix(item, "*."))
	ip := net.ParseIP(strings.Trim(d, "[]"))
	switch {
	case ip == nil:
		return d
	case ip.To4() == nil:
		return "[" + ip.String() + "]"
	}
	return ip.String()
}

// PassThroughURLRegex turns a ZAP_PASSTHROUGH entry into a URL regex for
// ZAP's "exclude from proxy" list. Pass-through only applies to HTTPS
// (CONNECT); the exclusion keeps plain-HTTP requests to the same sites out of
// the session too. They are still forwarded. A re:<regex> entry is matched
// against host[:port], as for pass-through; one leading ^ and trailing $ are
// dropped so it can sit inside the URL pattern.
func PassThroughURLRegex(item string) string {
	const tail = `(?:[/?#].*)?$`
	if strings.HasPrefix(item, "re:") {
		re := strings.TrimPrefix(item, "re:")
		re = strings.TrimSuffix(strings.TrimPrefix(re, "^"), "$")
		return `(?i)^https?://(?:` + re + `)` + tail
	}
	return `(?i)^https?://(?:[^/?#@]*\.)?` + regexp.QuoteMeta(passHost(item)) + `(?::[0-9]+)?` + tail
}

// ParseRuleIDs reads ZAP_PSCAN_DISABLE: passive rule IDs separated by commas
// or spaces.
func ParseRuleIDs(s string) ([]int, error) {
	var ids []int
	seen := map[int]bool{}
	for _, item := range splitList(s) {
		n, err := strconv.Atoi(item)
		if err != nil || n < 1 || n > 9999999 {
			return nil, fmt.Errorf("ZAP_PSCAN_DISABLE: %q is not a passive rule ID (a number such as 10094)", item)
		}
		if !seen[n] {
			seen[n] = true
			ids = append(ids, n)
		}
	}
	return ids, nil
}

// launcherOwned are the ZAP option prefixes the launcher sets itself: every
// api.* key (the key, who may call the API, HTTPS, and switches such as
// api.disablekey or api.autofillkey that would undo them) and the proxy
// settings, one of them also by the old name that ZAP still takes over from.
// Passing them as extra arguments would silently weaken or break the
// configuration.
var launcherOwned = []string{"api.", "network.localServers.mainProxy", "network.connection.httpProxy", "connection.proxyChain"}

// configKey returns the option of a -config argument as launcherOwned has it,
// in lower case. It reads the key as ZAP's configuration does: two dots stand
// for a dot within a name, dots in front are skipped, and an index in brackets
// is dropped with whatever follows it in the name. So "api(0).disablekey",
// "api(0)x...disablekey" and ".api.disablekey" are all api.disablekey.
func configKey(arg string) string {
	key, _, _ := strings.Cut(strings.ToLower(arg), "=")
	var names []string
	for _, part := range strings.Split(strings.ReplaceAll(strings.TrimSpace(key), "..", ""), ".") {
		if name, _, _ := strings.Cut(part, "("); name != "" {
			names = append(names, name)
		}
	}
	return strings.Join(names, ".")
}

// checkExtraArgs refuses extra ZAP arguments that would undo what the
// launcher or the image sets up. The add-on options make ZAP download
// add-ons from the marketplace at start: unpinned code, and possibly the
// active scan rules the image leaves out.
func checkExtraArgs(args []string) error {
	for i, a := range args {
		switch strings.ToLower(a) {
		case "-host", "-port", "-dir", "-installdir", "-certload", "-session", "-newsession", "-configfile", "-cmd", "-daemon":
			return fmt.Errorf("argument %s is set by the launcher and cannot be overridden", a)
		case "-addoninstall", "-addoninstallall", "-addonuninstall", "-addonupdate":
			return fmt.Errorf("argument %s is refused: the image's add-ons are pinned and checked at build time (addons.lock)", a)
		case "-config":
			if i+1 >= len(args) {
				return fmt.Errorf("-config needs key=value")
			}
			key := configKey(args[i+1])
			for _, p := range launcherOwned {
				if strings.HasPrefix(key, strings.ToLower(p)) {
					return fmt.Errorf("-config %s: %s options are set by the launcher (see the README for the environment variables)", args[i+1], strings.TrimSuffix(p, "."))
				}
			}
		}
	}
	return nil
}

// LoadConfig reads the environment. create controls API key generation.
func LoadConfig(args []string, create bool) (*Config, error) {
	c := &Config{ExtraArgs: args}
	var err error
	if c.APIKey, c.KeySource, err = ResolveKey(create); err != nil {
		return nil, err
	}
	c.KeyFromEnv = c.KeySource == "ZAP_API_KEY"
	allow, ok := os.LookupEnv("ZAP_API_ALLOW")
	if !ok {
		allow = defaultAllow
		c.AllowDefault = true
	}
	if c.Allow, err = ParseAllow(allow); err != nil {
		return nil, err
	}
	for _, item := range splitList(os.Getenv("ZAP_PASSTHROUGH")) {
		re, err := PassThroughRegex(item)
		if err != nil {
			return nil, err
		}
		c.PassThrough = append(c.PassThrough, re)
		c.ExcludeURLs = append(c.ExcludeURLs, PassThroughURLRegex(item))
	}
	c.Session = "passive"
	if v, ok := os.LookupEnv("ZAP_SESSION"); ok {
		c.Session = strings.TrimSpace(v)
	}
	if c.Session == "none" {
		c.Session = ""
	} else if !sessionName.MatchString(c.Session) {
		return nil, fmt.Errorf("ZAP_SESSION=%q: use a simple name (letters, digits, . _ -) or none", c.Session)
	}
	c.Rotate = "weekly"
	if v, ok := os.LookupEnv("ZAP_SESSION_ROTATE"); ok {
		c.Rotate = strings.ToLower(strings.TrimSpace(v))
	}
	if !rotations[c.Rotate] {
		return nil, fmt.Errorf("ZAP_SESSION_ROTATE=%q: use off, daily, weekly or monthly", c.Rotate)
	}
	if c.Rotate != "off" && len(c.Session) > 50 {
		return nil, fmt.Errorf("ZAP_SESSION=%q: keep it to 50 characters when ZAP_SESSION_ROTATE is on (the period is appended)", c.Session)
	}
	if c.KeepSessions, err = intEnv("ZAP_SESSION_KEEP", 4, 1, 1000); err != nil {
		return nil, err
	}
	if c.APIHTTPS, err = boolEnv("ZAP_API_HTTPS", true); err != nil {
		return nil, err
	}
	if c.Guard, err = boolEnv("ZAP_EGRESS_GUARD", true); err != nil {
		return nil, err
	}
	if c.PublicOnly, err = boolEnv("ZAP_EGRESS_PUBLIC_ONLY", false); err != nil {
		return nil, err
	}
	if c.ReadOnly, err = boolEnv("ZAP_EGRESS_READ_ONLY", false); err != nil {
		return nil, err
	}
	if (c.PublicOnly || c.ReadOnly) && !c.Guard {
		return nil, fmt.Errorf("ZAP_EGRESS_PUBLIC_ONLY and ZAP_EGRESS_READ_ONLY need the egress guard (ZAP_EGRESS_GUARD=true)")
	}
	for _, item := range splitList(os.Getenv("ZAP_TLS_SKIP_VERIFY")) {
		re, err := SkipVerifyRegex(item)
		if err != nil {
			return nil, err
		}
		c.SkipVerify = append(c.SkipVerify, re)
	}
	c.TLSCAFile = strings.TrimSpace(os.Getenv("ZAP_TLS_CA_FILE"))
	if c.TLSCAFile != "" {
		if _, _, err := rootPool(c.TLSCAFile); err != nil {
			return nil, err
		}
	}
	if c.MaxResponseMB, err = intEnv("ZAP_MAX_RESPONSE_MB", defaultMaxResponseMB, 1, 1024); err != nil {
		return nil, err
	}
	c.ShareDir = strings.TrimSpace(os.Getenv("ZAP_SHARE_DIR"))
	if c.ShareDir != "" && !filepath.IsAbs(c.ShareDir) {
		return nil, fmt.Errorf("ZAP_SHARE_DIR=%q: use an absolute path", c.ShareDir)
	}
	c.MemLimit = memLimit()
	if c.MaxInflightMB, err = intEnv("ZAP_MAX_INFLIGHT_MB", defaultInflightMB(c.MemLimit), 16, 8192); err != nil {
		return nil, err
	}
	if c.MaxInflightMB < c.MaxResponseMB {
		return nil, fmt.Errorf("ZAP_MAX_INFLIGHT_MB (%d) must be at least ZAP_MAX_RESPONSE_MB (%d)", c.MaxInflightMB, c.MaxResponseMB)
	}
	if c.StopTimeout, err = intEnv("ZAP_STOP_TIMEOUT", 45, 5, 600); err != nil {
		return nil, err
	}
	if c.CADays, err = intEnv("ZAP_CA_DAYS", defaultDays, 2, 7300); err != nil {
		return nil, err
	}
	off, ok := os.LookupEnv("ZAP_PSCAN_DISABLE")
	if !ok {
		off = defaultPscanOff
	}
	if c.PscanOff, err = ParseRuleIDs(off); err != nil {
		return nil, err
	}
	c.CAFile = CAFile
	if f := os.Getenv("ZAP_CA_FILE"); f != "" {
		c.CAFile = f
	}
	if err := checkExtraArgs(args); err != nil {
		return nil, err
	}
	return c, nil
}

// writeFileAtomic writes via a temporary file in the same directory, so a
// crash never leaves a truncated key or CA behind.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
