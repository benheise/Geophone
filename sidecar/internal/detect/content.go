package detect

// Content checks: documents and debug pages a site should not serve
// (API specifications, GraphQL introspection, source maps, phpinfo, framework
// debuggers, Spring Boot Actuator, .git and .env files, status pages,
// metrics, backups), cloud-storage and internal host references, endpoints
// referenced from JavaScript, and favicon hashes for pivoting. Directory
// listings are left to ZAP's own rule 10033.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/bits"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/tdewolff/parse/v2"
	"github.com/tdewolff/parse/v2/js"
)

// ------------------------------------------------------------ Exposure ---

type exposure struct {
	name   string
	risk   Risk
	cwe    int
	desc   string
	sol    string
	detect func(m *Message, body string) (string, bool)
}

var (
	phpinfoRe      = regexp.MustCompile(`<title>PHP \d[^<]{0,40}- phpinfo\(\)</title>|<h1 class="p">PHP Version \d`)
	werkzeugRe     = regexp.MustCompile(`The debugger caught an exception in your WSGI application|// Werkzeug Debugger</title>`)
	djangoDebugRe  = regexp.MustCompile(`You're seeing this error because you have <code>DEBUG = True</code>`)
	whoopsRe       = regexp.MustCompile(`<title>Whoops! There was an error\.</title>|Whoops, looks like something went wrong\.`)
	railsDebugRe   = regexp.MustCompile(`<title>Action Controller: Exception caught</title>`)
	apacheStatusRe = regexp.MustCompile(`<title>Apache Status</title>`)
	stubStatusRe   = regexp.MustCompile(`(?m)^Active connections: \d+\s*\nserver accepts handled requests`)
	envLineRe      = regexp.MustCompile(`(?m)^[A-Z][A-Z0-9_]{2,}=\S*$`)
	envSecretRe    = regexp.MustCompile(`(?m)^[A-Z0-9_]*(?:SECRET|PASSWORD|PASS|TOKEN|KEY|DSN)[A-Z0-9_]*=\S+`)
	sourceMapRefRe = regexp.MustCompile(`(?m)^//[#@] sourceMappingURL=(\S+)\s*$`)
	openapiYAMLRe  = regexp.MustCompile(`(?m)^(?:openapi: ?["']?3\.|swagger: ?["']?2\.0)`)
)

func jsonObject(body string) map[string]any {
	t := strings.TrimSpace(body)
	if !strings.HasPrefix(t, "{") {
		return nil
	}
	var v map[string]any
	if json.Unmarshal([]byte(t), &v) != nil {
		return nil
	}
	return v
}

var exposures = []exposure{
	{"API Specification Exposed", Info, 200, "An OpenAPI or Swagger document describes this API's endpoints and parameters.",
		"Publish API documentation deliberately; keep internal APIs' specifications off production.",
		func(m *Message, b string) (string, bool) {
			if obj := jsonObject(b); obj != nil {
				_, oa := obj["openapi"]
				_, sw := obj["swagger"]
				if p, ok := obj["paths"].(map[string]any); ok && (oa || sw) {
					title := ""
					if info, ok := obj["info"].(map[string]any); ok {
						title, _ = info["title"].(string)
					}
					return fmt.Sprintf("%d paths, title %q", len(p), title), true
				}
				return "", false
			}
			if loc := openapiYAMLRe.FindStringIndex(b); loc != nil {
				return strings.TrimSpace(b[loc[0]:loc[1]]), true
			}
			return "", false
		}},
	{"GraphQL Introspection Enabled", Low, 200, "The GraphQL endpoint answered an introspection query, which lists every type, query and mutation it offers.",
		"Disable introspection in production, or restrict it to authenticated developers.",
		func(m *Message, b string) (string, bool) {
			if !strings.Contains(b, `"__schema"`) {
				return "", false
			}
			if obj := jsonObject(b); obj != nil {
				if data, ok := obj["data"].(map[string]any); ok {
					if s, ok := data["__schema"].(map[string]any); ok {
						if _, ok := s["types"]; ok {
							return `data.__schema.types present`, true
						}
					}
				}
			}
			return "", false
		}},
	{"Source Map Exposed", Low, 540, "A JavaScript source map is served. It reconstructs the original source, file names and comments of the bundled code, and names its dependencies.",
		"Don't deploy source maps to production, or restrict them to internal users.",
		func(m *Message, b string) (string, bool) {
			obj := jsonObject(b)
			if obj == nil {
				return "", false
			}
			v, _ := obj["version"].(float64)
			srcs, ok := obj["sources"].([]any)
			if v != 3 || !ok {
				return "", false
			}
			if _, ok := obj["mappings"]; !ok {
				return "", false
			}
			var sample []string
			for _, s := range srcs {
				if str, ok := s.(string); ok && len(sample) < 5 {
					sample = append(sample, str)
				}
			}
			return fmt.Sprintf("%d sources, e.g. %s", len(srcs), strings.Join(sample, ", ")), true
		}},
	{"phpinfo() Page Exposed", Medium, 200, "A phpinfo() page shows PHP's full configuration: versions, paths, loaded modules and environment variables, sometimes credentials.",
		"Remove the page from production.",
		func(m *Message, b string) (string, bool) { return firstMatch(phpinfoRe, b) }},
	{"Werkzeug Debugger Exposed", High, 489, "The Werkzeug interactive debugger is reachable. Its console runs Python code on the server; the PIN that guards it can often be derived from information the server discloses.",
		"Never run with debug=True in production.",
		func(m *Message, b string) (string, bool) { return firstMatch(werkzeugRe, b) }},
	{"Django Debug Mode", Medium, 489, "A Django error page with DEBUG = True shows settings, the stack trace and local variables.",
		"Set DEBUG = False in production.",
		func(m *Message, b string) (string, bool) { return firstMatch(djangoDebugRe, b) }},
	{"PHP Debug Error Page (Whoops/Ignition)", Medium, 489, "A PHP framework's debug error page shows the stack trace, source excerpts and environment.",
		"Turn off debug mode (for Laravel, APP_DEBUG=false).",
		func(m *Message, b string) (string, bool) { return firstMatch(whoopsRe, b) }},
	{"Rails Debug Error Page", Medium, 489, "A Rails development error page shows the stack trace, request parameters and source excerpts.",
		"Run production with config.consider_all_requests_local = false.",
		func(m *Message, b string) (string, bool) { return firstMatch(railsDebugRe, b) }},
	{"Spring Boot Actuator Exposed", Medium, 200, "Spring Boot Actuator endpoints are reachable. env, configprops and heapdump in particular reveal configuration and secrets.",
		"Expose only health (and info) over HTTP, behind authentication: management.endpoints.web.exposure.include=health.",
		func(m *Message, b string) (string, bool) {
			obj := jsonObject(b)
			if obj == nil {
				return "", false
			}
			if _, ok := obj["propertySources"]; ok {
				if _, ok := obj["activeProfiles"]; ok {
					return "actuator/env: propertySources and activeProfiles", true
				}
			}
			if links, ok := obj["_links"].(map[string]any); ok {
				if self, ok := links["self"].(map[string]any); ok {
					if href, _ := self["href"].(string); strings.HasSuffix(href, "/actuator") {
						var names []string
						for k := range links {
							names = append(names, k)
						}
						sort.Strings(names)
						return "actuator index: " + strings.Join(names, ", "), true
					}
				}
			}
			return "", false
		}},
	{"Git Repository Exposed", High, 538, "The site serves its .git directory. The repository, its history and often credentials can be downloaded from it.",
		"Block access to /.git on the web server and remove it from the document root.",
		func(m *Message, b string) (string, bool) {
			if strings.HasSuffix(m.URL.Path, "/.git/config") && strings.Contains(b, "[core]") && strings.Contains(b, "repositoryformatversion") {
				return "[core] repositoryformatversion", true
			}
			if strings.HasSuffix(m.URL.Path, "/.git/HEAD") && strings.HasPrefix(b, "ref: refs/heads/") {
				return Truncate(strings.TrimSpace(b), 60), true
			}
			return "", false
		}},
	{"Environment File Exposed", High, 538, "A .env file is served. These hold application secrets: database passwords, API keys, signing keys.",
		"Keep .env outside the document root and block dotfiles on the web server. Rotate everything in it.",
		func(m *Message, b string) (string, bool) {
			base := path.Base(m.URL.Path)
			if !strings.HasPrefix(base, ".env") || m.IsHTML() {
				return "", false
			}
			if len(envLineRe.FindAllString(b, 5)) >= 3 && envSecretRe.MatchString(b) {
				return fmt.Sprintf("%d KEY=VALUE lines", len(envLineRe.FindAllString(b, -1))), true
			}
			return "", false
		}},
	{"Server Status Page Exposed", Medium, 200, "Apache's server-status page lists the requests being served, client addresses and URLs.",
		"Restrict mod_status to localhost or an admin network.",
		func(m *Message, b string) (string, bool) { return firstMatch(apacheStatusRe, b) }},
	{"nginx stub_status Exposed", Low, 200, "nginx's stub_status page shows connection counters.",
		"Restrict stub_status to localhost or an admin network.",
		func(m *Message, b string) (string, bool) { return firstMatch(stubStatusRe, b) }},
	{"Metrics Endpoint Exposed", Low, 200, "A Prometheus metrics endpoint is public. Metric names and labels often reveal internal hosts, versions and usage.",
		"Serve metrics on an internal port or behind authentication.",
		func(m *Message, b string) (string, bool) {
			if strings.HasSuffix(m.URL.Path, "/metrics") && strings.Contains(b, "# HELP ") && strings.Contains(b, "# TYPE ") {
				return "# HELP / # TYPE lines", true
			}
			return "", false
		}},
	{"Backup or Editor File Served", Low, 530, "A backup or editor file is served. These often hold source code or configuration that the server would normally execute or hide.",
		"Remove backup files from the document root and block these extensions.",
		func(m *Message, b string) (string, bool) {
			p := strings.ToLower(m.URL.Path)
			for _, ext := range []string{".bak", ".old", ".orig", ".save", ".swp", ".swo", "~", ".sql", ".tmp"} {
				if strings.HasSuffix(p, ext) && m.Status == 200 && !m.IsHTML() && len(b) > 0 {
					return "path ends in " + ext, true
				}
			}
			return "", false
		}},
}

func firstMatch(re *regexp.Regexp, b string) (string, bool) {
	if loc := re.FindStringIndex(b); loc != nil {
		return Truncate(b[loc[0]:loc[1]], 120), true
	}
	return "", false
}

// ExposureDetector reports documents and debug pages that shouldn't be public.
type ExposureDetector struct{}

func (ExposureDetector) Name() string { return "exposure" }

func (d ExposureDetector) Inspect(_ context.Context, m *Message, emit Emit) {
	if m.Status < 200 || m.Status >= 600 || len(m.RespBody) == 0 {
		return
	}
	body := clip(m.RespBody)
	for _, e := range exposures {
		ev, ok := e.detect(m, body)
		if !ok {
			continue
		}
		f := Base(d.Name(), m, e.name+":"+m.URL.Path)
		f.Name = e.name
		f.Risk = e.risk
		f.Confidence = ConfMedium
		f.Evidence = ev
		f.Description = e.desc
		f.Solution = e.sol
		f.CWE = e.cwe
		emit(f)
	}
	if m.IsJS() {
		if mm := sourceMapRefRe.FindStringSubmatch(body); mm != nil && !strings.HasPrefix(mm[1], "data:") {
			f := Base(d.Name(), m, "sourcemap-ref:"+m.URL.Path)
			f.Name = "Source Map Referenced"
			f.Risk = Info
			f.Evidence = Truncate(mm[0], 160)
			f.Description = "This script names a source map. If it is served, it reconstructs the original source; the sidecar reports it as \"Source Map Exposed\" when a browser fetches it."
			emit(f)
		}
	}
}

// ---------------------------------------------- Cloud storage, internal --

var cloudRefs = []struct {
	provider string
	re       *regexp.Regexp
}{
	{"Amazon S3", regexp.MustCompile(`\b([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\.s3(?:[.-](?:dualstack\.)?[a-z0-9-]+)?\.amazonaws\.com\b`)},
	{"Amazon S3", regexp.MustCompile(`\bs3(?:[.-][a-z0-9-]+)?\.amazonaws\.com/([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\b`)},
	{"Google Cloud Storage", regexp.MustCompile(`\bstorage\.googleapis\.com/([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])\b`)},
	{"Google Cloud Storage", regexp.MustCompile(`\b([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])\.storage\.googleapis\.com\b`)},
	{"Azure Blob Storage", regexp.MustCompile(`\b([a-z0-9]{3,24})\.blob\.core\.windows\.net\b`)},
	{"DigitalOcean Spaces", regexp.MustCompile(`\b([a-z0-9][a-z0-9-]{1,61}[a-z0-9])\.[a-z0-9-]+\.digitaloceanspaces\.com\b`)},
	{"Firebase Realtime Database", regexp.MustCompile(`\b([a-z0-9-]{4,})\.firebaseio\.com\b`)},
	{"Firebase Storage", regexp.MustCompile(`\bfirebasestorage\.googleapis\.com/v0/b/([a-z0-9.-]+)`)},
}

var (
	// Only in URLs: minified code is full of "e.local" and "t.internal".
	internalHostRe = regexp.MustCompile(`\b(?:https?|wss?|ftp)://(?:[^/@\s"'<>]+@)?((?:[a-z0-9-]+\.)+(?:internal|local|corp|lan|intranet|localdomain|home\.arpa))(?::\d{2,5})?\b`)
	userinfoRe     = regexp.MustCompile(`://[^/@\s"'<>]+@`) // user:password@ in a URL: never evidence
	sasRe          = regexp.MustCompile(`https://[a-z0-9]{3,24}\.(?:blob|file|queue|table|dfs)\.core\.windows\.net/[^\s"'<>]*\bsig=[A-Za-z0-9%+/=]{20,}`)
)

// ReferencesDetector lists cloud storage and internal hosts named in pages
// and scripts, and Azure SAS URLs (credentials in a URL).
type ReferencesDetector struct{}

func (ReferencesDetector) Name() string { return "refs" }

func (d ReferencesDetector) Inspect(_ context.Context, m *Message, emit Emit) {
	if !m.IsText() || len(m.RespBody) == 0 {
		return
	}
	body := strings.ToLower(clip(m.RespBody))
	for _, c := range cloudRefs {
		for _, mm := range c.re.FindAllStringSubmatch(body, 20) {
			name := mm[1]
			f := Base(d.Name(), m, "cloud:"+c.provider+":"+name)
			f.Name = "Cloud Storage Referenced"
			f.Risk = Info
			f.Evidence = mm[0]
			f.Description = fmt.Sprintf("The page refers to %s bucket or account %q. Check its access policy: public listing or writes are common misconfigurations.", c.provider, name)
			f.Data = map[string]any{"provider": c.provider, "bucket": name}
			emit(f)
		}
	}
	for _, mm := range internalHostRe.FindAllStringSubmatch(body, 20) {
		host := mm[1]
		f := Base(d.Name(), m, "internal:"+host)
		f.Name = "Internal Hostname Referenced"
		f.Risk = Low
		f.Evidence = userinfoRe.ReplaceAllString(mm[0], "://")
		f.Description = fmt.Sprintf("The response names the internal host %q, which reveals internal naming and network layout.", host)
		f.Solution = "Keep internal hostnames out of client-side code and responses."
		f.CWE = 200
		emit(f)
	}
	raw := clip(m.RespBody)
	for _, sas := range sasRe.FindAllString(raw, 5) {
		f := Base(d.Name(), m, "sas:"+shortHash(sas))
		f.Name = "Azure SAS Token in Page"
		f.Risk = Medium
		f.Evidence = Truncate(sas[:strings.Index(sas, "sig=")+4], 160) + "[redacted]"
		f.Description = "A shared access signature URL is embedded in the page. Anyone with the URL has the access it grants until it expires."
		f.Solution = "Issue short-lived, least-privilege SAS tokens per user, from the server, when needed."
		f.CWE = 522
		emit(f)
	}
}

// ---------------------------------------------------- JS endpoints -------

var (
	endpointRe  = regexp.MustCompile(`^(?:https?://[a-z0-9.-]+(?::\d+)?)?/(?:[A-Za-z0-9_.~!$&'()*+,;=:@%{}-]+/?)*(?:\?[A-Za-z0-9_.~!$&'()*+,;=:@%/?{}-]*)?$`)
	staticExtRe = regexp.MustCompile(`(?i)\.(?:png|jpe?g|gif|svg|webp|ico|css|woff2?|ttf|eot|map|mp4|webm|mp3)(?:\?|$)`)
)

// JSEndpointsDetector lists the paths and URLs a script refers to, read
// from its syntax tree (string and template literals), so endpoints built by
// concatenation are found too.
type JSEndpointsDetector struct{}

func (JSEndpointsDetector) Name() string { return "js-endpoints" }

type literalCollector struct{ out []string }

func (c *literalCollector) Enter(n js.INode) js.IVisitor {
	switch v := n.(type) {
	case *js.LiteralExpr:
		if v.TokenType == js.StringToken && len(v.Data) >= 2 {
			c.out = append(c.out, string(v.Data[1:len(v.Data)-1]))
		}
	case *js.TemplateExpr:
		if v.Tag != nil {
			break // tagged templates (css`...`, html`...`) aren't URLs
		}
		piece := func(raw []byte) []byte {
			raw = bytes.TrimPrefix(raw, []byte("`"))
			raw = bytes.TrimPrefix(raw, []byte("}"))
			raw = bytes.TrimSuffix(raw, []byte("${"))
			return bytes.TrimSuffix(raw, []byte("`"))
		}
		var b strings.Builder
		for _, p := range v.List {
			b.Write(piece(p.Value))
			b.WriteString("{var}")
		}
		b.Write(piece(v.Tail))
		c.out = append(c.out, b.String())
	case *js.BinaryExpr:
		if v.Op == js.AddToken {
			l, lok := v.X.(*js.LiteralExpr)
			if lok && l.TokenType == js.StringToken && len(l.Data) >= 2 {
				c.out = append(c.out, string(l.Data[1:len(l.Data)-1])+"{var}")
			}
		}
	}
	return c
}

func (c *literalCollector) Exit(js.INode) {}

// ParseMax is the largest script that is parsed into a syntax tree. The tree
// of a hostile script can take 200 times the script's size (a 4 MiB object
// literal of shorthand properties took 880 MiB here, and killed the sidecar
// at its 384 MiB limit on every restart). Larger scripts are read with
// stringLiteralRe instead, which finds quoted paths and URLs but does not
// join concatenations or templates.
var ParseMax = 256 << 10

// stringLiteralRe matches a quoted path or URL: the same strings the syntax
// tree gives, without the concatenations.
var stringLiteralRe = regexp.MustCompile("[\"'`]((?:/|https?://)[^\"'`\\s\\\\<>]{2,300})[\"'`]")

// ExtractEndpoints returns the endpoint-like strings in a script.
func ExtractEndpoints(src []byte) ([]string, error) {
	var found []string
	if len(src) > ParseMax {
		for _, m := range stringLiteralRe.FindAllSubmatch(src, 20000) {
			found = append(found, string(m[1]))
		}
	} else {
		tree, err := js.Parse(parse.NewInputBytes(src), js.Options{})
		if err != nil {
			return nil, err
		}
		c := &literalCollector{}
		js.Walk(c, tree)
		found = c.out
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range found {
		s = strings.TrimSpace(s)
		if len(s) < 3 || len(s) > 300 || s == "/{var}" || strings.HasPrefix(s, "//") || strings.Contains(s, " ") {
			continue
		}
		if !endpointRe.MatchString(s) || staticExtRe.MatchString(s) {
			continue
		}
		if strings.Count(s, "/") == 1 && len(s) < 4 {
			continue
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out, nil
}

func (d JSEndpointsDetector) Inspect(_ context.Context, m *Message, emit Emit) {
	if !m.IsJS() || len(m.RespBody) == 0 || len(m.RespBody) > 4<<20 {
		return
	}
	eps, err := ExtractEndpoints(m.RespBody)
	if err != nil || len(eps) == 0 {
		return
	}
	shown := eps
	if len(shown) > 60 {
		shown = shown[:60]
	}
	f := Base(d.Name(), m, "endpoints:"+m.URL.Path)
	f.Name = "Endpoints Referenced in JavaScript"
	f.Risk = Info
	f.Evidence = Truncate(strings.Join(shown[:min(5, len(shown))], " "), 200)
	f.Description = fmt.Sprintf("This script refers to %d paths or URLs. They map the application's API surface, including endpoints the UI may never call.", len(eps))
	f.OtherInfo = strings.Join(shown, "\n")
	if len(eps) > len(shown) {
		f.OtherInfo += fmt.Sprintf("\n... and %d more (all in the sidecar's findings log)", len(eps)-len(shown))
	}
	f.Data = map[string]any{"endpoints": eps}
	emit(f)
}

// ------------------------------------------------------------ Favicon ----

// FaviconHash computes the favicon hash Shodan indexes (http.favicon.hash):
// MurmurHash3 (x86, 32-bit, seed 0) of the base64 encoding with a newline
// every 76 characters and at the end, as a signed integer.
func FaviconHash(data []byte) int32 {
	enc := base64.StdEncoding.EncodeToString(data)
	var b strings.Builder
	for i := 0; i < len(enc); i += 76 {
		end := min(i+76, len(enc))
		b.WriteString(enc[i:end])
		b.WriteByte('\n')
	}
	return int32(murmur3([]byte(b.String()), 0))
}

func murmur3(data []byte, seed uint32) uint32 {
	const c1, c2 = 0xcc9e2d51, 0x1b873593
	h := seed
	n := len(data) / 4
	for i := 0; i < n; i++ {
		k := uint32(data[4*i]) | uint32(data[4*i+1])<<8 | uint32(data[4*i+2])<<16 | uint32(data[4*i+3])<<24
		k *= c1
		k = bits.RotateLeft32(k, 15)
		k *= c2
		h ^= k
		h = bits.RotateLeft32(h, 13)
		h = h*5 + 0xe6546b64
	}
	tail := data[4*n:]
	var k uint32
	switch len(tail) {
	case 3:
		k ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k ^= uint32(tail[0])
		k *= c1
		k = bits.RotateLeft32(k, 15)
		k *= c2
		h ^= k
	}
	h ^= uint32(len(data))
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	h *= 0xc2b2ae35
	h ^= h >> 16
	return h
}

// FaviconDetector reports each site's favicon hash.
type FaviconDetector struct{}

func (FaviconDetector) Name() string { return "favicon" }

func (d FaviconDetector) Inspect(_ context.Context, m *Message, emit Emit) {
	p := strings.ToLower(m.URL.Path)
	isIcon := m.MIME == "image/x-icon" || m.MIME == "image/vnd.microsoft.icon" || strings.HasSuffix(p, "/favicon.ico") ||
		(strings.Contains(path.Base(p), "favicon") && strings.HasPrefix(m.MIME, "image/"))
	if !isIcon || m.Status != 200 || len(m.RespBody) == 0 || len(m.RespBody) > 1<<20 {
		return
	}
	h := FaviconHash(m.RespBody)
	f := Base(d.Name(), m, fmt.Sprint(h))
	f.Name = "Favicon Hash"
	f.Risk = Info
	f.Confidence = ConfHigh
	f.Evidence = fmt.Sprint(h)
	f.Description = fmt.Sprintf("The favicon's hash is %d. Search engines for internet-facing hosts index it, so it finds other hosts running the same product or the same site.", h)
	f.OtherInfo = fmt.Sprintf("Shodan: http.favicon.hash:%d", h)
	f.Data = map[string]any{"mmh3": h}
	emit(f)
}
