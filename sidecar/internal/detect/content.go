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
	"errors"
	"fmt"
	"maps"
	"math/bits"
	"net/http"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"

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
	detect func(m *Message, body *exposureBody) (string, bool)
}

var (
	phpinfoRe      = mustLitRegexp(`<title>PHP \d[^<]{0,40}- phpinfo\(\)</title>|<h1 class="p">PHP Version \d`)
	werkzeugRe     = mustLitRegexp(`The debugger caught an exception in your WSGI application|// Werkzeug Debugger</title>`)
	djangoDebugRe  = mustLitRegexp(`You're seeing this error because you have <code>DEBUG = True</code>`)
	whoopsRe       = mustLitRegexp(`<title>Whoops! There was an error\.</title>|<span class="exception_title">`)
	railsDebugRe   = mustLitRegexp(`<title>Action Controller: Exception caught</title>`)
	apacheStatusRe = mustLitRegexp(`<title>Apache Status</title>`)
	stubStatusRe   = mustLitRegexp(`(?m)^Active connections: \d+\s*\nserver accepts handled requests`)
	envLineRe      = regexp.MustCompile(`(?m)^[A-Z][A-Z0-9_]{2,}=\S*$`)
	envSecretRe    = regexp.MustCompile(`(?m)^[A-Z0-9_]*(?:SECRET|PASSWORD|PASS|TOKEN|KEY|DSN)[A-Z0-9_]*=\S+`)
	sourceMapRefRe = mustLitRegexp(`(?m)^//[#@] sourceMappingURL=(\S+)\s*$`)
	openapiYAMLRe  = mustLitRegexp(`(?m)^(?:openapi: ?["']?3\.|swagger: ?["']?2\.0)`)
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

// jsonKeys are the names the exposure checks look up in a JSON body. Each
// check needs at least one of them: openapi or swagger, __schema, sources,
// propertySources or _links.
var jsonKeys = []string{"openapi", "swagger", "__schema", "sources", "propertySources", "_links"}

// exposureBody is a response body with its reading as a JSON object, which
// is made at most once for all the checks (three of them used to parse it
// each), and not at all when none of jsonKeys can be among its names: the
// body does not hold one, and has no \u escape that could spell one.
type exposureBody struct {
	text   string
	parsed bool
	obj    map[string]any
}

func (b *exposureBody) json() map[string]any {
	if b.parsed {
		return b.obj
	}
	b.parsed = true
	need := strings.Contains(b.text, `\u`)
	for i := 0; !need && i < len(jsonKeys); i++ {
		need = strings.Contains(b.text, jsonKeys[i])
	}
	if need {
		b.obj = jsonObject(b.text)
	}
	return b.obj
}

var exposures = []exposure{
	{"API Specification Exposed", Info, 200, "An OpenAPI or Swagger document describes this API's endpoints and parameters.",
		"Publish API documentation deliberately; keep internal APIs' specifications off production.",
		func(m *Message, eb *exposureBody) (string, bool) {
			b := eb.text
			if obj := eb.json(); obj != nil {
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
		func(m *Message, eb *exposureBody) (string, bool) {
			b := eb.text
			if !strings.Contains(b, `"__schema"`) {
				return "", false
			}
			if obj := eb.json(); obj != nil {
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
		func(m *Message, eb *exposureBody) (string, bool) {
			obj := eb.json()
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
		func(m *Message, eb *exposureBody) (string, bool) { return firstMatch(phpinfoRe, eb.text) }},
	{"Werkzeug Debugger Exposed", High, 489, "The Werkzeug interactive debugger is reachable. Its console runs Python code on the server; the PIN that guards it can often be derived from information the server discloses.",
		"Never run with debug=True in production.",
		func(m *Message, eb *exposureBody) (string, bool) { return firstMatch(werkzeugRe, eb.text) }},
	{"Django Debug Mode", Medium, 489, "A Django error page with DEBUG = True shows settings, the stack trace and local variables.",
		"Set DEBUG = False in production.",
		func(m *Message, eb *exposureBody) (string, bool) { return firstMatch(djangoDebugRe, eb.text) }},
	{"PHP Debug Error Page (Whoops/Ignition)", Medium, 489, "A PHP framework's debug error page shows the stack trace, source excerpts and environment.",
		"Turn off debug mode (for Laravel, APP_DEBUG=false).",
		func(m *Message, eb *exposureBody) (string, bool) { return firstMatch(whoopsRe, eb.text) }},
	{"Rails Debug Error Page", Medium, 489, "A Rails development error page shows the stack trace, request parameters and source excerpts.",
		"Run production with config.consider_all_requests_local = false.",
		func(m *Message, eb *exposureBody) (string, bool) { return firstMatch(railsDebugRe, eb.text) }},
	{"Spring Boot Actuator Exposed", Medium, 200, "Spring Boot Actuator endpoints are reachable. env, configprops and heapdump in particular reveal configuration and secrets.",
		"Expose only health (and info) over HTTP, behind authentication: management.endpoints.web.exposure.include=health.",
		func(m *Message, eb *exposureBody) (string, bool) {
			obj := eb.json()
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
		func(m *Message, eb *exposureBody) (string, bool) {
			b := eb.text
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
		func(m *Message, eb *exposureBody) (string, bool) {
			b := eb.text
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
		func(m *Message, eb *exposureBody) (string, bool) { return firstMatch(apacheStatusRe, eb.text) }},
	{"nginx stub_status Exposed", Low, 200, "nginx's stub_status page shows connection counters.",
		"Restrict stub_status to localhost or an admin network.",
		func(m *Message, eb *exposureBody) (string, bool) { return firstMatch(stubStatusRe, eb.text) }},
	{"Metrics Endpoint Exposed", Low, 200, "A Prometheus metrics endpoint is public. Metric names and labels often reveal internal hosts, versions and usage.",
		"Serve metrics on an internal port or behind authentication.",
		func(m *Message, eb *exposureBody) (string, bool) {
			b := eb.text
			if strings.HasSuffix(m.URL.Path, "/metrics") && strings.Contains(b, "# HELP ") && strings.Contains(b, "# TYPE ") {
				return "# HELP / # TYPE lines", true
			}
			return "", false
		}},
	{"Backup or Editor File Served", Low, 530, "A backup or editor file is served. These often hold source code or configuration that the server would normally execute or hide.",
		"Remove backup files from the document root and block these extensions.",
		func(m *Message, eb *exposureBody) (string, bool) {
			b := eb.text
			p := strings.ToLower(m.URL.Path)
			for _, ext := range []string{".bak", ".old", ".orig", ".save", ".swp", ".swo", "~", ".sql", ".tmp"} {
				if strings.HasSuffix(p, ext) && m.Status == 200 && !m.IsHTML() && len(b) > 0 {
					return "path ends in " + ext, true
				}
			}
			return "", false
		}},
}

// sourceMapRef returns sourceMapRefRe's first match in a script. A match
// begins three bytes before " sourceMappingURL=", so the text before the
// first one cannot hold it and is not read: most bundles end with the
// comment, and the regexp would walk the whole script to reach it. One more
// byte is kept in front, so that ^ sees what the line follows.
func sourceMapRef(body string) []string {
	i := strings.Index(body, " sourceMappingURL=")
	if i < 0 {
		return nil
	}
	return sourceMapRefRe.Regexp.FindStringSubmatch(body[max(0, i-4):])
}

func firstMatch(re *litRegexp, b string) (string, bool) {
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
	body := m.Text()
	eb := &exposureBody{text: body}
	for _, e := range exposures {
		ev, ok := e.detect(m, eb)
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
		if mm := sourceMapRef(body); mm != nil && !strings.HasPrefix(mm[1], "data:") {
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
	re       *litRegexp
}{
	{"Amazon S3", mustLitRegexp(`\b([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\.s3(?:[.-](?:dualstack\.)?[a-z0-9-]+)?\.amazonaws\.com\b`)},
	{"Amazon S3", mustLitRegexp(`\bs3(?:[.-][a-z0-9-]+)?\.amazonaws\.com/([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\b`)},
	{"Google Cloud Storage", mustLitRegexp(`\bstorage\.googleapis\.com/([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])\b`)},
	{"Google Cloud Storage", mustLitRegexp(`\b([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])\.storage\.googleapis\.com\b`)},
	{"Azure Blob Storage", mustLitRegexp(`\b([a-z0-9]{3,24})(?:-secondary)?\.blob\.core\.windows\.net\b`)},
	{"DigitalOcean Spaces", mustLitRegexp(`\b([a-z0-9][a-z0-9-]{1,61}[a-z0-9])\.[a-z0-9-]+(?:\.cdn)?\.digitaloceanspaces\.com\b`)},
	{"Firebase Realtime Database", mustLitRegexp(`\b([a-z0-9-]{4,})\.firebaseio\.com\b`)},
	{"Firebase Storage", mustLitRegexp(`\bfirebasestorage\.googleapis\.com/v0/b/([a-z0-9.-]+)`)},
}

var (
	// Only in URLs: minified code is full of "e.local" and "t.internal".
	internalHostRe = regexp.MustCompile(`\b(?:https?|wss?|ftp)://(?:[^/@\s"'<>]+@)?((?:[a-z0-9-]+\.)+(?:internal|local|corp|lan|intranet|localdomain|home\.arpa))(?::\d{2,5})?\b`)
	userinfoRe     = regexp.MustCompile(`://[^/@\s"'<>]+@`) // user:password@ in a URL: never evidence
	sasRe          = mustLitRegexp(`https://[a-z0-9]{3,24}\.(?:blob|file|queue|table|dfs)\.core\.windows\.net/[^\s"'<>]*\bsig=([A-Za-z0-9%+/=]{20,})`)
)

// internalTLDs are the endings internalHostRe accepts, each with the dot
// that always comes before it (".localdomain" is covered by ".local").
var internalTLDs = []string{".internal", ".local", ".corp", ".lan", ".intranet", ".home.arpa"}

// mayNameInternalHost reports whether internalHostRe could match body: it
// needs "://" and then, before the next "/", white space, quote or angle
// bracket (none of which the user name or the host can contain), one of
// internalTLDs. Scripts are full of ".local" and ".lang", but rarely in a URL.
func mayNameInternalHost(body string) bool {
	for {
		i := strings.Index(body, "://")
		if i < 0 {
			return false
		}
		body = body[i+3:]
		end := strings.IndexAny(body, "/ \t\n\f\r\"'<>")
		if end < 0 {
			end = len(body)
		}
		for _, tld := range internalTLDs {
			if strings.Contains(body[:end], tld) {
				return true
			}
		}
		// A later "://" before end has a shorter run of the same text, which
		// was just searched. The next one that matters can begin with the
		// last character before end ("x:" then "//").
		if end > 0 {
			end--
		}
		body = body[end:]
	}
}

// ReferencesDetector lists cloud storage and internal hosts named in pages
// and scripts, and Azure SAS URLs (credentials in a URL).
type ReferencesDetector struct{}

func (ReferencesDetector) Name() string { return "refs" }

func (d ReferencesDetector) Inspect(_ context.Context, m *Message, emit Emit) {
	if !m.IsText() || len(m.RespBody) == 0 {
		return
	}
	body := m.LowerText()
	for _, c := range cloudRefs {
		seen := map[string]bool{}
		for _, loc := range c.re.FindAllStringSubmatchIndex(body, maxMentions) {
			name := body[loc[2]:loc[3]]
			// In bucket.s3.amazonaws.com/key, what follows is not a bucket.
			// But a security policy can name *.bucket.s3.amazonaws.com.
			before := body[:loc[0]]
			middle := strings.HasSuffix(before, "-") || strings.HasSuffix(before, ".") && !strings.HasSuffix(before, "*.")
			if middle || seen[name] || len(seen) == maxNames {
				continue
			}
			seen[name] = true
			f := Base(d.Name(), m, "cloud:"+c.provider+":"+name)
			f.Name = "Cloud Storage Referenced"
			f.Risk = Info
			f.Evidence = body[loc[0]:loc[1]]
			f.Description = fmt.Sprintf("The page refers to %s bucket or account %q. Check its access policy: public listing or writes are common misconfigurations.", c.provider, name)
			f.Data = map[string]any{"provider": c.provider, "bucket": name}
			emit(f)
		}
	}
	var internal [][]int
	if mayNameInternalHost(body) {
		internal = internalHostRe.FindAllStringSubmatchIndex(body, maxMentions)
	}
	hosts := map[string]bool{}
	for _, loc := range internal {
		host := body[loc[2]:loc[3]]
		if nameGoesOn(body[loc[3]:]) || hosts[host] || len(hosts) == maxNames {
			continue
		}
		hosts[host] = true
		f := Base(d.Name(), m, "internal:"+host)
		f.Name = "Internal Hostname Referenced"
		f.Risk = Low
		f.Evidence = userinfoRe.ReplaceAllString(body[loc[0]:loc[1]], "://")
		f.Description = fmt.Sprintf("The response names the internal host %q, which reveals internal naming and network layout.", host)
		f.Solution = "Keep internal hostnames out of client-side code and responses."
		f.CWE = 200
		emit(f)
	}
	tokens := map[string]bool{}
	for _, mm := range sasRe.FindAllStringSubmatch(m.Text(), -1) {
		sas, sig := mm[0], mm[1]
		m.Hide(sig)
		if tokens[sas] || len(tokens) == 5 {
			continue
		}
		tokens[sas] = true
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

// nameGoesOn reports whether what follows a host name's ending belongs to
// the name after all: app.internal.example.com is not an internal host.
func nameGoesOn(rest string) bool {
	if rest == "" {
		return false
	}
	if rest[0] == '.' && len(rest) > 1 {
		c := rest[1]
		return 'a' <= c && c <= 'z' || '0' <= c && c <= '9'
	}
	return rest[0] == '-'
}

const (
	maxNames    = 20   // hosts or buckets of one kind that a response is reported for
	maxMentions = 2000 // and how many mentions are looked at for them
)

// ---------------------------------------------------- JS endpoints -------

var (
	endpointRe  = regexp.MustCompile(`^(?:https?://[a-z0-9.-]+(?::\d+)?)?/(?:[A-Za-z0-9_.~!$&'()*+,;=:@%{}-]+/?)*(?:\?[A-Za-z0-9_.~!$&'()*+,;=:@%/?{}-]*)?$`)
	staticExtRe = regexp.MustCompile(`(?i)\.(?:png|jpe?g|gif|svg|webp|ico|css|woff2?|ttf|eot|map|mp4|webm|mp3)(?:\?|$)`)
)

// JSEndpointsDetector lists the paths and URLs a script refers to, read
// from its syntax tree (string and template literals), so endpoints built by
// concatenation are found too.
type JSEndpointsDetector struct {
	Secrets *SecretsDetector // which also reads the strings found; can be nil
}

func (JSEndpointsDetector) Name() string { return "js-endpoints" }

// literalCollector gathers the endpoints that a script's literals name.
type literalCollector struct{ found map[string]bool }

func (c literalCollector) Enter(n js.INode) js.IVisitor {
	switch v := n.(type) {
	case *js.LiteralExpr:
		if s, ok := stringValue(v); ok {
			c.add(s)
		}
	case *js.TemplateExpr:
		if v.Tag == nil { // tagged templates (css`...`, html`...`) aren't URLs
			c.add(templateValue(v))
		}
	case *js.BinaryExpr:
		if v.Op == js.AddToken {
			c.join(v)
			return nil
		}
	}
	return c
}

func (literalCollector) Exit(js.INode) {}

func (c literalCollector) add(s string) bool {
	s, ok := endpoint(s)
	if ok {
		c.found[s] = true
	}
	return ok
}

// join adds the endpoints that a chain of + spells: "/orders/" + id +
// "/lines" is /orders/{var}/lines. One can begin after other text, such as a
// variable with the API's address, and ends where no address goes on.
func (c literalCollector) join(chain js.IExpr) {
	type literal struct {
		at int
		s  string
	}
	var literals []literal
	var b strings.Builder
	for stack := []js.IExpr{chain}; len(stack) > 0; {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		s := "{var}"
		switch v := n.(type) {
		case *js.GroupExpr:
			stack = append(stack, v.X)
			continue
		case *js.BinaryExpr:
			if v.Op == js.AddToken {
				stack = append(stack, v.Y, v.X)
				continue
			}
			js.Walk(c, v)
		case *js.LiteralExpr:
			if l, ok := stringValue(v); ok {
				s = l
				literals = append(literals, literal{b.Len(), l})
			}
		case *js.TemplateExpr:
			if v.Tag == nil {
				s = templateValue(v)
				literals = append(literals, literal{b.Len(), s})
				for j := range v.List {
					js.Walk(c, v.List[j].Expr)
				}
			} else {
				js.Walk(c, v)
			}
		default:
			js.Walk(c, v)
		}
		if s != "{var}" || !strings.HasSuffix(b.String(), s) {
			b.WriteString(s)
		}
	}
	text, end := b.String(), 0 // of the last endpoint
	for _, l := range literals {
		if l.at < end {
			continue
		}
		if strings.HasPrefix(l.s, "/") || strings.HasPrefix(l.s, "http") {
			whole := text[l.at:]
			if i := strings.IndexAny(whole, " \t\r\n\"`<>"); i >= 0 {
				whole = whole[:i]
			}
			if c.add(whole) {
				end = l.at + len(whole)
				continue
			}
		}
		c.add(l.s)
	}
}

func stringValue(l *js.LiteralExpr) (string, bool) {
	if l.TokenType != js.StringToken || len(l.Data) < 2 {
		return "", false
	}
	return unescapeJS(string(l.Data[1 : len(l.Data)-1])), true
}

func templateValue(v *js.TemplateExpr) string {
	piece := func(raw []byte) string {
		raw = bytes.TrimPrefix(raw, []byte("`"))
		raw = bytes.TrimPrefix(raw, []byte("}"))
		raw = bytes.TrimSuffix(raw, []byte("${"))
		return unescapeJS(string(bytes.TrimSuffix(raw, []byte("`"))))
	}
	var b strings.Builder
	for _, p := range v.List {
		b.WriteString(piece(p.Value) + "{var}")
	}
	return b.String() + piece(v.Tail)
}

var jsEscapeRe = regexp.MustCompile(`\\(?:x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|u\{[0-9A-Fa-f]{1,6}\}|(?s:.))`)

// unescapeJS resolves the escapes of a JavaScript string: scripts embedded
// in pages often write "\/api\/users".
func unescapeJS(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	return jsEscapeRe.ReplaceAllStringFunc(s, func(e string) string {
		if len(e) > 3 {
			if n, err := strconv.ParseUint(strings.Trim(e[2:], "{}"), 16, 32); err == nil && n <= unicode.MaxRune {
				return string(rune(n))
			}
		}
		if strings.ContainsAny(e[1:], "nrtvfb0") {
			return " "
		}
		return e[1:]
	})
}

// ParseMax is the largest script that is parsed into a syntax tree. The tree
// of a hostile script can take 200 times the script's size (a 4 MiB object
// literal of shorthand properties took 880 MiB here, and killed the sidecar
// at its 384 MiB limit on every restart). Larger scripts are read with
// stringLiteralRe instead, which finds quoted paths and URLs but does not
// join concatenations or templates.
var ParseMax = 256 << 10

// stringLiteralRe matches a quoted path or URL: the same strings the syntax
// tree gives, without the concatenations.
var stringLiteralRe = regexp.MustCompile("[\"'`]((?:\\\\?/|https?:\\\\?/\\\\?/)(?:[^\"'`\\s\\\\<>]|\\\\/){2,300})[\"'`]")

// ExtractEndpoints returns the endpoint-like strings in a script. One that
// is too large to parse, or that the parser doesn't understand, is read with
// stringLiteralRe.
func ExtractEndpoints(src []byte) []string {
	c := literalCollector{found: map[string]bool{}}
	var tree *js.AST
	err := errors.New("too large")
	if len(src) <= ParseMax {
		tree, err = js.Parse(parse.NewInputBytes(src), js.Options{})
	}
	if err == nil {
		js.Walk(c, tree)
	} else {
		for _, m := range stringLiteralRe.FindAllSubmatch(src, 20000) {
			c.add(unescapeJS(string(m[1])))
		}
	}
	return slices.Sorted(maps.Keys(c.found))
}

// endpoint returns s without the space around it, if it reads like a path or
// URL that an application answers on.
func endpoint(s string) (string, bool) {
	s = strings.TrimSpace(s)
	switch {
	case len(s) < 3, len(s) > 300, s == "/{var}", strings.HasPrefix(s, "//"), strings.Contains(s, " "),
		strings.Count(s, "/") == 1 && len(s) < 4,
		!endpointRe.MatchString(s), staticExtRe.MatchString(s):
		return "", false
	}
	return s, true
}

func (d JSEndpointsDetector) Inspect(_ context.Context, m *Message, emit Emit) {
	if !m.IsJS() || len(m.RespBody) == 0 || len(m.RespBody) > 4<<20 {
		return
	}
	eps := ExtractEndpoints(m.RespBody)
	if len(eps) == 0 {
		return
	}
	// A secret that the script spells in pieces, or with escapes, is whole
	// only here.
	text := strings.Join(eps, "\n")
	for _, tok := range jwtRe.FindAllString(text, -1) {
		m.Hide(tok)
	}
	for _, sas := range sasRe.FindAllStringSubmatch(text, -1) {
		m.Hide(sas[1])
	}
	checked := d.Secrets == nil || d.Secrets.inStrings(m, text, emit)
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
	if !checked {
		f.Evidence, f.Data = "", nil
		f.OtherInfo = "They are not listed, because looking for secrets in them took too long."
	}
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
	// Applications answer with a page where they have no icon. An SVG image
	// can begin with a comment, as a page can.
	body := m.RespBody
	for {
		body = bytes.TrimSpace(body)
		_, rest, ok := bytes.Cut(body, []byte("-->"))
		if !ok || !bytes.HasPrefix(body, []byte("<!--")) {
			break
		}
		body = rest
	}
	if m.IsHTML() || strings.HasPrefix(http.DetectContentType(body), "text/html") {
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
