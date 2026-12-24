package detect

// Credentials that a page sends to another site: the session cookies and
// tokens it uses, addresses of its own that have one in them (scripts for
// analytics and error reports send the address of the page they run on), keys
// that belong on a server, and passwords. The other detectors read mostly
// what a site sends to the browser; this one reads what the browser sends on.
//
// No request says which of its values is a credential. So those that a page
// is seen to use are remembered, in memory only, and recognised where they
// turn up again.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// LeaksDetector reports credentials in requests to another site than that of
// the page that makes them.
type LeaksDetector struct {
	rules   *SecretRules
	hmacKey []byte

	mu   sync.Mutex
	keys keyring
}

func NewLeaksDetector(rules *SecretRules, hmacKey []byte) *LeaksDetector {
	return &LeaksDetector{rules: rules.only(tellsServerKey), hmacKey: hmacKey}
}

func (d *LeaksDetector) Name() string { return "leaks" }

func (d *LeaksDetector) Inspect(_ context.Context, m *Message, emit Emit) {
	d.mu.Lock()
	defer d.mu.Unlock()
	site := SiteOf(m.URL.Hostname())
	page, cross := pageOf(m, site)
	if cross {
		d.look(&sent{Message: m, page: page, site: site, seen: map[string]bool{}, emit: emit})
	}
	// Afterwards: a token is for the site that it is first seen to go to.
	d.learn(m, page, site, cross)
}

// pageOf returns the site of the page that made a request, or "" if the
// browser doesn't say, and whether the request went to another site.
func pageOf(m *Message, site string) (page string, cross bool) {
	switch m.ReqHeader.Get("Sec-Fetch-Site") {
	case "same-origin", "same-site":
		return site, false
	case "none": // typed, or a bookmark
		return "", false
	case "cross-site":
		cross = true
	}
	for _, name := range []string{"Origin", "Referer"} {
		if u, err := url.Parse(m.ReqHeader.Get(name)); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" {
			page = SiteOf(u.Hostname())
			return page, page != site
		}
	}
	return "", cross
}

// opensPage reports whether the answer to a request is shown as a page of its
// own, and not as a part of the page that made it.
func opensPage(m *Message) bool {
	if dest := m.ReqHeader.Get("Sec-Fetch-Dest"); dest != "" {
		return dest == "document"
	}
	return m.ReqHeader.Get("Upgrade-Insecure-Requests") != "" // or a frame, which it doesn't say
}

// ------------------------------------------- what is known to be one ---

const (
	minToken = 16 // characters that a value has at least, to be told from words and numbers
	maxToken = 4 << 10
	tailLen  = 8

	maxKnown  = 2000 // credentials that are remembered,
	maxOfSite = 50   // of them for one site,
	maxLearnt = 50   // and from one message

	maxName = 60 // bytes of the name of a cookie
)

// credential is a session cookie or a token that a page uses.
type credential struct {
	value  string // as normal leaves it
	name   string // of the cookie or the header
	cookie bool
	owner  string   // the site that it is for; "": only its issuers are known
	pages  []string // the sites whose pages use it
	from   []string // the sites that gave it out
}

func (c *credential) site() string {
	if c.owner != "" {
		return c.owner
	}
	return c.from[0]
}

// maxSites is how many sites a credential has in each of its lists.
const maxSites = 10

func addSite(list []string, site string) []string {
	if len(list) == maxSites || slices.Contains(list, site) {
		return list
	}
	return append(list, strings.Clone(site))
}

// usedBy reports whether pages of a site use the credential, if that site is
// known. Others can't have it, and a site can choose a value for a cookie that
// is in every request of theirs.
func (c *credential) usedBy(page string) bool {
	return c.owner != "" && (page == "" || slices.Contains(c.pages, page))
}

// at reports whether a site has the credential anyway.
func (c *credential) at(site string) bool {
	return c.owner == site || slices.Contains(c.from, site) || namedIn(c.value, site)
}

// namedIn reports whether a JSON Web Token says that it comes from a site, or
// is meant for it.
func namedIn(token, site string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	var claims struct{ Iss, Aud any }
	payload, err := b64url(parts[1])
	if err != nil || json.Unmarshal(payload, &claims) != nil {
		return false
	}
	names := []any{claims.Iss}
	if list, ok := claims.Aud.([]any); ok {
		names = append(names, list...)
	} else {
		names = append(names, claims.Aud)
	}
	return slices.ContainsFunc(names, func(n any) bool {
		s, _ := n.(string)
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			s = u.Hostname()
		}
		return s != "" && SiteOf(s) == site
	})
}

// keyring holds the credentials that were seen last.
type keyring struct {
	all    []*credential            // the oldest first
	byTail map[string][]*credential // by the last tailLen bytes: many tokens begin alike
}

func (k *keyring) get(value string) *credential {
	if len(value) < tailLen {
		return nil
	}
	for _, c := range k.byTail[value[len(value)-tailLen:]] {
		if c.value == value {
			return c
		}
	}
	return nil
}

func (k *keyring) add(c *credential) {
	n, oldest := 0, 0
	for i, o := range k.all {
		if o.site() == c.site() {
			if n++; n == 1 {
				oldest = i
			}
		}
	}
	if n >= maxOfSite {
		k.drop(oldest)
	} else if len(k.all) >= maxKnown {
		k.drop(0)
	}
	if k.byTail == nil {
		k.byTail = map[string][]*credential{}
	}
	// Copies, because a part of a message keeps all of it in memory.
	c.value, c.name, c.owner = strings.Clone(c.value), strings.Clone(Truncate(c.name, maxName)), strings.Clone(c.owner)
	tail := c.value[len(c.value)-tailLen:]
	k.all, k.byTail[tail] = append(k.all, c), append(k.byTail[tail], c)
}

func (k *keyring) drop(i int) {
	c := k.all[i]
	k.all = slices.Delete(k.all, i, i+1)
	tail := c.value[len(c.value)-tailLen:]
	if k.byTail[tail] = slices.DeleteFunc(k.byTail[tail], func(o *credential) bool { return o == c }); len(k.byTail[tail]) == 0 {
		delete(k.byTail, tail)
	}
}

// maxCompare is how many bytes of a text are compared with credentials. That
// is far more than a text needs that isn't made to look like them.
const maxCompare = 64 << 20

// in calls found with the credentials that a text has, for each place.
func (k *keyring) in(text string, found func(*credential)) {
	if len(k.all) == 0 {
		return
	}
	compared := 0
	for end := tailLen; end <= len(text) && compared < maxCompare; end++ {
		for _, c := range k.byTail[text[end-tailLen:end]] {
			if compared += len(c.value); strings.HasSuffix(text[:end], c.value) {
				found(c)
			}
		}
	}
}

// normal returns a text as credentials are compared: without escapes, and
// with "+" for a space (see plain).
func normal(s string) string { return decode(s).plain(false).text }

// isToken reports whether a value looks like a credential, and not like a
// word, a number, a time or an address.
func isToken(s string) bool {
	if len(s) < minToken || len(s) > maxToken || strings.Contains(s, "://") || strings.HasPrefix(s, "pk_") || strings.HasPrefix(s, "pk.") {
		return false // the last two: public keys, as Stripe and Mapbox call them
	}
	letters, digits := 0, 0
	for i := range len(s) {
		switch c := s[i]; {
		case '0' <= c && c <= '9':
			digits++
		case 'a' <= c|0x20 && c|0x20 <= 'z':
			letters++
		}
	}
	return letters > 3 && digits > 0 && shannon(s) >= 3
}

var (
	// sessionCookie matches the names of cookies by which a site knows who is
	// signed in, for those that it sets itself.
	sessionCookie = regexp.MustCompile(`(?i)(?:sess(?:ion)?(?:[_.-]?(?:id|key|token))?|sid|auth|token|jwt|remember(?:[_.-]?me)?|identity(?:\.application)?)$` +
		`|^(?:aspsessionid|wordpress_(?:logged_in|sec)_|remember_|s?sess[0-9a-f]{20})\w+$`)
	// knownCookie matches the names that frameworks give them. Others that a
	// browser sends can be from a script, for a purpose of its own.
	knownCookie = regexp.MustCompile(`(?i)^(?:__(?:host|secure)-)?(?:phpsessid|jsessionid|asp\.net_sessionid|aspsessionid\w+|connect\.sid|sessionid|session` +
		`|laravel_session|(?:next-?auth|authjs)\.session-token|\.aspnetcore\.(?:cookies|session|identity\.application)|wordpress_logged_in_\w+|s?sess[0-9a-f]{20}\w+)$`)

	csrfName = regexp.MustCompile(`(?i)[cx]srf|authenticity|requestverification`)

	// tokenHeaders are those that an application sends its token in.
	tokenHeaders = []string{"Authorization", "X-Auth-Token", "X-Access-Token", "X-Session-Token"}
	headerToken  = regexp.MustCompile(`^(?i:(?:bearer|token|jwt|oauth|basic)\s+)?([\w.~+/=:-]+)$`)

	jsonField = regexp.MustCompile(`"([\w.-]{1,40})"\s*:\s*"([^"\s]{16,})"`)
)

// maxTokenAnswer is how long an answer can be to be read for tokens that a
// site gives out.
const maxTokenAnswer = 256 << 10

// learn remembers the credentials that a message shows in use.
func (d *LeaksDetector) learn(m *Message, page, site string, cross bool) {
	n := 0
	use := func(name, value string, cookie bool) {
		value = strings.TrimRight(normal(strings.Trim(value, `"`)), "=")
		if n == maxLearnt || !isToken(value) {
			return
		}
		c := d.keys.get(value)
		switch {
		case c == nil:
			n++
			c = &credential{value: value, name: name, cookie: cookie, owner: site}
			d.keys.add(c)
		case c.owner == "":
			c.owner, c.cookie, c.name = strings.Clone(site), cookie, strings.Clone(Truncate(name, maxName))
		case !cookie && !c.cookie && page == site:
			// The token that a page uses at its own site is that site's, also
			// if another one was sent it before.
			c.owner = strings.Clone(site)
		}
		if cookie || page == "" {
			c.pages = addSite(c.pages, site)
		} else {
			c.pages = addSite(c.pages, page)
		}
	}
	// A cookie of another site than the page's is not one of the page's, and
	// advertisers' go from one to the next all the time.
	if !cross || opensPage(m) {
		set := cookieNames(m.RespHeader, nil)
		for _, name := range slices.Sorted(maps.Keys(set)) {
			if sessionCookie.MatchString(name) && !csrfName.MatchString(name) {
				use(name, set[name], true)
			}
		}
		has := cookieNames(nil, m.ReqHeader)
		for _, name := range slices.Sorted(maps.Keys(has)) {
			if knownCookie.MatchString(name) {
				use(name, has[name], true)
			}
		}
	}
	for _, name := range tokenHeaders {
		if t := headerToken.FindStringSubmatch(m.ReqHeader.Get(name)); t != nil {
			use(name, t[1], false)
		}
	}

	// A site that gives a token out has it, whatever that is for: a server for
	// sign-ins is sent it again to end the session.
	gives := func(value string) {
		value = strings.TrimRight(normal(value), "=")
		if n == maxLearnt || !isToken(value) {
			return
		}
		if c := d.keys.get(value); c == nil {
			n++
			d.keys.add(&credential{value: value, from: addSite(nil, site)})
		} else if !c.at(site) {
			c.from = addSite(c.from, site)
		}
	}
	for _, v := range cookieNames(m.RespHeader, nil) {
		if d.keys.get(strings.TrimRight(normal(v), "=")) != nil {
			gives(v)
		}
	}
	if to := decode(m.RespHeader.Get("Location")).text; to != "" {
		byName(to, func(p span) { gives(to[p.from:p.to]) })
	}
	if strings.HasSuffix(m.MIME, "json") && len(m.RespBody) <= maxTokenAnswer {
		if low := m.LowerText(); strings.Contains(low, "token") || strings.Contains(low, "jwt") {
			for _, f := range jsonField.FindAllStringSubmatch(m.Text(), -1) {
				if isCredential(f[1]) && !csrfName.MatchString(f[1]) {
					gives(f[2])
				}
			}
		}
	}
}

// ------------------------------------------- what is in a request ------

// sent is a request to another site, while it is looked at.
type sent struct {
	*Message
	page, site string
	seen       map[string]bool // values and names that were found
	n          int             // findings
	emit       Emit
}

// maxLeaks is how many findings there can be about one request.
const maxLeaks = 20

func (r *sent) first(what string) bool {
	if r.seen[what] {
		return false
	}
	r.seen[what] = true
	return true
}

func (r *sent) sender() string {
	if r.page == "" {
		return "A page"
	}
	return "A page of " + r.page
}

// place is a part of a request.
type place struct {
	name    string // for a sentence: "in the ..."
	text    decoded
	address bool
	allowed bool // a header that a page can send only if the other site allows it
}

// browsersHeader matches the headers that browsers fill in themselves, and so
// do not have anything of the page in them, but for "Cookie": in that is what
// the other site has set.
var browsersHeader = regexp.MustCompile(`^(?:Accept.*|Cache-Control|Connection|Content-.*|Cookie|Dnt|Host|If-.*|Origin|Pragma|Priority|Range|Referer|Sec-(?:Ch|Fetch|Gpc).*|Te|Upgrade.*|User-Agent)$`)

func (r *sent) places() []place {
	list := []place{
		{name: "address", text: decode(r.URL.EscapedPath() + "?" + r.URL.RawQuery), address: true},
		{name: "Referer header", text: decode(r.ReqHeader.Get("Referer"))},
		{name: "body", text: decode(string(r.ReqBody[:min(len(r.ReqBody), maxScan)]))},
	}
	for _, name := range slices.Sorted(maps.Keys(r.ReqHeader)) {
		if browsersHeader.MatchString(name) {
			continue
		}
		for _, v := range r.ReqHeader[name] {
			list = append(list, place{name: name + " header", text: decode(v), allowed: !strings.HasPrefix(name, "Sec-")})
		}
	}
	for _, p := range list {
		for _, s := range jsonInBase64(p.text.text) {
			p.text, p.address = decode(s), false
			list = append(list, p)
		}
	}
	return list
}

// jsonInBase64 returns JSON that a text has in base64, as some scripts send
// it: an object, or a list of them.
func jsonInBase64(text string) []string {
	var list []string
	for _, begin := range []string{"eyJ", "W3si"} {
		for at := 0; len(list) < maxTokens; {
			i := strings.Index(text[at:], begin)
			if i < 0 {
				break
			}
			at += i
			s := text[at:]
			if i := strings.IndexFunc(s, func(c rune) bool { return !isAlnum(c) && !strings.ContainsRune("+/-_", c) }); i >= 0 {
				s = s[:i]
			}
			at += len(s)
			b, err := base64.RawURLEncoding.DecodeString(strings.NewReplacer("+", "-", "/", "_").Replace(s[:len(s)-len(s)%4]))
			if err == nil && len(b) > minToken {
				list = append(list, string(b))
			}
		}
	}
	return list
}

func (d *LeaksDetector) look(r *sent) {
	deadline := time.Now().Add(ScanBudget)
	skipped := 0
	own := normal(strings.Join(r.ReqHeader.Values("Cookie"), "; "))
	for _, p := range r.places() {
		plain := p.text.plain(false).text
		d.keys.in(plain, func(c *credential) {
			if !r.first("known: " + c.value) {
				return
			}
			r.Hide(c.value)
			if c.usedBy(r.page) && !c.at(r.site) && !strings.Contains(own, c.value) {
				r.first(c.value)
				d.known(r, p, c)
			}
		})
		p.text.addresses(r.isOwn, p.address, func(name, value string) {
			if value = normal(value); isToken(value) && !notSecret.MatchString(name) {
				r.Hide(value)
				if r.first(strings.TrimRight(value, "=")) {
					d.address(r, p, name, value)
				}
			}
		})
		if !p.allowed {
			d.fields(r, p, plain)
		}
		if !p.address { // the secrets detector reads those of all requests
			lines := strings.ReplaceAll(p.text.text, "&", "\n") // the fields of a form
			hits, n := d.rules.scan(deadline, "", lines, asciiLower(lines))
			skipped = max(skipped, n)
			for _, h := range hits {
				r.Hide(h.Secret)
				if r.first(h.Secret) {
					d.serverKey(r, p, h)
				}
			}
		}
	}
	if skipped > 0 {
		incomplete(d.Name(), r.Message, "request", skipped, len(d.rules.rules), r.emit)
	}
}

// report emits a finding: the credential is told apart from others by its
// kind and the page's site, and not by its value, which can change with every
// request.
func (d *LeaksDetector) report(r *sent, p place, key string, value string, f Finding) {
	if r.n++; r.n > maxLeaks {
		return
	}
	b := Base(d.Name(), r.Message, f.Name+":"+r.page+":"+key)
	b.Name, b.Risk, b.Confidence, b.Param, b.Description, b.Solution = f.Name, f.Risk, f.Confidence, f.Param, f.Description, f.Solution
	b.CWE, b.WASC = 201, 13
	b.References = []string{"https://cwe.mitre.org/data/definitions/201.html"}
	b.Data = map[string]any{"page": r.page, "to": r.site, "where": p.name}
	if value != "" {
		fp := Fingerprint(d.hmacKey, value)
		b.Evidence = Redact(value)
		b.OtherInfo = fmt.Sprintf("Redacted value: %s\nFingerprint (HMAC-SHA256, this sidecar's key): %s", Redact(value), fp)
		b.Data["fingerprint"] = fp
	}
	r.emit(b)
}

const intended = " If the same people run both sites, that can be intended."

func (d *LeaksDetector) known(r *sent, p place, c *credential) {
	f := Finding{Name: "Access Token Sent to Another Site", Risk: Medium, Confidence: ConfMedium, Param: c.name}
	what := fmt.Sprintf("the token that it uses at %s (%s header)", c.owner, c.name)
	if c.cookie {
		f.Name = "Session Cookie Sent to Another Site"
		what = fmt.Sprintf("the value of the cookie %q, by which %s knows who is signed in,", c.name, c.owner)
	}
	f.Description = fmt.Sprintf("%s sent %s to %s, in the %s of a request. Whoever has it can use it at %s, as a rule in the user's name, until it expires.", r.sender(), what, r.site, p.name, c.owner)
	if p.allowed {
		f.Risk, f.Confidence = Low, ConfLow
		f.Description += fmt.Sprintf(" A page can send this header only if %s allows it (CORS), so that can be one of the application's own services. Then each site that accepts the token can use it at the others.", r.site)
	} else {
		f.Description += intended
	}
	f.Solution = "Send a session cookie or a token only to the site that it is for. Look at what the scripts for analytics, error reports, chat and session recording collect, and at code that adds the token to every request. End the sessions concerned."
	d.report(r, p, c.name, c.value, f)
}

// notSecret matches names of parameters that are credentials for the mask,
// but do little harm at another site: signatures, keys that name a customer,
// and tokens against forged requests.
var notSecret = regexp.MustCompile(csrfName.String() + `|sig$|signature$|key$|^x-`)

// isOwn reports whether an address is one of the page's site. If that is not
// known, those of the site that the request goes to are not.
func (r *sent) isOwn(host string) bool {
	within := func(site string) bool { return host == site || strings.HasSuffix(host, "."+site) }
	if r.page == "" {
		return strings.Contains(host, ".") && !within(r.site)
	}
	return within(r.page)
}

func (d *LeaksDetector) address(r *sent, p place, name, value string) {
	f := Finding{Name: "Page Address With a Credential Sent to Another Site", Risk: Medium, Confidence: ConfMedium, Param: name}
	whose := "an address of its own site"
	if r.page == "" {
		whose = "an address, probably its own,"
	}
	what := fmt.Sprintf("the parameter %q in it, whose value is a credential by its name", name)
	if name == "code" {
		f.Risk = Low // it can be used once, and the page has done that, as a rule
		what = "the authorization code of a sign-in in it"
	}
	f.Description = fmt.Sprintf("%s sent %s to %s, in the %s of a request, with %s. Scripts for analytics, error reports, chat and advertising send the address of the page that they run on.", r.sender(), whose, r.site, p.name, what)
	f.Solution = "Don't load scripts of other sites on pages that are opened with a credential in the address, or take it out of there first (history.replaceState, or a redirect). Make such credentials short-lived and valid once, and set Referrer-Policy to strict-origin-when-cross-origin or no-referrer."
	d.report(r, p, name, value, f)
}

// browserKeys matches the rules of gitleaks for keys that are public or only
// name an account, and for tokens that a service gives to the browser of
// whoever signs in. The last ones match other things too easily.
var browserKeys = regexp.MustCompile(`^(?:alibaba-access-key-id|aws-access-token|gcp-api-key|flutterwave-public-key|gitlab-feature-flag-client-token|twilio-api-key` +
	`|github-(?:app-token|oauth|refresh-token)|facebook-(?:page-)?access-token|digitalocean-(?:access|refresh)-token|planetscale-oauth-token|openshift-user-token` +
	`|jwt.*|generic.*|curl-.*|sourcegraph-access-token|vault-service-token)$`)

// tellsServerKey reports whether a rule knows a key for servers by what that
// itself looks like. Many go by a word that stands before it, and requests are
// full of names and values.
func tellsServerKey(id, regex string) bool {
	return !browserKeys.MatchString(id) && !strings.Contains(regex, `[\w.-]{0,50}?(?:`)
}

func (d *LeaksDetector) serverKey(r *sent, p place, h SecretHit) {
	d.report(r, p, h.RuleID, h.Secret, Finding{
		Name: "Secret Key Used in the Browser: " + SecretTitle(h.RuleID, h.Description), Risk: Medium, Confidence: ConfMedium,
		Description: fmt.Sprintf("%s sent a value matching the gitleaks rule %q (%s) to %s, in the %s of a request. Whoever opens the page can read what it sends, and use the key. If you entered it there yourself, the page has it now.", r.sender(), h.RuleID, h.Description, r.site, p.name),
		Solution:    "Revoke the key, keep the new one on the server, and have that make the request.",
	})
}

var (
	secretField = regexp.MustCompile(`(?i)(password|passwd|passphrase|passcode|pwd|client_secret)\]?(?:=|["'][\s+]{0,9}:[\s+]{0,9}["']|"\r?\n\r?\n)([^"'&\r\n]{4,200})`)
	otpSecret   = regexp.MustCompile(`(?i)otpauth://[^\s"'<>]*?[?&]secret=([a-z2-7]{16,200})`)

	// notPassword matches what isn't a password: a label, a switch, or
	// something put in its place.
	notPassword = regexp.MustCompile(`(?i)^\D*(?:pass|pwd)\D*$|^(?:true|false|null|none|undefined|required|optional|string|text|hidden|visible|enabled|disabled)$|redacted|filtered|masked|^.?[*•x.]+$`)

	// signsIn matches addresses that passwords are sent to on purpose.
	signsIn = regexp.MustCompile(`(?i)auth|log[_-]?[io]n|sign[_-]?(?:in|up|on)|sso|session|token|passw|account|identity|regist|cognito|credential|user|member|customer|graphql`)
)

// fields looks for passwords and the like, which are known by the name of the
// field they are in.
func (d *LeaksDetector) fields(r *sent, p place, text string) {
	low := asciiLower(text)
	if strings.Contains(low, "otpauth:") {
		if s := otpSecret.FindStringSubmatch(text); s != nil && r.first("otpauth") {
			r.Hide(s[1])
			d.report(r, p, "", s[1], Finding{
				Name: "One-Time Password Secret Sent to Another Site", Risk: Medium, Confidence: ConfHigh,
				Description: fmt.Sprintf("%s sent the secret from which an authenticator app makes its codes to %s, in the %s of a request, for example to have a QR code drawn. Whoever has it can make the same codes.", r.sender(), r.site, p.name),
				Solution:    "Draw the QR code in the browser or on the server, and set up the second factor again for those concerned.",
			})
		}
	}
	if !strings.Contains(low, "pass") && !strings.Contains(low, "pwd") && !strings.Contains(low, "client_secret") {
		return
	}
	for _, s := range secretField.FindAllStringSubmatch(text, maxTokens) {
		name, value := asciiLower(s[1]), s[2]
		if notPassword.MatchString(value) {
			continue
		}
		r.Hide(value)
		switch {
		case name == "client_secret":
			// Others have fields of that name for something public
			if strings.Contains(low, "grant_type") && r.first(name) {
				d.report(r, p, "", value, Finding{
					Name: "OAuth Client Secret Used in the Browser", Risk: Medium, Confidence: ConfMedium, Param: name,
					Description: fmt.Sprintf("%s asked %s for a token with the application's client secret, in the %s of the request. Whoever opens the page can read the secret, and ask for tokens in the application's name.", r.sender(), r.site, p.name),
					Solution:    "Register the application as a public client, which has no secret, and use the authorization code flow with PKCE. Revoke the secret.",
				})
			}
		case !signsIn.MatchString(r.URL.Host+r.URL.Path) && r.first("password"):
			d.report(r, p, "", "", Finding{
				Name: "Password Sent to Another Site", Risk: Medium, Confidence: ConfLow, Param: s[1],
				Description: fmt.Sprintf("%s sent a field named %q to %s, in the %s of a request, and the address doesn't look like one for signing in. Scripts for analytics, error reports and session recording can collect what is entered in a form, and so do scripts that steal it.", r.sender(), s[1], r.site, p.name) + intended,
				Solution:    "Find the script that sends it. Leave password fields out of what is collected, and have the passwords concerned changed.",
			})
		}
	}
}

// wayBack matches what stands before an address that the browser is to be
// sent back to after a payment or a sign-in, or that the other site is to call.
var wayBack = regexp.MustCompile(`(?i)(?:return|redirect|redir|success|cancel|callback|back|next|continue|service|failure|webhook|notif)[\w.-]{0,20}\]?["'\s]*[=:]["'\s]*(?:https?:)?$`)

// addresses calls found with the parameters in the addresses of some hosts
// that carry a credential by their name. inAddress says that the text is
// itself an address, and those in it the values of its parameters. An address
// that is meant for the other site to use (wayBack) is left out.
func (d decoded) addresses(of func(host string) bool, inAddress bool, found func(name, value string)) {
	for at := 0; ; {
		i := strings.Index(d.text[at:], "//")
		if i < 0 {
			return
		}
		at += i + 2
		host := d.text[at:]
		if i := strings.IndexFunc(host, func(c rune) bool { return c != '.' && c != '-' && !isAlnum(c) }); i >= 0 {
			host = host[:i]
		}
		if !of(asciiLower(host)) {
			continue
		}
		// A "&" that is escaped less often than the address belongs to what
		// is around it.
		end, depth := d.urlEnd(at), d.depth(at-1)
		for i := at; i < end; i++ {
			if d.text[i] == '&' && (d.depth(i) < depth || inAddress && d.depth(i) == 1) {
				end = i
			}
		}
		before, address := d.text[max(0, at-60):at-2], d.text[at:end]
		byName(address, func(p span) {
			if name := address[:p.from-1]; !wayBack.MatchString(before) {
				found(name[strings.LastIndexAny(name, "?&;#/")+1:], address[p.from:p.to])
			}
		})
		at = end
	}
}

func isAlnum(c rune) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}

// depth is 1 for a character that stands in the original as it is, and more,
// the more often it was percent-encoded.
func (d decoded) depth(i int) int {
	if d.at == nil || d.original[d.at[i]] != '%' {
		return 1
	}
	return d.width(i)
}
