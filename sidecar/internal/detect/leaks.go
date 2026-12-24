package detect

// Credentials that a page sends to another site: the session cookies and
// tokens it uses (keyring.go), addresses of its own that have one in them
// (scripts for analytics and error reports send the address of the page they
// run on), keys that belong on a server, and passwords (fields.go). The other
// detectors read mostly what a site sends to the browser; this one reads what
// the browser sends on.

import (
	"cmp"
	"context"
	"encoding/base64"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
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
	site := serviceOf(m.URL.Hostname())
	if site == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	page, cross := pageOf(m, site)
	if cross {
		d.look(&sent{Message: m, page: page, site: site, seen: map[string]bool{}, emit: emit})
	} else {
		// A page can have sent a token as part of a host's name, and that
		// host's own pages ask it for more, and can give the token out, too.
		// Nobody has a domain for each token.
		host := strings.ToLower(m.URL.Hostname())
		d.keys.finder()(normal(strings.TrimSuffix(host, SiteOf(host))), func(c *credential, _ int) {
			if c.owner != site && (c.owner != "" || !c.at(site, host)) {
				m.Hide(c.value)
			}
		})
	}
	// Afterwards: a token is for the site that it is first seen to go to.
	d.keys.learn(m, page, site, cross)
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
		if u, err := url.Parse(m.ReqHeader.Get(name)); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
			if page = SiteOf(u.Hostname()); page != "" {
				return page, serviceOf(u.Hostname()) != site
			}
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

// sent is a request to another site, while it is looked at.
type sent struct {
	*Message
	page, site string
	seen       map[string]bool // values and names that were found
	n          int             // findings
	addresses  int             // those of them that are about addresses
	emit       Emit
}

const (
	maxLeaks         = 20 // findings about one request
	maxLeakAddresses = 10 // those of them that are about addresses
)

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
	base64  string // what the text was made from, if it was in base64
	address bool   // the request's own
	form    bool   // a body with names and values that have "&" between them
	allowed bool   // a header that a page can send only if the other site allows it
}

// params returns where names and values begin in the text that have "&" between
// them, or its length if it has none.
func (p *place) params() int {
	switch {
	case p.address:
		return p.text.next("?", 0)
	case p.form:
		return 0
	}
	return len(p.text.text)
}

// hide keeps a value out of all findings about the request. In base64, it
// can't be found again, so that all of that goes.
func (r *sent) hide(p *place, value string) {
	r.Hide(value)
	if p.base64 != "" {
		r.Hide(p.base64)
		p.base64 = ""
	}
}

var (
	// browsersHeader matches the headers that browsers fill in themselves, and
	// so do not have anything of the page in them, but for "Cookie": in that is
	// what the other site has set.
	browsersHeader = regexp.MustCompile(`^(?:Accept-(?:Charset|Encoding)|Cache-Control|Connection|Content-(?:Encoding|Length)|Cookie|Dnt|Host|If-.*|Origin|Pragma|Priority|Range|Referer|Sec-(?:Ch|Fetch|Gpc).*|Te|Upgrade.*|User-Agent)$`)
	// freeHeader matches those of the others that a page can send to any site.
	freeHeader = regexp.MustCompile(`^(?:Accept|Accept-Language|Content-Language|Content-Type|Sec-.*)$`)
)

// form matches the beginning of a body with names and values.
var form = regexp.MustCompile(`^[\w.%\[\]-]{1,100}=`)

func (r *sent) places() []*place {
	body := string(r.ReqBody[:min(len(r.ReqBody), maxScan)])
	address := r.URL.EscapedPath()
	if r.URL.RawQuery != "" {
		address += "?" + r.URL.RawQuery
	}
	var list []*place
	add := func(p *place) {
		list = append(list, p)
		for _, e := range inBase64(p.text.text) {
			list = append(list, &place{name: p.name, text: decode(e.text), base64: e.base64, allowed: p.allowed})
		}
	}
	// The address first: findings have it. And those last that can be meant for
	// the other site.
	add(&place{name: "address", text: decode(address), address: true})
	add(&place{name: "host name", text: decode(r.URL.Hostname())})
	add(&place{name: "Referer header", text: decode(r.ReqHeader.Get("Referer"))})
	add(&place{name: "body", text: decode(body), form: form.MatchString(body)})
	for _, name := range slices.Sorted(maps.Keys(r.ReqHeader)) {
		if browsersHeader.MatchString(name) {
			continue
		}
		for _, v := range r.ReqHeader[name] {
			if len(v) >= minToken {
				add(&place{name: name + " header", text: decode(v), allowed: !freeHeader.MatchString(name)})
			}
		}
	}
	return list
}

type encoded struct{ text, base64 string }

// notAlnum64 are the characters of base64 that are no letters or digits, those
// of its variant for addresses included.
const notAlnum64 = "+/-_"

var fromURL64 = strings.NewReplacer("-", "+", "_", "/")

func fromBase64(s string) string {
	if len(s)%4 == 1 { // six bits are not a byte
		s = s[:len(s)-1]
	}
	b, _ := base64.RawStdEncoding.DecodeString(fromURL64.Replace(s))
	return string(b)
}

// inBase64 returns the texts that a text has in base64, as some scripts send
// what they collect. Anything can be read as base64, but the result is hardly
// ever text.
func inBase64(text string) []encoded {
	var list []encoded
	is64 := func(c byte) bool { return isAlnum(rune(c)) || strings.IndexByte(notAlnum64, c) >= 0 }
	for end := 0; end < len(text) && len(list) < maxTokens; {
		begin := end
		for begin < len(text) && !is64(text[begin]) {
			begin++
		}
		end = begin
		for end < len(text) && is64(text[end]) {
			end++
		}
		// One can begin after a "/" or a "-", which don't have to belong to it,
		// and more can follow. Those whose groups of four characters are in line
		// are read together.
		var found [4]bool
		for from := begin; from+minToken <= end; from++ {
			begins := from == begin || strings.IndexByte(notAlnum64, text[from-1]) >= 0
			if i := (from - begin) % 4; !found[i] && (begins && isText(fromBase64(text[from:from+minToken])) || startsJSON(text[from:end])) {
				found[i] = true
				list = append(list, encoded{fromBase64(text[from:end]), text[from:end]})
			}
		}
	}
	return list
}

// json64 matches how an object, a list or an address begins in base64.
var json64 = regexp.MustCompile(`^(?:ey[A-DI-L]|ew[k-r0-3]|Wy[A-DI-L]|Ww[k-r0-3]|W[13][s-v]|aHR0c[DH])`)

// startsJSON reports whether base64 begins with JSON or an address. That can
// be told after any other character, such as the "n" of a "\n".
func startsJSON(s string) bool {
	if s[0] != 'e' && s[0] != 'W' && s[0] != 'a' || !json64.MatchString(s) {
		return false
	}
	// Images can have that somewhere, too, and each text takes time. JavaScript's
	// btoa writes one byte for each character.
	s = fromBase64(s[:min(len(s), 2*minToken)])
	each := make([]rune, len(s))
	for i := range len(s) {
		each[i] = rune(s[i])
	}
	return isText(s) || isText(string(each))
}

// isText reports whether the beginning of a text looks like one: it has no
// control characters, and is valid but for a last character that is cut.
func isText(s string) bool {
	for i, r := range s {
		switch {
		case r == utf8.RuneError:
			return !utf8.FullRuneInString(s[i:])
		case r < ' ' && r != '\t' && r != '\n' && r != '\r', 0x7f <= r && r < 0xa0:
			return false
		}
	}
	return true
}

func (d *LeaksDetector) look(r *sent) {
	deadline := time.Now().Add(ScanBudget)
	skipped := 0
	own := normal(strings.Join(r.ReqHeader.Values("Cookie"), "; "))
	opens := opensPage(r.Message)
	leaked := map[*credential]bool{}
	find := d.keys.finder()
	for _, p := range r.places() {
		plain := p.text.plain(false).text
		all := find(plain, func(c *credential, at int) {
			r.hide(p, c.value)
			is, ok := leaked[c]
			if !ok {
				is = c.usedBy(r.page) && !c.at(r.site, r.URL.Hostname()) && !strings.Contains(own, c.value)
				leaked[c] = is
			}
			if is && !handedOver.MatchString(plain[max(0, at-40):at]) && r.first(c.value) {
				d.known(r, p, c)
			}
		})
		if !all {
			r.hide(p, "") // the base64, because nobody knows what else is in it
		}
		// Whoever opens a link in a mail is told of no page, but that isn't
		// where the page is that the link is for.
		if r.page != "" || !opens {
			p.text.addresses(r.isOwn, p.params(), func(name, value string, link bool) {
				if value = tokenValue(value); isToken(value) {
					r.hide(p, value)
					if r.first(value) {
						d.address(r, p, name, value, link, opens)
					}
				}
			})
		}
		if !p.allowed {
			d.fields(r, p, opens)
		}
		if !p.address { // the secrets detector reads those of all requests
			lines := strings.ReplaceAll(p.text.text, "&", "\n") // the fields of a form
			hits, n := d.rules.scan(deadline, "", lines, asciiLower(lines))
			skipped = max(skipped, n)
			for _, h := range hits {
				r.hide(p, h.Secret)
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
func (d *LeaksDetector) report(r *sent, p *place, key, value string, f Finding) {
	if r.n++; r.n > maxLeaks {
		return
	}
	b := Base(d.Name(), r.Message, fmt.Sprintf("%s:%d:%s:%s", f.Name, f.Risk, r.page, key))
	// Any page can make such requests to a site without saying who it is
	b.Source = cmp.Or(r.page, "unknown pages that send to "+r.site)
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

// handedOver matches what stands before a token that the other site is to
// check, or to give another one for: so OpenID Connect and OAuth call it.
var handedOver = regexp.MustCompile(`(?i)(?:id_token_hint|subject_token|actor_token|assertion)["']?\+?[=:]\+?["']?$`)

func (d *LeaksDetector) known(r *sent, p *place, c *credential) {
	f := Finding{Name: "Access Token Sent to Another Site", Risk: Medium, Confidence: ConfMedium, Param: c.name}
	value, what := c.value, fmt.Sprintf("the token that it uses at %s (%s header)", c.owner, c.name)
	switch {
	case c.basic:
		value, what = "", fmt.Sprintf("the user name and password that it uses at %s (%s header)", c.owner, c.name)
	case c.cookie:
		f.Name = "Session Cookie Sent to Another Site"
		what = fmt.Sprintf("the value of the cookie %q, by which %s knows who is signed in,", c.name, c.owner)
	}
	f.Description = fmt.Sprintf("%s sent %s to %s, in the %s of a request. Whoever has it can use it at %s, as a rule in the user's name, until it expires.", r.sender(), what, r.site, p.name, c.owner)
	low := func(why string) {
		f.Risk, f.Confidence = Low, ConfLow
		f.Description += why
	}
	switch {
	case p.allowed:
		low(fmt.Sprintf(" A page can send this header only if %s allows it (CORS), so that can be one of the application's own services. Then each site that accepts the token can use it at the others. If one of the two is not, that one should not have it, whichever was sent it first.", r.site))
	case r.page == "":
		low(" The browser didn't say which page that was. One of another site can have the same value for a reason of its own.")
	case strings.Contains(c.owner, ".execute-api.") && strings.Contains(r.site, ".execute-api."):
		low(" Both are APIs at Amazon's API Gateway, where each has a name of its own, so that can be one application's.")
	default:
		f.Description += intended
	}
	f.Solution = "Send a session cookie or a token only to the site that it is for. Look at what the scripts for analytics, error reports, chat and session recording collect, and at code that adds the token to every request. End the sessions concerned."
	d.report(r, p, c.name, value, f)
}

// isOwn reports whether an address is one of the page's site. If that is not
// known, those of the site that the request goes to are not.
func (r *sent) isOwn(host string) bool {
	within := func(site string) bool { return host == site || strings.HasSuffix(host, "."+site) }
	if r.page == "" {
		return strings.Contains(host, ".") && !within(r.site)
	}
	return within(r.page)
}

var (
	// usedOnce matches the names of codes that the page has turned in for
	// something else by the time that it loads scripts, as a rule.
	usedOnce = regexp.MustCompile(`(?i)^(?:code|ticket|oauth_token)$`)
	// oftenAnID matches names that are used for credentials, but also for
	// numbers that a statistic counts visits by, or that can do little.
	oftenAnID = regexp.MustCompile(`(?i)^(?:sid|session_?id|\w*client_secret)$`)
)

// address reports a credential in an address of the page's own site. link says
// that this is one that sites send by mail, and opens that the request was made
// to show the answer as a page.
func (d *LeaksDetector) address(r *sent, p *place, name, value string, link, opens bool) {
	if r.addresses++; r.addresses > maxLeakAddresses {
		return
	}
	f := Finding{Name: "Page Address With a Credential Sent to Another Site", Risk: Medium, Confidence: ConfMedium, Param: name}
	whose := "an address of its own site"
	if r.page == "" {
		whose, f.Confidence = "an address, probably its own,", ConfLow
	}
	what := fmt.Sprintf("the parameter %q in it, whose value is a credential by its name", name)
	switch {
	case name == "":
		f.Confidence = ConfLow
		what = "what looks like the credential of a link for a new password, a confirmation or an invitation in its path"
		if uuid.MatchString(value) {
			f.Risk = Low
			what += ", if it isn't the number of something"
		}
	case usedOnce.MatchString(name) && !link:
		f.Risk = Low
		what = fmt.Sprintf("the parameter %q of a sign-in in it, which can be used once", name)
	case oftenAnID.MatchString(name):
		f.Risk = Low
		what = fmt.Sprintf("the parameter %q in it, which can be a credential", name)
	}
	f.Description = fmt.Sprintf("%s sent %s to %s, in the %s of a request, with %s.", r.sender(), whose, r.site, p.name, what)
	if opens {
		f.Risk, f.Confidence = Low, ConfLow
		f.Description += " That opened a page there, so someone can have shared the address on purpose, or had the other site show what is behind it."
	} else {
		f.Description += " Scripts for analytics, error reports, chat and advertising send the address of the page that they run on."
	}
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

func (d *LeaksDetector) serverKey(r *sent, p *place, h SecretHit) {
	d.report(r, p, h.RuleID, h.Secret, Finding{
		Name: "Secret Key Used in the Browser: " + SecretTitle(h.RuleID, h.Description), Risk: Medium, Confidence: ConfMedium,
		Description: fmt.Sprintf("%s sent a value matching the gitleaks rule %q (%s) to %s, in the %s of a request. Whoever opens the page can read what it sends, and use the key. If you entered it there yourself, the page has it now.", r.sender(), h.RuleID, h.Description, r.site, p.name),
		Solution:    "Revoke the key, keep the new one on the server, and have that make the request.",
	})
}

var (
	// notSecret matches names of parameters that are credentials for the mask,
	// but do little harm at another site: signatures, keys that name a
	// customer, and tokens against forged requests (Laravel's is "_token"), for
	// the next page of a list, or for an order that waits to be paid. Passwords
	// are left to fields.
	notSecret = regexp.MustCompile(csrfName.String() + `|^_token$|sig$|signature$|key$|^x-|` + passwordName + `$` +
		`|(?:page|next|prev|previous|continu\w*|sync|cursor|scroll|list|pagination|order|checkout|payment|cart|basket)[_.-]?token$`)

	// linkToken matches further names of what a link from a mail opens an
	// account with, and linkWord what the path of such a link has in it. But
	// "presets" has another meaning.
	linkToken = regexp.MustCompile(`(?i)(?:token|(?:reset|verification|confirmation|activation|invite|invitation)[_-]?code|clerk_ticket)$`)
	linkWord  = regexp.MustCompile(`(?i)(?:^|[^p])reset|(?-i:pReset)|password|recover|confirm|verif|activat|invit|unlock|magic[_-]?(?:link|login)`)
	// longPart matches a credential in the path. Words with "-" between them
	// have no parts as long.
	longPart = regexp.MustCompile(`(?i)^[\w.=~+:-]*(?:[0-9a-z]{20}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})[\w.=~+:-]*$`)
	uuid     = regexp.MustCompile(`(?i)^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	// pageFile matches the files of a page, which often have a hash as a name.
	pageFile = regexp.MustCompile(`(?i)\.(?:m?js|css|map|png|jpe?g|gif|svg|webp|avif|ico|woff2?)$`)

	// wayBack matches the names of parameters for an address that the browser
	// is to be sent back to after a payment or a sign-in, or that the other
	// site is to call. But not of one for feedback.
	wayBack = regexp.MustCompile(`(?i)(?:return|redirect|redir|success|cancel|(?:^|[^d]|send)back|next|continue|service|failure|webhook|notif|confirm|complet|abort|term_?url|relay_?state` +
		`|(?:accept|decline|exception|error|pending)[_-]?url|url[_-]?(?:ok|ko|accept|decline|error|pending))[\w.-]{0,20}\]?$`)
)

// isWayBack reports whether an address is the value of such a parameter, by
// what stands before its "//".
func isWayBack(before string) bool {
	const quotes = "\"'\\+ \t\r\n" // in a form, a "+" is a space
	before = strings.TrimRight(strings.TrimSuffix(strings.TrimSuffix(before, "http:"), "https:"), quotes)
	name := strings.TrimRight(before, "=:")
	return name != before && wayBack.MatchString(strings.TrimRight(name, quotes))
}

const (
	maxPath      = 1000 // bytes that are looked at of the path of an address
	maxAfterWord = 2    // parts of it after a linkWord
)

// addresses calls found with what the addresses of some hosts have in them
// that is a credential by its name, or (name "") by its place in the path.
// link says that the path is that of a link from a mail. params is where the
// text itself has names and values with "&" between them, and addresses among
// the values. An address that is meant for the other site to use (isWayBack)
// is left out.
func (d decoded) addresses(of func(host string) bool, params int, found func(name, value string, link bool)) {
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
		depth := d.depth(at - 1)
		end := d.until("&"+endsURL, at, func(i int) bool {
			if d.text[i] == '&' {
				return d.depth(i) < depth || at > params && d.depth(i) == 1
			}
			return !d.isPercent(i)
		})
		before, address := d.text[max(0, at-60):at-2], d.text[at:end]
		at = end
		// Most addresses have none, and a text can have thousands of them. So
		// what takes longer comes after what could be one.
		meant := sync.OnceValue(func() bool { return isWayBack(before) })
		path, _, _ := strings.Cut(address[len(host):min(len(address), len(host)+maxPath)], "?")
		link := false
		if len(path) > minToken || strings.Contains(address, "code=") {
			// Right after such a word, or after the name of an account, also
			// in the #/reset/<token> of a page that is an application.
			after := maxAfterWord
			for _, part := range strings.FieldsFunc(path, func(c rune) bool { return c == '/' || c == '#' }) {
				if after < maxAfterWord && longPart.MatchString(part) && !pageFile.MatchString(part) && !meant() {
					found("", part, true)
				} else if linkWord.MatchString(part) {
					link, after = true, -1
				}
				after++
			}
		}
		byNames(address, func(name string) bool {
			return isCredential(name) || isLinkToken(name) || link && name == "code"
		}, func(p span) {
			name := address[:p.from-1]
			name = name[strings.LastIndexAny(name, "?&;#/")+1:]
			if !harmless(name) && !meant() {
				found(name, address[p.from:p.to], link)
			}
		})
	}
}

// harmless reports whether notSecret matches a name. In reset_password[token]
// and form[_token], the part counts that makes it the name of a credential.
func harmless(name string) bool {
	return notSecret.MatchString(name) || strings.Contains(name, "[") &&
		!anyPart(name, func(part string) bool { return credentialRe.MatchString(part) && !notSecret.MatchString(part) })
}

// isLinkToken reports whether a parameter carries what a link opens an account
// with, by its name, if isCredential doesn't know that.
func isLinkToken(name string) bool {
	if n := len(name); n < 4 || n > maxParamName {
		return false
	}
	switch asciiLower(name[len(name)-4:]) {
	case "oken", "code", "cket":
		return linkToken.MatchString(name)
	}
	return false
}

func isAlnum(c rune) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}

// depth is 1 for a character that stands in the original as it is, and more,
// the more often it was percent-encoded.
func (d decoded) depth(i int) int {
	if !d.isPercent(i) {
		return 1
	}
	return d.width(i)
}
