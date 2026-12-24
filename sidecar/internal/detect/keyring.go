package detect

// The credentials that pages are seen to use, for the leaks detector: session
// cookies, and tokens in headers. No request says which of its values is a
// credential, so those are remembered, in memory only, and recognised where
// they turn up again.

import (
	"cmp"
	"encoding/json"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

const (
	minToken = 16 // characters that a value has at least, to be told from words and numbers
	maxToken = 8 << 10
	tailLen  = 8

	maxKnown  = 2000 // credentials that are remembered,
	maxOfSite = 50   // of them for one site,
	maxLearnt = 50   // and from one message

	maxName = 60 // bytes of the name of a cookie
)

// credential is a session cookie or a token that a page uses.
type credential struct {
	value  string // as tokenValue leaves it
	name   string // of the cookie or the header
	cookie bool
	basic  bool     // a user name and password
	owner  string   // the site that it is for; "": only its issuers are known
	pages  []string // the sites whose pages use it
	from   []string // the sites that gave it out
	used   uint64   // when it was seen last (keyring.touch)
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

// at reports whether a site has the credential anyway, or is to have it at one
// of its hosts.
func (c *credential) at(site, host string) bool {
	return c.owner == site || slices.Contains(c.from, site) || namedIn(c.value, site, host)
}

// namedIn reports whether a JSON Web Token says that it comes from a site, or
// is meant for it, or for the project at Google that a host belongs to.
func namedIn(token, site, host string) bool {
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
		return s != "" && serviceOf(s) == site
	}) || ofProject(claims.Iss, strings.ToLower(host))
}

// region matches the name of one at Google: europe-west1.
var region = regexp.MustCompile(`^[a-z]+-[a-z]+\d{1,2}$`)

// ofProject reports whether a host is that of the database or of a function of
// a project at Firebase, by who has issued a token.
func ofProject(issuer any, host string) bool {
	s, _ := issuer.(string)
	project, ok := strings.CutPrefix(s, "https://securetoken.google.com/")
	if !ok || project == "" {
		return false
	}
	if in, ok := strings.CutSuffix(host, "-"+project+".cloudfunctions.net"); ok {
		return region.MatchString(in) // and no part of the name of another project
	}
	rest, ok := strings.CutPrefix(host, project+"-default-rtdb.")
	return host == project+".firebaseio.com" || ok && (rest == "firebaseio.com" || strings.HasSuffix(rest, ".firebasedatabase.app"))
}

// serviceOf is SiteOf for the site that a credential goes to or comes from.
// Some of the services that applications sign in at have names that count as
// sites of their own, because the names beside them are given to customers.
func serviceOf(host string) string {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	// AWS AppSync has a second host for each API, for its subscriptions.
	h = strings.Replace(h, ".appsync-realtime-api.", ".appsync-api.", 1)
	switch {
	case strings.HasSuffix(h, ".googleapis.com") && h != "storage.googleapis.com" && !strings.HasSuffix(h, ".storage.googleapis.com"):
		return "google.com" // whose accounts and securetoken give out the tokens
	case strings.HasPrefix(h, "cognito-") && strings.HasSuffix(h, ".amazonaws.com"):
		return "amazonaws.com"
	case h == "sts.windows.net":
		return "microsoftonline.com" // login.microsoftonline.com, as it calls itself in tokens
	}
	return SiteOf(h)
}

// keyring holds the credentials that were seen last.
type keyring struct {
	all    []*credential
	byTail map[string][]*credential // by the last tailLen bytes: many tokens begin alike
	clock  uint64
}

func tail(value string) string { return value[len(value)-tailLen:] }

func (k *keyring) get(value string) *credential {
	if len(value) < tailLen {
		return nil
	}
	for _, c := range k.byTail[tail(value)] {
		if c.value == value {
			return c
		}
	}
	return nil
}

// touch notes that a credential is in use.
func (k *keyring) touch(c *credential) {
	k.clock++
	c.used = k.clock
}

// rank says how much a credential is worth to remember. A page can send any
// number of tokens to another site, or have it give some out.
func (c *credential) rank() int {
	switch {
	case len(c.pages) == 0:
		return 0
	case !slices.Contains(c.pages, c.owner):
		return 1
	}
	return 2 // the site itself uses it
}

// add remembers a credential. When there are too many, one of the same site
// goes, or of the site that has the most, so that no site can push out what is
// known of the others: one of the lowest rank, and of those the one that wasn't
// seen for longest.
func (k *keyring) add(c *credential) {
	count := map[string]int{}
	for _, o := range k.all {
		count[o.site()]++
	}
	if own := count[c.site()]; own >= maxOfSite || len(k.all) >= maxKnown {
		if own >= maxOfSite {
			count = map[string]int{c.site(): own}
		}
		k.drop(slices.MinFunc(k.all, func(a, b *credential) int {
			return cmp.Or(cmp.Compare(count[b.site()], count[a.site()]), cmp.Compare(a.rank(), b.rank()), cmp.Compare(a.used, b.used))
		}))
	}
	if k.byTail == nil {
		k.byTail = map[string][]*credential{}
	}
	// Copies, because a part of a message keeps all of it in memory.
	c.value, c.name, c.owner = strings.Clone(c.value), strings.Clone(Truncate(c.name, maxName)), strings.Clone(c.owner)
	k.all, k.byTail[tail(c.value)] = append(k.all, c), append(k.byTail[tail(c.value)], c)
	k.touch(c)
}

func (k *keyring) drop(c *credential) {
	is := func(o *credential) bool { return o == c }
	k.all = slices.DeleteFunc(k.all, is)
	if left := slices.DeleteFunc(k.byTail[tail(c.value)], is); len(left) > 0 {
		k.byTail[tail(c.value)] = left
	} else {
		delete(k.byTail, tail(c.value))
	}
}

// maxCompare is how many bytes of a request are compared with a credential.
// That is far more than are needed if nobody has made it look like the text.
const maxCompare = 64 << 10

// finder returns a function for the texts of a request, which calls found with
// the credentials that a text has, for each place, and where that begins. It
// returns whether it has compared all of the text.
func (k *keyring) finder() func(text string, found func(c *credential, at int)) bool {
	// Counted for those with the same end together. A site can have many, all
	// with an end that is in every page, and that uses up only what is for them.
	compared := map[string]int{}
	return func(text string, found func(c *credential, at int)) bool {
		if len(k.all) == 0 {
			return true
		}
		all := true
		for end := tailLen; end <= len(text); end++ {
			tail := text[end-tailLen : end]
			alike := k.byTail[tail]
			if len(alike) == 0 {
				continue
			}
			if compared[tail] > maxCompare*len(alike) {
				all = false
				continue
			}
			for _, c := range alike {
				// From the end, and only as far as they are the same
				n := 0
				for n < len(c.value) && n < end && c.value[len(c.value)-1-n] == text[end-1-n] {
					n++
				}
				if compared[tail] += n + 1; n == len(c.value) {
					found(c, end-n)
				}
			}
		}
		return all
	}
}

// normal returns a text as credentials are compared: without escapes, and
// with "+" for a space (see plain).
func normal(s string) string { return decode(s).plain(false).text }

// tokenValue is normal for a value on its own. It has no "=" at the end,
// which some leave away.
func tokenValue(s string) string {
	return strings.TrimRight(normal(strings.Trim(s, `"`)), "=")
}

// publicValue matches keys that are public (of Stripe, Mapbox and Braintree),
// and the names of payments at Stripe and PayPal, which are of use only to
// whoever has the secret key as well.
var publicValue = regexp.MustCompile(`^(?:pk[_.]|cs_(?:live|test)_|(?:production|sandbox)_[0-9a-z]{8}_[0-9a-z]{16}$|(?:(?:EC|BA)-)?[0-9A-Z]{17}$)`)

// isToken reports whether a value looks like a credential, and not like a
// word, a number, a time or an address.
func isToken(s string) bool {
	if len(s) < minToken || len(s) > maxToken || strings.Contains(s, "://") || publicValue.MatchString(s) {
		return false
	}
	// WordPress has user|time|token|hash, and a user can go by an address.
	if strings.Contains(s, "@") && strings.Count(s, "|") != 3 {
		return false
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

// pieces matches the number of a piece: name.0, or nameC1.
const pieces = `(?:\.\d{1,2}|C\d{1,2})?`

var (
	// sessionCookie matches the names of cookies by which a site can know who
	// is signed in, for those that it sets itself. Some are too long for one
	// cookie, and come in pieces that are numbered.
	sessionCookie = regexp.MustCompile(`(?i)(?:sess(?:ion)?(?:[_.-]?(?:id|key|token))?|sid|auth|token|jwt|remember(?:[_.-]?me)?|identity(?:\.application)?|\.aspnetcore\.cookies)` + pieces + `$` +
		`|^(?:aspsessionid|wordpress_(?:logged_in|sec)_|remember_|s?sess[0-9a-f]{20})\w+$`)
	// knownCookie matches the names that frameworks and proxies for signing in
	// give them, and those that say so themselves. Others that a browser sends
	// can be from a script, for a purpose of its own.
	knownCookie = regexp.MustCompile(`(?i)^(?:__(?:host|secure)-)?(?:phpsessid|jsessionid|asp\.net_sessionid|aspsessionid\w+|\.aspxauth|connect\.sid|sessionid|session|ci_session|moodlesession\w*` +
		`|_\w+_session|user_session|(?:laravel|grafana|authelia|authentik)_session|remember_user_token|remember_web_\w+|(?:next-?auth|authjs)\.session-token` +
		`|\.aspnetcore\.(?:cookies|session|identity\.application)|wordpress_logged_in_\w+|s?sess[0-9a-f]{20}\w+|keycloak_identity|cf_authorization|_oauth2_proxy` +
		`|(?:auth|access|refresh|id|session)[_-]?token|jwt)` + pieces + `$`)
	// shownCookie matches those with the ID of a session that a service for
	// signing in tells the applications, so that they know when it ends.
	shownCookie = regexp.MustCompile(`(?i)^(?:__(?:host|secure)-)?(?:idsrv\.session|(?:auth_session_id|keycloak_session)(?:_legacy)?)$`)

	csrfName = regexp.MustCompile(`(?i)[cx]srf|authenticity|requestverification`)

	// tokenHeaders are those that an application sends its token in.
	tokenHeaders = []string{"Authorization", "X-Auth-Token", "X-Access-Token", "X-Session-Token"}
	// headerToken matches a token on its own, after the word that says what it
	// is ("Bearer"), or the way that Rails writes it.
	headerToken = regexp.MustCompile(`^(?i)(?:([a-z][\w-]{0,20})\s+)?(?:([\w.~+/:-]+=*)|token="?([\w.~+/=:-]+)"?(?:\s*,.*)?)$`)

	jsonField = regexp.MustCompile(`"([\w.-]{1,40})"\s*:\s*"([^"\s]{16,})"`)
)

// maxTokenAnswer is how long an answer can be to be read for tokens that a
// site gives out.
const maxTokenAnswer = 256 << 10

// learn remembers the credentials that a message shows in use.
func (k *keyring) learn(m *Message, page, site string, cross bool) {
	n := 0
	use := func(name, value string, cookie, basic bool) {
		value = tokenValue(value)
		if n == maxLearnt || !isToken(value) {
			return
		}
		c := k.get(value)
		switch {
		case c == nil:
			n++
			c = &credential{value: value, name: name, cookie: cookie, basic: basic, owner: site}
			k.add(c)
		case c.owner == "":
			c.owner, c.cookie, c.basic, c.name = strings.Clone(site), cookie, basic, strings.Clone(Truncate(name, maxName))
		case !cookie && !c.cookie && page == site:
			// The token that a page uses at its own site is that site's, also
			// if another one was sent it before.
			c.owner = strings.Clone(site)
		}
		k.touch(c)
		switch {
		case cookie || page == "" && !cross:
			c.pages = addSite(c.pages, site)
		case page != "":
			c.pages = addSite(c.pages, page)
		}
	}
	set, has := cookieNames(m.RespHeader, nil), cookieNames(nil, m.ReqHeader)
	// A cookie of another site than the page's is not one of the page's, and
	// advertisers' go from one to the next all the time.
	if !cross || opensPage(m) {
		for _, name := range slices.Sorted(maps.Keys(set)) {
			if (sessionCookie.MatchString(name) || knownCookie.MatchString(name)) && !csrfName.MatchString(name) && !shownCookie.MatchString(name) {
				use(name, set[name], true, false)
			}
		}
		for _, name := range slices.Sorted(maps.Keys(has)) {
			if knownCookie.MatchString(name) {
				use(name, has[name], true, false)
			} else if c := k.get(tokenValue(has[name])); c != nil && c.owner == site {
				k.touch(c)
			}
		}
	}
	for _, name := range tokenHeaders {
		if t := headerToken.FindStringSubmatch(m.ReqHeader.Get(name)); t != nil {
			use(name, t[2]+t[3], false, strings.EqualFold(t[1], "basic"))
		}
	}

	// A site that gives a token out has it, whatever that is for: a server for
	// sign-ins is sent it again to end the session.
	gives := func(value string) {
		value = tokenValue(value)
		if n == maxLearnt || !isToken(value) {
			return
		}
		if c := k.get(value); c == nil {
			n++
			k.add(&credential{value: value, from: addSite(nil, site)})
		} else if !c.at(site, "") {
			c.from = addSite(c.from, site)
		}
	}
	for _, v := range set {
		if k.get(tokenValue(v)) != nil {
			gives(v)
		}
	}
	if to := decode(m.RespHeader.Get("Location")).text; to != "" {
		// What the request had in its address is not from there: any page can
		// make requests that are sent on with all that they have
		asked, looked := normal(m.URL.RequestURI()), 0
		byName(to, func(p span) {
			if value := tokenValue(to[p.from:p.to]); looked < maxLearnt && isToken(value) {
				if looked++; !strings.Contains(asked, value) {
					gives(value)
				}
			}
		})
	}
	if strings.Contains(m.MIME, "json") && len(m.RespBody) <= maxTokenAnswer {
		if low := m.LowerText(); strings.Contains(low, "token") || strings.Contains(low, "jwt") {
			for _, f := range jsonField.FindAllStringSubmatch(m.Text(), -1) {
				if isCredential(f[1]) && !csrfName.MatchString(f[1]) {
					gives(f[2])
				}
			}
		}
	}
}
