package detect

// How credentials are kept out of findings. Pages and requests hold them in
// many forms: percent-encoded once or twice, with the escapes of JavaScript
// or HTML, or cut short by a detector. So a text is compared with its escapes
// resolved, and a place found there is replaced in the text as it stands.

import (
	"bytes"
	"html"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// minSecret is the length from which a value can be told from ordinary text.
const minSecret = 6

const redacted = "[redacted]"

// spare is how much more of a text is read than what is kept of it, to
// recognise a secret that begins just before the end.
const spare = 64

// credentialRe matches the names of URL parameters whose value is a
// credential, whatever it looks like. Not every token is one: page_token is
// not. All names go through it, and Go takes longer for a larger one.
var credentialRe = regexp.MustCompile(`^(?i:` +
	`_*(?:(?:access|refresh|id|o?auth(?:enticity)?|bearer|session|api|[cx]srf(?:middleware)?|requestverification|reset|login` +
	`|(?:reset[_.-]?)?password(?:[_.-]?reset)?|confirm(?:ation)?|activat(?:e|ion)|invit(?:e|ation)|verif(?:y|ication)|unlock|remember|magic(?:[_.-]?link)?|sso|cart|basket|order|checkout|payment)[_.-]?)?token|jwt|bearer` +
	`|[\w.-]*(?:pass(?:word|wd|phrase|code)|pwd|secret|signature)|pass|sig|(?:[\w.-]*[_.-])?(?:api|access|private|secret)[_.-]?key|x-(?:amz|goog)-security-token` +
	`|auth(?:orization)?|credentials?|code_verifier|oob_?code|otp|token_hash|j?session[_-]?id|phpsessid|sid|ticket|samlresponse)$`)

// isCredential reports whether a parameter carries a credential by its name:
// token, but also token[] and user[password].
func isCredential(name string) bool {
	return len(name) <= maxParamName && matchesPart(credentialRe, name)
}

// matchesPart reports whether an expression matches a name, or one of those in
// a name like user[password].
func matchesPart(re *regexp.Regexp, name string) bool {
	return slices.ContainsFunc(strings.FieldsFunc(name, func(r rune) bool { return r == '[' || r == ']' }), re.MatchString)
}

// Mask replaces credentials in texts: the secrets it was made from, and what
// URL parameters and fields in JSON have that is one by their name. A nil Mask
// knows no secrets.
type Mask struct {
	secrets []string        // as plain leaves them, in order; the first is ""
	shorter []int           // the longest other secret that each begins with
	heads   map[string]bool // the first minSecret bytes of each

	// depth is how many others each begins with, and jump one of those,
	// chosen so that within gets to any of them in few steps.
	depth, jump []int

	url, cleaned string // see cleanURL
}

func newMask(secrets []string) *Mask {
	k := &Mask{heads: map[string]bool{}, secrets: []string{""}}
	for _, s := range secrets {
		if s = decode(s).plain(false).text; len(s) >= minSecret {
			k.secrets = append(k.secrets, s)
			k.heads[s[:minSecret]] = true
		}
	}
	slices.Sort(k.secrets)
	k.secrets = slices.Compact(k.secrets)
	k.shorter, k.depth, k.jump = make([]int, len(k.secrets)), make([]int, len(k.secrets)), make([]int, len(k.secrets))
	for i := 1; i < len(k.secrets); i++ {
		// All that it begins with are the one before it, or among the shorter
		// ones of that.
		j := i - 1
		for !strings.HasPrefix(k.secrets[i], k.secrets[j]) {
			j = k.shorter[j]
		}
		k.shorter[i], k.depth[i], k.jump[i] = j, k.depth[j]+1, j
		// Two jumps of the same length are followed by one of twice that.
		if a, b := k.jump[j], k.jump[k.jump[j]]; k.depth[j]-k.depth[a] == k.depth[a]-k.depth[b] {
			k.jump[i] = b
		}
	}
	return k
}

// within returns secret j or the longest of its shorter ones that has at most
// n bytes.
func (k *Mask) within(j, n int) int {
	for len(k.secrets[j]) > n {
		if to := k.jump[j]; len(k.secrets[to]) > n {
			j = to
		} else {
			j = k.shorter[j]
		}
	}
	return j
}

// span is a part of a text, from one byte up to another.
type span struct{ from, to int }

// clean returns s without credentials and control characters, and at most
// about limit bytes long. isURL says that s is one URL; otherwise URLs can be
// anywhere in it.
func (k *Mask) clean(s string, limit int, isURL bool) string {
	// What is cut off is not read: a page can make a text very long. A secret
	// that begins before the limit still has its first characters after this.
	n := limit + spare
	cut := len(s) > n
	if cut {
		for !utf8.RuneStart(s[n]) {
			n--
		}
		s = s[:n]
	}
	var hide []span
	decoded{text: s}.named(isURL, cut, func(p span) { hide = append(hide, p) })
	d := decode(s)
	if d.at != nil {
		d.named(isURL, cut, func(p span) { hide = append(hide, d.raw(p)) })
	}
	d.fieldsNamed(func(p span) { hide = append(hide, d.raw(p)) })
	if k != nil {
		d = d.plain(cut)
		k.find(d.text, cut, func(p span) { hide = append(hide, d.raw(p)) })
	}
	s = CleanText(replace(s, hide))
	if cut && len(s) <= limit {
		return s + cutMark
	}
	// A copy, because a part of a page keeps the whole page in memory, and
	// findings can wait for a long time.
	return strings.Clone(Truncate(s, limit))
}

// cleanURL returns a finding's URL without credentials. All findings about a
// message have the same one, and there can be many, so the last one is kept.
func (k *Mask) cleanURL(raw string) string {
	if k != nil && raw == k.url && k.cleaned != "" {
		return k.cleaned
	}
	s := k.clean(withoutUser(raw), maxURL, true)
	if k != nil {
		k.url, k.cleaned = raw, s
	}
	return s
}

func replace(s string, hide []span) string {
	if len(hide) == 0 {
		return s
	}
	slices.SortFunc(hide, func(a, b span) int { return a.from - b.from })
	var b strings.Builder
	end := 0
	for i, p := range hide {
		if i == 0 || p.from > end {
			b.WriteString(s[end:p.from] + redacted)
		}
		end = max(end, p.to)
	}
	return b.String() + s[end:]
}

// find calls found with the places of secrets in a text that plain has
// prepared: of whole ones, and of the beginning of one that was cut, before a
// cut mark or, if the text itself was cut, at its end.
func (k *Mask) find(text string, cut bool, found func(span)) {
	if len(k.heads) == 0 {
		return
	}
	var marks []int // where the text has cut marks
	for i := strings.Index(text, cutMark); i >= 0; {
		marks = append(marks, i)
		next := strings.Index(text[i+1:], cutMark)
		if next < 0 {
			break
		}
		i += 1 + next
	}
	for i := 0; i+minSecret <= len(text); i++ {
		if !k.heads[text[i:i+minSecret]] {
			continue
		}
		// In the ordered list, the secrets that have most in common with the
		// text are those on either side of its place. All that it begins with
		// are among the shorter ones of the one before.
		rest := text[i:]
		next := sort.Search(len(k.secrets), func(j int) bool { return k.secrets[j] > rest })
		begins := common(k.secrets[next-1], rest)
		end := len(k.secrets[k.within(next-1, begins)])
		if next < len(k.secrets) {
			begins = max(begins, common(k.secrets[next], rest))
		}
		if begins < minSecret {
			continue
		}
		if m := sort.SearchInts(marks, i+begins+1) - 1; m >= 0 && marks[m] >= i+minSecret {
			end = max(end, marks[m]-i)
		} else {
			end = max(end, cutShort(rest, begins, cut))
		}
		if end > 0 {
			found(span{i, i + end})
		}
	}
}

// common returns how many bytes a and b have in common at their beginning.
func common(a, b string) int {
	most := min(len(a), len(b))
	n := 0
	for n+64 <= most && a[n:n+64] == b[n:n+64] {
		n += 64
	}
	for n < most && a[n] == b[n] {
		n++
	}
	return n
}

// halfEscape matches the beginning of an escape that was cut, as plain leaves
// it.
var halfEscape = regexp.MustCompile(`^(?:%(?:[0-9A-Fa-f]|u[0-9A-Fa-f]{0,3})?|\\+|u[0-9A-Fa-f]{0,3}|u\{[0-9A-Fa-f]{0,6}|x[0-9A-Fa-f]?|&#?\w{0,7})?$`)

// cutShort returns where a secret ends that text begins with n bytes of, if
// it was cut there in the middle of an escape, or the text ends there, and
// otherwise 0.
func cutShort(text string, n int, cut bool) int {
	for _, at := range []int{n, n - 1} { // "&amp;" begins with what it stands for
		tail, _, marked := strings.Cut(text[at:min(len(text), at+20)], cutMark)
		if (marked || cut && at+len(tail) == len(text)) && halfEscape.MatchString(tail) {
			return at + len(tail)
		}
	}
	return 0
}

// named calls found with the places in a text of the values that are
// credentials by the name of the URL parameter that carries them, and of the
// user names and passwords in URLs. cut says that there was more of the text.
func (d decoded) named(isURL, cut bool, found func(span)) {
	if !strings.ContainsAny(d.text, "=@") && !strings.Contains(d.text, "//") {
		return
	}
	for at := 0; at < len(d.text); {
		end, cut := len(d.text), cut
		if !isURL {
			if end = d.urlEnd(at); end < len(d.text) {
				cut = strings.HasPrefix(d.text[end:], cutMark)
			}
		}
		d.users(at, end, cut, found)
		byName(d.text[at:end], func(p span) {
			p = span{at + p.from, at + p.to}
			// An "&" or ";" that is escaped more often than the "=" is the value's own
			if p.to < end && (d.text[p.to] == '&' || d.text[p.to] == ';') && d.depth(p.to) > d.depth(p.from-1) {
				p.to = min(end, max(p.to, d.endOfParam(p.from))) // which doesn't go through all of a long one
			}
			found(p)
		})
		at = end + 1
	}
}

// stringInJSON matches what stands between the name of a field in JSON and its
// value, up to the quote before that and the backslashes before the quote,
// which it has if the JSON itself is in a string. In a form, a "+" is a space.
var stringInJSON = regexp.MustCompile(`^:[\s+]{0,9}(?:\[[\s+]{0,9})?(\\*)["']`)

// nextInList matches what stands between two strings of a list.
var nextInList = regexp.MustCompile(`^\\*["'][\s+]{0,9},[\s+]{0,9}(\\*)["']`)

// fieldsNamed calls found with the places of the strings in JSON that are
// credentials by the name of the field.
func (d decoded) fieldsNamed(found func(span)) {
	for at := 0; at < len(d.text); at++ {
		i := strings.IndexByte(d.text[at:], ':')
		if i < 0 {
			return
		}
		at += i
		before := strings.TrimRight(d.text[max(0, at-maxParamName):at], " +\t\r\n")
		name := strings.TrimRight(before, `"'`)
		if name == before {
			continue
		}
		name = strings.TrimRight(name, `\`)
		if !isCredential(name[strings.LastIndexFunc(name, func(c rune) bool { return !isAlnum(c) && !strings.ContainsRune("_.-[]", c) })+1:]) {
			continue
		}
		m := stringInJSON.FindStringSubmatchIndex(d.text[at:])
		list := m != nil && strings.Contains(d.text[at:at+m[1]], "[")
		for m != nil {
			from := at + m[1]
			if at = d.endOfString(from, len(d.text), m[3]-m[2]); at > from {
				found(span{from, at})
			}
			if !list {
				break
			}
			m = nextInList.FindStringSubmatchIndex(d.text[at:])
		}
	}
}

// endOfString returns where a string ends that begins at from: before to, the
// end of the line, or where the text was cut, at the latest. Its quotes have
// some backslashes before them. Those in it have more or are escaped in
// another way, and those of what it is in have fewer.
func (d decoded) endOfString(from, to, slashes int) int {
	quote, width, n := d.text[from-1], d.width(from-1), 0
	for i := from; i < to; i++ {
		switch c := d.text[i]; {
		case c == '\\':
			n++
			continue
		case c == quote && d.width(i) <= width && (n < slashes || (n-slashes)%(2*slashes+2) == 0):
			return i - min(n, slashes)
		case c == '\n' && d.width(i) <= width, c == cutMark[0] && strings.HasPrefix(d.text[i:], cutMark) && !d.isPercent(i):
			return i
		}
		n = 0
	}
	return to
}

// endsURL are characters that a URL ends before.
const endsURL = " \t\r\n\"'`<>" + cutMark

// urlEnd returns where a URL ends that begins at from: before a space or a
// quote, unless that is percent-encoded and so part of the URL.
func (d decoded) urlEnd(from int) int {
	return d.until(endsURL, from, func(i int) bool { return !d.isPercent(i) })
}

// until returns where the first one of some characters stands from a place on
// that is one of those meant, or the length of the text.
func (d decoded) until(chars string, from int, meant func(i int) bool) int {
	for {
		i := strings.IndexAny(d.text[from:], chars)
		if i < 0 {
			return len(d.text)
		}
		if from += i; meant(from) {
			return from
		}
		from++
	}
}

// isPercent reports whether a character is percent-encoded in the original.
func (d decoded) isPercent(i int) bool {
	return d.at != nil && d.original[d.at[i]] == '%'
}

// users calls found with the places of user names and passwords in a URL that
// stands in the text, and in those that are the values of its parameters.
func (d decoded) users(from, to int, cut bool, found func(span)) {
	for at := from; ; {
		i := strings.Index(d.text[at:to], "//")
		if i < 0 {
			return
		}
		at += i + 2
		if before := at - 3; before >= from && inPath(d.text[before]) {
			continue // a//b
		}
		if end := d.userInfo(at, to, cut); end > at {
			found(span{at, end})
		}
	}
}

// inPath reports whether a "//" after this character is part of a path.
func inPath(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c|0x20 && c|0x20 <= 'z' || strings.IndexByte("_.~%/-", c) >= 0
}

// minUserToken is the length from which a user name without a password is
// taken for a token.
const minUserToken = 16

// userInfo returns where the user name and password end that a URL can have
// after its "//", which is at from, or from if it has none.
func (d decoded) userInfo(from, to int, cut bool) int {
	// A "/", "?" or "#" ends the host. One in a password is escaped once more
	// than those of the URL are, so that it is longer in the original.
	end := from
	for ; end < to; end++ {
		if n := d.width(end); strings.IndexByte("/?#", d.text[end]) >= 0 && (n == 1 || n == d.width(from-1)) {
			break
		}
	}
	host := d.text[from:end]
	cut = cut && end == to
	if i := strings.LastIndexByte(host, '@'); i >= 0 {
		switch {
		case i < minUserToken && !strings.Contains(host[:i], ":"):
			return from // git@
		case cut:
			return to // what follows can be the host, or more of a password
		}
		return from + i
	}
	if strings.HasPrefix(host, "[") {
		return from // an IPv6 address
	}
	name, port, _ := strings.Cut(host, ":")
	if strings.Trim(port, "0123456789") != "" {
		// No port looks like that: a password with a "/" that isn't escaped.
		if i := strings.IndexByte(d.text[from:to], '@'); i >= 0 {
			return from + i
		}
	} else if len(port) <= 5 && maybeHost(name) {
		return from
	}
	if cut {
		return to
	}
	return from
}

// maybeHost reports whether what a cut URL has after its "//" can be the name
// of a host, and not the beginning of a token.
func maybeHost(name string) bool {
	if !strings.Contains(name, ".") {
		return len(name) < minUserToken
	}
	return !slices.ContainsFunc(strings.Split(name, "."), func(label string) bool { return len(label) > 63 })
}

// byName calls found with the places of the values in a URL that are
// credentials by the name of the parameter.
func byName(u string, found func(span)) { byNames(u, isCredential, found) }

// maxParamName is how long the name of such a parameter is at most.
const maxParamName = 100

// byNames is byName for other parameters.
func byNames(u string, is func(name string) bool, found func(span)) {
	var codes []span
	callback := false
	path := true // up to the first "?" or "#"
	for at := 0; at < len(u); {
		ends := "&;"
		if path {
			ends = "/?#&;" // there are parameters in it, too: /a;jsessionid=1/b
		}
		end := len(u)
		if i := strings.IndexAny(u[at:], ends); i >= 0 {
			end = at + i
		}
		for from := at; 0 < from && from < end; {
			// Not all of it, because each "?" can be followed by many more
			name, _, ok := strings.Cut(u[from:min(end, from+maxParamName+1)], "=")
			place := span{from + len(name) + 1, end}
			if ok && place.from < end && u[place.from:end] != "{var}" && is(name) {
				found(place)
				break
			}
			switch name {
			case "code":
				codes = append(codes, place)
			case "state", "session_state", "iss", "scope":
				callback = callback || ok
			}
			// The value can be a URL with parameters of its own.
			i := strings.IndexAny(u[from:end], "?#")
			if i < 0 {
				break
			}
			from += i + 1
		}
		path = path && (end == len(u) || u[end] != '?' && u[end] != '#')
		at = end + 1
	}
	// The code of an authorization server's answer, which the application
	// trades for tokens. In other places, a code can be anything.
	for _, p := range codes {
		if callback && p.from < p.to {
			found(p)
		}
	}
}

// decoded is a text with its escapes resolved.
type decoded struct {
	text, original string
	// at is where each byte of text begins in the original, and then the
	// original's length. nil: both are the same.
	at []int
	// ends is where each byte ends there, if some of the original was left
	// out of the text (plain).
	ends []int
}

// raw returns the part of the original that a part of the text was made from.
func (d decoded) raw(p span) span {
	switch {
	case d.at == nil:
		return p
	case d.ends != nil:
		return span{d.at[p.from], d.ends[p.to-1]}
	}
	return span{d.at[p.from], d.at[p.to]}
}

// width returns how long byte i of the text is in the original.
func (d decoded) width(i int) int {
	p := d.raw(span{i, i + 1})
	return p.to - p.from
}

// plain returns the text as it is compared with secrets. It has a "+" for
// each space: in a query string, both mean a space, and a "+" of the secret
// itself can end up as either. And it has no backslashes, because how many
// there are depends on how often a text was quoted, but for those of an escape
// that was cut. cut says that the text itself was.
func (d decoded) plain(cut bool) decoded {
	d.text = strings.ReplaceAll(d.text, " ", "+")
	if strings.IndexByte(d.text, '\\') < 0 {
		return d
	}
	n := len(d.text)
	b, at, ends := make([]byte, n), make([]int, n), make([]int, n)
	for i := n - 1; i >= 0; i-- {
		if d.text[i] != '\\' {
			cut = strings.HasPrefix(d.text[i:], cutMark)
		} else if !cut {
			continue
		}
		n--
		b[n], at[n], ends[n] = d.text[i], d.at[i], d.at[i+1]
	}
	return decoded{text: string(b[n:]), original: d.original, at: at[n:], ends: ends[n:]}
}

// decode resolves percent-encoding and the escapes of JavaScript and HTML,
// also of what was escaped more than once.
func decode(s string) decoded {
	if !strings.ContainsAny(s, `%\&`) {
		return decoded{text: s}
	}
	b := make([]byte, 0, len(s))
	at := make([]int, 0, len(s)+1)
	for i := range len(s) {
		b, at = append(b, s[i]), append(at, i)
		for {
			n, c := escape(b)
			if n == 0 {
				break
			}
			b = append(b[:len(b)-n], c)
			at = at[:len(b)]
		}
	}
	return decoded{text: string(b), original: s, at: append(at, len(s))}
}

// escape returns the length of the escape that b ends with, or 0, and the
// character it stands for.
func escape(b []byte) (n int, c byte) {
	last := b[len(b)-1]
	switch {
	case last == '/':
		return withBackslashes(b, 1), '/'
	case last == ';':
		for n = 4; n <= 10 && n <= len(b); n++ {
			if b[len(b)-n] == '&' {
				if s := html.UnescapeString(string(b[len(b)-n:])); len(s) == 1 {
					return n, s[0]
				}
				return 0, 0
			}
		}
	case last == '}': // \u{2b}, with up to six digits
		end := b[max(0, len(b)-len("u{00002b}")):]
		_, digits, ok := bytes.Cut(end[:len(end)-1], []byte("u{"))
		n = len("u{}") + len(digits)
		if digits = bytes.TrimLeft(digits, "0"); ok && len(digits) == 2 && isHex(digits[0]) && isHex(digits[1]) {
			return withBackslashes(b, n), hexByte(digits)
		}
	case isHex(last) && len(b) >= 3 && isHex(b[len(b)-2]):
		digits := b[len(b)-2:]
		switch before := b[:len(b)-2]; {
		case before[len(before)-1] == '%':
			return 3, hexByte(digits)
		case before[len(before)-1] == 'x':
			return withBackslashes(b, 3), hexByte(digits)
		case bytes.HasSuffix(before, []byte("%u00")): // of the old escape()
			return 6, hexByte(digits)
		case bytes.HasSuffix(before, []byte("u00")):
			return withBackslashes(b, 5), hexByte(digits)
		}
	}
	return 0, 0
}

// withBackslashes returns the length of the escape that b ends with, of which
// the last n bytes come after its backslash, or 0 if there is none. In a
// string within a string, the backslash is written twice.
func withBackslashes(b []byte, n int) int {
	rest := len(bytes.TrimRight(b[:len(b)-n], `\`))
	if rest == len(b)-n {
		return 0
	}
	return len(b) - rest
}

func hexByte(digits []byte) byte {
	v, _ := strconv.ParseUint(string(digits), 16, 8)
	return byte(v)
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

// withoutUser returns a URL without its user name and password.
func withoutUser(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.User != nil {
		u.User = nil
		return u.String()
	}
	return raw
}
