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
// not.
var credentialRe = regexp.MustCompile(`^(?i:` +
	`_*(?:(?:access|refresh|id|auth|oauth|bearer|session|api|csrf|xsrf|csrfmiddleware|authenticity|requestverification|reset|login)[_.-]?)?token|jwt|bearer` +
	`|[\w.-]*(?:password|passwd|secret|signature)|pass|pwd|passphrase|sig|(?:[\w.-]*[_.-])?(?:api|access|private|secret)[_.-]?key|x-(?:amz|goog)-security-token` +
	`|auth(?:orization)?|credentials?|code_verifier|otp|j?session[_-]?id|phpsessid|sid|ticket|samlresponse)$`)

// isCredential reports whether a parameter carries a credential by its name:
// token, but also token[] and user[password].
func isCredential(name string) bool {
	return len(name) <= 100 && slices.ContainsFunc(strings.FieldsFunc(name, func(r rune) bool { return r == '[' || r == ']' }), credentialRe.MatchString)
}

// Mask replaces credentials in texts: the secrets it was made from, and what
// URL parameters carry that is one by the parameter's name. A nil Mask knows
// no secrets.
type Mask struct {
	secrets []string        // as same leaves them, in order
	shorter []int           // the longest other secret that each begins with, or -1
	heads   map[string]bool // the first minSecret bytes of each

	url, cleaned string // see cleanURL
}

func newMask(secrets []string) *Mask {
	k := &Mask{heads: map[string]bool{}}
	for _, s := range secrets {
		if s = same(decode(s).text); len(s) >= minSecret {
			k.secrets = append(k.secrets, s)
			k.heads[s[:minSecret]] = true
		}
	}
	slices.Sort(k.secrets)
	k.secrets = slices.Compact(k.secrets)
	var open []int
	for i, s := range k.secrets {
		for len(open) > 0 && !strings.HasPrefix(s, k.secrets[open[len(open)-1]]) {
			open = open[:len(open)-1]
		}
		k.shorter = append(k.shorter, append([]int{-1}, open...)[len(open)])
		open = append(open, i)
	}
	return k
}

// same returns a decoded text with a "+" for each space: in a query string,
// both mean a space, and a "+" of the secret itself can end up as either.
func same(s string) string { return strings.ReplaceAll(s, " ", "+") }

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
	named(s, isURL, func(p span) { hide = append(hide, p) })
	d := decode(s)
	if d.at != nil {
		named(d.text, isURL, func(p span) { hide = append(hide, d.raw(p)) })
	}
	if k != nil {
		k.find(same(d.text), cut, func(p span) { hide = append(hide, d.raw(p)) })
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

// find calls found with the places of secrets in a text that decode and same
// have prepared: of whole ones, and of the beginning of one that was cut,
// before a cut mark or, if the text itself was cut, at its end.
func (k *Mask) find(text string, cut bool, found func(span)) {
	if len(k.secrets) == 0 {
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
		begins, end := 0, 0
		if next < len(k.secrets) {
			begins = common(k.secrets[next], rest)
		}
		if j := next - 1; j >= 0 {
			n := common(k.secrets[j], rest)
			for j >= 0 && len(k.secrets[j]) > n {
				j = k.shorter[j]
			}
			if j >= 0 {
				end = len(k.secrets[j])
			}
			begins = max(begins, n)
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

// halfEscape matches the beginning of an escape that was cut.
var halfEscape = regexp.MustCompile(`^(?:%(?:[0-9A-Fa-f]|u[0-9A-Fa-f]{0,3})?|\\+(?:u[0-9A-Fa-f]{0,3}|u\{[0-9A-Fa-f]{0,6}|x[0-9A-Fa-f]?)?|&#?\w{0,7})?$`)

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
// user names and passwords in URLs.
func named(s string, isURL bool, found func(span)) {
	if !strings.ContainsAny(s, "=@") {
		return
	}
	for at := 0; at < len(s); {
		end := len(s)
		if !isURL {
			if i := strings.IndexAny(s[at:], " \t\r\n\"'`<>"+cutMark); i >= 0 {
				end = at + i
			}
		}
		namedIn(s[at:end], func(p span) { found(span{at + p.from, at + p.to}) })
		at = end + 1
	}
}

// namedIn is named for one URL.
func namedIn(u string, found func(span)) {
	// A URL can be the value of a parameter in another one.
	for at := 0; ; {
		i := strings.Index(u[at:], "://")
		if i < 0 {
			break
		}
		at += i + 3
		if n := userInfo(u[at:]); n > 0 {
			found(span{at, at + n})
		}
	}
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
			name, value, ok := strings.Cut(u[from:end], "=")
			place := span{from + len(name) + 1, end}
			if ok && value != "" && value != "{var}" && isCredential(name) {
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

// minUserToken is the length from which a user name without a password is
// taken for a token.
const minUserToken = 16

// userInfo returns the length of the user name and password that what follows
// a URL's "://" begins with, or 0.
func userInfo(s string) int {
	host := s
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		host = s[:i]
	}
	if i := strings.LastIndexByte(host, '@'); i >= 0 {
		if i < minUserToken && !strings.Contains(host[:i], ":") {
			return 0 // git@
		}
		return i
	}
	// In a decoded text, the password can hold a "/" that was escaped: what
	// stands in the port's place is no number then.
	if _, port, ok := strings.Cut(host, ":"); ok && host[0] != '[' && strings.Trim(port, "0123456789") != "" {
		return max(0, strings.IndexByte(s, '@'))
	}
	return 0
}

// decoded is a text with its escapes resolved.
type decoded struct {
	text string
	// at is where each byte of text begins in the original, and then the
	// original's length. nil: both are the same.
	at []int
}

// raw returns the part of the original that a part of the text was made from.
func (d decoded) raw(p span) span {
	if d.at == nil {
		return p
	}
	return span{d.at[p.from], d.at[p.to]}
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
	return decoded{string(b), append(at, len(s))}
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
