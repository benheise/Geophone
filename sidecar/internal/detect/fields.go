package detect

// Passwords and the like in what a page sends to another site, for the leaks
// detector. They are known by the name of the field that they are in.

import (
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

const (
	minPassword = 4
	maxPassword = 1000 // bytes that are read of one
	maxFields   = 1000 // names that are looked at in one text

	// passwordName matches the name of such a field, or the end of it.
	passwordName = `(?:pass(?:word|wd|phrase|code)?|pwd)(?:[_-]?(?:confirm(?:ation)?|again|repeat|verify))?\d?`

	colon = `[\s+]{0,9}[:=][\s+]{0,9}`

	// inBrackets is what can follow the name in that of a field, such as in
	// user[password][first]. More can be about a password:
	// fields[password][time].
	inBrackets = `\]{0,3}(?:\[(?:first|second)?\])?`
)

// fieldWords are what one of has to be in the name of a field.
var fieldWords = [...]string{"pass", "pwd", "client_secret"}

var (
	fieldName = regexp.MustCompile(`^(?i:` + passwordName + `|client_secret)`)

	// What stands between the name of a field and its value: in a form or an
	// address, in JSON (also if the field has a list or an object) and what
	// writes names without quotes, such as GraphQL, and in the parts of a form.
	// The group is the backslashes before the quotes: there are more, the more
	// often a text was quoted. In a form, a "+" is a space.
	inForm = regexp.MustCompile(`^` + inBrackets + `=`)
	inJSON = regexp.MustCompile(`^` + inBrackets + `(?:\\*["'])?` + colon + `(?:\[[\s+]{0,9}|\{(?:[^{}]{0,200}\W)?(?:value|first)\\*["']` + colon + `)?(\\*)["']`)
	inPart = regexp.MustCompile(`^` + inBrackets + `"[^\r\n]{0,200}\r?\n(?:[\w-]{1,40}:[^\r\n]{0,200}\r?\n){0,5}\r?\n`)

	// The name can also be a value itself: {"name": "password", "value": "x"},
	// also as user[password].
	namesField  = regexp.MustCompile(`(?i)(?:name|id|key|type|field|input|label|element|autocomplete)\\*["']?` + colon + `\\*["'](?:[\w.-]{0,40}\[(?:[\w.-]{0,40}\]\[){0,3})?$`)
	valueAfter  = regexp.MustCompile(`^` + inBrackets + `\\*["'](?:[^{}<>]{0,200}\})?(?:[^{}<>]{0,200}[^\w{}<>])?value\\*["']?` + colon + `(\\*)["']`)
	valueBefore = regexp.MustCompile(`(?:^|\W)value\\*["']?` + colon + `(\\*)["']`)
	plainWord   = regexp.MustCompile(`^[a-z _-]*$`)

	// asksFor matches what stands before "password" in the names of switches,
	// and in those of what a page can do.
	asksFor = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:forgot(?:ten)?|lost|reset|recover|change|show|hide|toggle|has|is|no|needs?|requires?|required|with|without|remember|save|allow|enable|check|validate|generate|request)[_.-]?$`)

	// notPassword matches what a page says about a password, or puts in its
	// place: a word for its state, a label, a message, a placeholder, or the
	// address of a page.
	notPassword = regexp.MustCompile(`(?i)^(?:true|false|null|none|undefined|yes|required|optional|string|text|hidden|visible|enabled|disabled|(?:in)?valid|filled|empty|focus(?:ed)?|blur(?:red)?` +
		`|touched|dirty|error|missing|weak|medium|good|strong|changed?|reset|(?:un)?set|success|failed|incorrect|wrong|click(?:ed)?|input|submit(?:ted)?)$` +
		`|^\D*(?:pass|pwd)\D*$|redacted|filtered|masked|^.?[*•x.]+$|^(?:\[.*\]|\{.*\}|\(.*\)|<.*>|%[\w.-]*%)$|://|^/[\w./-]*$` +
		`|\s(?:must|required|at least|characters?|invalid|incorrect|too|match)\b|^(?:must|please|enter|invalid|incorrect|wrong|too)\s`)
	// aPhrase matches a password that was made of a few words. What a ticket
	// is for has capital letters or numbers, as a rule.
	aPhrase = regexp.MustCompile(`^[a-z]+(?:[ +][a-z]+){3,}$`)
	// inLetters matches words, but not those with a capital letter inside.
	inLetters = regexp.MustCompile(`^(?:(?:\pL[\p{Ll}\p{Lm}\p{Lo}\pM]*|[\p{Lu}\p{Lo}\pM]+)(?:\s+|$))+$`)

	otpSecret = regexp.MustCompile(`(?i)otpauth://[^\s"'<>]*?[?&]secret=([a-z2-7]{16,200})`)
)

// fields looks for passwords, and for the secrets of an application and of an
// app for one-time passwords. opens says that the answer is shown as a page.
func (d *LeaksDetector) fields(r *sent, p *place, opens bool) {
	text := p.text.text
	low := asciiLower(text)
	if strings.Contains(low, "otpauth:") {
		for _, s := range otpSecret.FindAllStringSubmatch(text, maxTokens) {
			r.hide(p, s[1])
			if r.first("otpauth") {
				d.report(r, p, "", s[1], Finding{
					Name: "One-Time Password Secret Sent to Another Site", Risk: Medium, Confidence: ConfHigh,
					Description: fmt.Sprintf("%s sent the secret from which an authenticator app makes its codes to %s, in the %s of a request, for example to have a QR code drawn. Whoever has it can make the same codes.", r.sender(), r.site, p.name),
					Solution:    "Draw the QR code in the browser or on the server, and set up the second factor again for those concerned.",
				})
			}
		}
	}
	asksForToken := strings.Contains(low, "grant_type")
	if asksForToken {
		if _, secret, ok := (&http.Request{Header: r.ReqHeader}).BasicAuth(); ok && secret != "" {
			r.hide(p, secret)
			d.clientSecret(r, p, "Authorization", secret)
		}
	}
	params := p.params()
	var hidden span // the last part of the text that is kept out of findings
	p.text.passwordFields(low, func(name, value span, sure bool) {
		if value.to-value.from < minPassword {
			return
		}
		what, s := text[name.from:name.to], text[value.from:value.to]
		// With the name, because a short one alone can't be told from other
		// text. A password can have anything in it, also what looks like its
		// end, so that nothing is shown of the address up to the end of the
		// path or of the parameter.
		if all := (span{min(name.from, value.from), max(name.to, value.to)}); all.from < hidden.from || all.to > hidden.to {
			if p.address && all.to < params {
				all.to = params
			} else if p.address {
				all.to = p.text.next("&", all.to)
			}
			r.hide(p, text[all.from:all.to])
			hidden = all
		}
		if strings.HasSuffix(asciiLower(what), "client_secret") {
			// Others have fields of that name for something public
			if r.hide(p, s); asksForToken {
				d.clientSecret(r, p, what, s)
			}
			return
		}
		if !isPassword(s, sure) {
			return
		}
		// A list can have what is wrong with the field, and a pass can be a
		// ticket.
		between := text[name.to:max(name.to, value.from)]
		list := strings.HasSuffix(strings.TrimRight(between, "\\\"' +\t\r\n"), "[") || strings.Contains(between, "[]")
		if (list || strings.EqualFold(what, "pass") && !aPhrase.MatchString(s)) && inWords(s) {
			return
		}
		r.hide(p, s)
		// The address of a page can have one for whoever opens it, such as for
		// a meeting.
		if !asksForToken && !(p.address && opens) {
			to := r.URL.Path
			if p.address { // but not what names the field
				to = text[:min(name.from, params)]
			}
			d.password(r, p, what, r.URL.Host+to)
		}
	})
}

func (d *LeaksDetector) clientSecret(r *sent, p *place, field, secret string) {
	if r.first("client_secret") {
		d.report(r, p, "", secret, Finding{
			Name: "OAuth Client Secret Used in the Browser", Risk: Medium, Confidence: ConfMedium, Param: field,
			Description: fmt.Sprintf("%s asked %s for a token with the application's client secret. Whoever opens the page can read the secret, and ask for tokens in the application's name.", r.sender(), r.site),
			Solution:    "Register the application as a public client, which has no secret, and use the authorization code flow with PKCE. Revoke the secret.",
		})
	}
}

// password reports a password in a field. to is the address that it was sent
// to.
func (d *LeaksDetector) password(r *sent, p *place, field, to string) {
	if !r.first("password") {
		return
	}
	if to = words(to); signsIn.MatchString(to) {
		return
	}
	f := Finding{Name: "Password Sent to Another Site", Risk: Medium, Confidence: ConfLow, Param: field}
	f.Description = fmt.Sprintf("%s sent a field named %q to %s, in the %s of a request that doesn't look like one for signing in.", r.sender(), field, r.site, p.name)
	if hasUsers.MatchString(to) {
		f.Risk = Low
		f.Description += " But it can be one to a service that keeps the users of the page's site."
	} else {
		f.Description += " Scripts for analytics, error reports and session recording can collect what is entered in a form, and so do scripts that steal it." + intended
	}
	f.Solution = "Find the script that sends it. Leave password fields out of what is collected, and have the passwords concerned changed."
	d.report(r, p, "", "", f)
}

// passwordFields calls found with the places of the names in a text that can be
// those of a field for a password or a client's secret, and of their values.
// sure is false if only the value next to it says that it is a name. low is the
// text in lower case.
func (d decoded) passwordFields(low string, found func(name, value span, sure bool)) {
	next := [len(fieldWords)]int{-1, -1, -1} // where each word is found next
	for at, n := 0, 0; n < maxFields; n++ {
		first := len(low)
		for i, w := range fieldWords {
			if next[i] < at {
				next[i] = len(low)
				if j := strings.Index(low[at:], w); j >= 0 {
					next[i] = at + j
				}
			}
			first = min(first, next[i])
		}
		if first == len(low) {
			return
		}
		name := span{first, first + len(fieldName.FindString(d.text[first:]))}
		for name.from > max(at, first-40) && (isAlnum(rune(low[name.from-1])) || strings.IndexByte("_.-", low[name.from-1]) >= 0) {
			name.from--
		}
		at = name.to
		before := low[name.from:first]
		if low[first:name.to] == "pass" && before != "" && isAlnum(rune(before[len(before)-1])) && !(d.text[first] == 'P' && 'a' <= d.text[first-1]) {
			continue // bypass, but userPass
		}
		if value, sure, ok := d.valueOf(name); ok && !(sure && asksFor.MatchString(before)) {
			found(name, value, sure)
		}
	}
}

// valueOf returns the place of the value of a field.
func (d decoded) valueOf(name span) (value span, sure, ok bool) {
	rest := d.text[name.to:]
	quoted := func(from int, m []int) span { // after a match that ends with a quote
		from += m[1]
		return span{from, d.endOfString(from, min(len(d.text), from+maxPassword), m[3]-m[2])}
	}
	if m := inForm.FindStringIndex(rest); m != nil {
		// A quote that isn't escaped more often than the "=" is around the
		// value, and not a part of it
		if from := name.to + m[1]; !strings.HasPrefix(d.text[from:], `"`) || d.depth(from) > d.depth(from-1) {
			return span{from, d.endOfParam(from)}, true, true
		}
	}
	if m := inJSON.FindStringSubmatchIndex(rest); m != nil {
		return quoted(name.to, m), true, true
	}
	if m := inPart.FindStringIndex(rest); m != nil {
		from := name.to + m[1]
		line, _, _ := strings.Cut(d.text[from:min(len(d.text), from+maxPassword)], "\n")
		return span{from, from + len(strings.TrimSuffix(line, "\r"))}, true, true
	}
	if !namesField.MatchString(d.text[max(0, name.from-60):name.from]) {
		return span{}, false, false
	}
	if m := valueAfter.FindStringSubmatchIndex(rest); m != nil {
		return quoted(name.to, m), false, true
	}
	begin := max(0, name.from-300)
	for _, m := range slices.Backward(valueBefore.FindAllStringSubmatchIndex(d.text[begin:name.from], -1)) {
		if value = quoted(begin, m); value.to < name.from && !strings.ContainsAny(d.text[value.to:name.from], "{}<>") {
			return value, false, true
		}
	}
	return span{}, false, false
}

// endOfParam returns where the value of a parameter ends that begins at from:
// before an "&" that isn't escaped more often than the "=" is, or before a
// space or a double quote that isn't escaped at all.
func (d decoded) endOfParam(from int) int {
	depth := d.depth(from - 1)
	end := min(len(d.text), from+maxPassword)
	for i := from; i < end; i++ {
		switch d.text[i] {
		case '&':
			if d.depth(i) <= depth {
				return i
			}
		case ' ', '\t', '\r', '\n', '"', '<', '>':
			if d.depth(i) == 1 {
				return i - len(d.text[from:i]) + len(strings.TrimRight(d.text[from:i], `\`))
			}
		}
	}
	return end
}

// next returns where a character stands next that isn't escaped, or the length
// of the text.
func (d decoded) next(c string, from int) int {
	return d.until(c, from, func(i int) bool { return d.at == nil || d.original[d.at[i]] == c[0] })
}

// isPassword reports whether a value can be a password, and not something that
// a page says about one. If it isn't sure that it is the value of a field for
// one, words don't count.
func isPassword(s string, sure bool) bool {
	s = strings.TrimSpace(strings.ReplaceAll(s, "+", " "))
	if s == "" || notPassword.MatchString(s) || strings.Trim(s, string([]rune(s)[:1])) == "" || !sure && plainWord.MatchString(s) {
		return false
	}
	// Labels and messages are in all languages. With an accent or in another
	// alphabet, words are more often one of those.
	return !strings.ContainsFunc(s, func(c rune) bool { return c > unicode.MaxASCII && unicode.IsLetter(c) }) || !inLetters.MatchString(s)
}

// inWords reports whether a value is a sentence, or a name of a few words: at
// least half of it are words, and not a single one.
func inWords(s string) bool {
	noLetter := func(c rune) bool { return !unicode.IsLetter(c) && !unicode.IsMark(c) }
	parts := strings.FieldsFunc(s, func(c rune) bool { return c == ' ' || c == '+' })
	n := 0
	for _, p := range parts {
		if !strings.ContainsFunc(strings.TrimRight(p, ".,:;!?"), noLetter) {
			n++
		}
	}
	return len(parts) > 1 && 2*n >= len(parts)
}

var (
	// signsIn matches the words of addresses that passwords are sent to on
	// purpose, and hasUsers those that can be of such a one. Others have
	// sessions and tokens, too, but with more after that than a verb.
	signsIn  = regexp.MustCompile(` (?:o?auth[0-9nz]?|authenticat\w*|authori[sz]\w*|log ?in|logon|sign ?(?:in|up|on)|sso|saml2?|pass(?:words?|wd|codes?)|passwordless|identity\w*|idp|regist(?:er|rations?)|credentials?|cognito) | (?:sessions?|tokens?)(?: (?:new|create|obtain|pair))? *$`)
	hasUsers = regexp.MustCompile(` (?:users?|accounts?|customers?|members?|profiles?|sessions?|graphql) `)
)

// words returns the words of an address in lower case, with a space around
// each: also those that only a capital letter tells apart.
func words(s string) string {
	b := []byte{' '}
	for i := range len(s) {
		c := s[i]
		switch {
		case !isAlnum(rune(c)):
			c = ' '
		case 'A' <= c && c <= 'Z':
			if i > 0 && 'a' <= s[i-1] && s[i-1] <= 'z' {
				b = append(b, ' ')
			}
			c |= 0x20
		}
		b = append(b, c)
	}
	return string(append(b, ' '))
}
