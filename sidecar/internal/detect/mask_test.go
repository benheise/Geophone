package detect

import (
	"fmt"
	"math/rand"
	"net/http"
	"net/url"
	"reflect"
	"regexp/syntax"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"
	"weak"
)

// A secret is found in whatever way a page, a script or a URL writes it, and
// what stands around it stays.
func TestMaskSeesThroughEscapes(t *testing.T) {
	const secret = `https://hooks.test/s/T0/b+/Xy&k="v"=`
	each := func(from string, to func(c byte) string) string {
		var b strings.Builder
		for i := range len(from) {
			if c := from[i]; strings.IndexByte(`:/+&"=`, c) >= 0 {
				b.WriteString(to(c))
			} else {
				b.WriteByte(c)
			}
		}
		return b.String()
	}
	once := url.QueryEscape(secret)
	k := newMask([]string{secret, "s3cr3t%2Bin%2FaURL%3D"})
	for name, form := range map[string]string{
		"as it is":              secret,
		"in a query":            once,
		"in lower case":         each(secret, func(c byte) string { return fmt.Sprintf("%%%02x", c) }),
		"only the slashes":      strings.ReplaceAll(secret, "/", "%2f"),
		"twice":                 url.QueryEscape(once),
		"three times":           url.QueryEscape(url.QueryEscape(once)),
		"JSON by PHP":           strings.ReplaceAll(secret, "/", `\/`),
		"JSON by Go or .NET":    each(secret, func(c byte) string { return fmt.Sprintf(`\u%04x`, c) }),
		"JSON in capitals":      each(secret, func(c byte) string { return fmt.Sprintf(`\u%04X`, c) }),
		"a script's escapes":    each(secret, func(c byte) string { return fmt.Sprintf(`\x%02x`, c) }),
		"and its newer ones":    each(secret, func(c byte) string { return fmt.Sprintf(`\u{%x}`, c) }),
		"with leading zeros":    each(secret, func(c byte) string { return fmt.Sprintf(`\u{%06X}`, c) }),
		"escape() of old":       each(secret, func(c byte) string { return fmt.Sprintf(`%%u%04X`, c) }),
		"JSON within JSON":      each(secret, func(c byte) string { return fmt.Sprintf(`\\u%04x`, c) }),
		"and within that":       strings.ReplaceAll(each(secret, func(c byte) string { return fmt.Sprintf(`\\\\x%02x`, c) }), "/", `\\\\/`),
		"an attribute":          strings.NewReplacer("&", "&amp;", `"`, "&quot;").Replace(secret),
		"entities by number":    each(secret, func(c byte) string { return fmt.Sprintf("&#%d;", c) }),
		"entities in base 16":   each(secret, func(c byte) string { return fmt.Sprintf("&#x%X;", c) }),
		"a URL in an attribute": strings.ReplaceAll(url.QueryEscape(once), "%", "&#37;"),
		"a decoded query":       strings.ReplaceAll(secret, "+", " "),
		"an encoded secret":     "s3cr3t%2Bin%2FaURL%3D",
		"that one decoded":      "s3cr3t+in/aURL=",
		"decoded, with a space": "s3cr3t in/aURL=",
		"mixed":                 `https:\/\/hooks.test%2fs/T0\u002fb%252b/Xy&amp;k=&quot;v%22&#61;`,
	} {
		if got := k.clean("<1% \\a & "+form+"&copy;50%", 1000, false); got != "<1% \\a & [redacted]&copy;50%" {
			t.Errorf("%s: %q left %q", name, form, got)
		}
		// Cut anywhere, but with six characters or more. What is left of an
		// escape goes too.
		for n := range len(form) {
			if len(decode(form[:n]).text) < minSecret+len(`\u{00003A`) {
				continue // six characters and half an escape, at most
			}
			if got := k.clean("a "+form[:n]+"… b", 1000, false); got != "a [redacted]… b" {
				t.Errorf("%s, cut: %q left %q", name, form[:n], got)
			}
		}
	}
}

// A backslash of the secret can be written as an escape, too, or twice.
func TestMaskBackslashes(t *testing.T) {
	const secret = `Zq7wR4\=tYp9\\sLk2mX`
	both := func(backslash, equals string) string {
		return strings.NewReplacer(`\`, backslash, "=", equals).Replace(secret)
	}
	for _, from := range []string{secret, url.QueryEscape(secret)} {
		k := newMask([]string{from})
		for name, form := range map[string]string{
			"as it is":            secret,
			"in a query":          both("%5C", "%3D"),
			"twice":               both("%255c", "%253d"),
			"JSON":                both(`\\`, "="),
			"JSON by .NET":        both(`\\`, `\u003D`),
			"Django's escapejs":   both(`\u005C`, `\u003D`),
			"OWASP's encoder":     both(`\x5C`, `\x3D`),
			"JSON within JSON":    both(`\\\\`, `\\u003d`),
			"that in a query":     both("%5Cu005C", "%5Cu003D"),
			"an attribute":        both("&#92;", "&#61;"),
			"a mix":               `Zq7wR4%5Cu003DtYp9\x5c\\sLk2mX`,
			"someone left it out": strings.ReplaceAll(secret, `\`, ""),
		} {
			if got := k.clean(`a "`+form+`" b`, 1000, false); got != `a "[redacted]" b` {
				t.Errorf("%s: %q left %q", name, form, got)
			}
			// What stands around it stays, a backslash too.
			if got := k.clean(`\n\\`+form+`\n\" b`, 1000, false); got != `\n\\[redacted]\n\" b` {
				t.Errorf("%s: %q left %q", name, form, got)
			}
			for n := 24; n < len(form); n++ {
				if got := k.clean("a "+form[:n]+"… b", 1000, false); got != "a [redacted]… b" {
					t.Errorf("%s, cut: %q left %q", name, form[:n], got)
				}
			}
		}
	}
}

// The place of a secret does not matter, nor how many there are: compared
// with a search that tries everything.
func TestMaskFindsAll(t *testing.T) {
	r := rand.New(rand.NewSource(5))
	word := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = "ab"[r.Intn(2)]
		}
		return string(b)
	}
	for range 20000 {
		var secrets []string
		for range 1 + r.Intn(6) {
			s := word(minSecret - 1 + r.Intn(8))
			if len(secrets) > 0 && r.Intn(3) == 0 {
				s = secrets[0] + s[:r.Intn(3)] // one begins with another
			}
			secrets = append(secrets, s)
		}
		var b strings.Builder
		for range r.Intn(8) {
			switch s := secrets[r.Intn(len(secrets))]; r.Intn(4) {
			case 0:
				b.WriteString(s)
			case 1:
				b.WriteString(s[:r.Intn(len(s)+1)] + cutMark)
			case 2:
				b.WriteString(word(r.Intn(4)))
			case 3:
				b.WriteString(cutMark)
			}
		}
		text, cut := b.String(), r.Intn(4) == 0

		hide := make([]bool, len(text))
		for _, s := range secrets {
			for i := range text {
				for n := minSecret; n <= len(s) && strings.HasPrefix(text[i:], s[:n]); n++ {
					if n == len(s) || strings.HasPrefix(text[i+n:], cutMark) || cut && i+n == len(text) {
						for j := range n {
							hide[i+j] = true
						}
					}
				}
			}
		}
		got := make([]bool, len(text))
		newMask(secrets).find(text, cut, func(p span) {
			for i := p.from; i < p.to; i++ {
				got[i] = true
			}
		})
		if fmt.Sprint(got) != fmt.Sprint(hide) {
			t.Fatalf("secrets %q in %q, cut %v:\n got %v\nwant %v", secrets, text, cut, got, hide)
		}
	}
}

func TestMaskByName(t *testing.T) {
	// Go has a faster way for expressions of up to 500 instructions
	re, err := syntax.Parse(credentialRe.String(), syntax.Perl)
	if err != nil {
		t.Fatal(err)
	}
	if prog, err := syntax.Compile(re.Simplify()); err != nil || len(prog.Inst) > 500 {
		t.Errorf("the expression has %d instructions, %v", len(prog.Inst), err)
	}
	var none *Mask
	for in, want := range map[string]string{
		"script https://a.test/x.js?v=3&sid=Zq8Rk2 and more":                   "script https://a.test/x.js?v=3&sid=[redacted] and more",
		`<a href="/x?token=abc&amp;page=2">`:                                   `<a href="/x?token=[redacted]&amp;page=2">`,
		`<a href="/x?page=2&amp;api_key=a%26b">`:                               `<a href="/x?page=2&amp;api_key=[redacted]">`,
		"https%3A%2F%2Fb.test%2Fcb%3Faccess_token%3DZq8%26x%3D1":               "https%3A%2F%2Fb.test%2Fcb%3Faccess_token%3D[redacted]%26x%3D1",
		"next=https://b.test/cb?password=Winter2026-now":                       "next=https://b.test/cb?password=[redacted]",
		"/a?next=/b?c=1&d=/e?PASSWORD=x?y#z":                                   "/a?next=/b?c=1&d=/e?PASSWORD=[redacted]",
		"https://a.test/cb#access_token=abc&token_type=bearer":                 "https://a.test/cb#access_token=[redacted]&token_type=bearer",
		"/shop;jsessionid=0F1A/cart;PHPSESSID=7?item=5":                        "/shop;jsessionid=[redacted]/cart;PHPSESSID=[redacted]?item=5",
		"https:\\/\\/a.test\\/x?sig=a\\/b&n=1":                                 "https:\\/\\/a.test\\/x?sig=[redacted]&n=1",
		"/cb?code=4/0AX&state=1 /list?code=DE /cb?code=&iss=x":                 "/cb?code=[redacted]&state=1 /list?code=DE /cb?code=&iss=x",
		"/go?u=%2Fcb%3Fcode%3D4%252F0AX%26state%3D1":                           "/go?u=%2Fcb%3Fcode%3D[redacted]%26state%3D1",
		"/api?token={var}&id={var} /api?token={var}x":                          "/api?token={var}&id={var} /api?token=[redacted]",
		"clone https://ci:t0k@git.test/x ssh://git@git.test/x a:b@c.d":         "clone https://[redacted]@git.test/x ssh://git@git.test/x a:b@c.d",
		"access_token=eyJh******Xy (120 chars)":                                "access_token=eyJh******Xy (120 chars)",
		"/x?token=abcd… /y?page_token=1&mytoken=2&token=":                      "/x?token=[redacted]… /y?page_token=1&mytoken=2&token=",
		"a = b == c & d; token = 5":                                            "a = b == c & d; token = 5",
		"/x?order_token=a&checkoutToken=b&cart[basket-token]=c&border_token=d": "/x?order_token=[redacted]&checkoutToken=[redacted]&cart[basket-token]=[redacted]&border_token=d",
		// URLs in URLs, and what has no value of its own to be known by.
		"https://a.test/?next=https://ci:t0k@b.test/x":             "https://a.test/?next=https://[redacted]@b.test/x",
		"https://a.test/?next=https%3A%2F%2Fci%3At0k%40b.test%2Fx": "https://a.test/?next=https%3A%2F%2F[redacted]%40b.test%2Fx",
		"/?next=https%3A%2F%2Fci%3At0k%252Fen%40b.test%2F&page=2":  "/?next=https%3A%2F%2F[redacted]%40b.test%2F&page=2",
		"https://ghp_0123456789abcdef@git.test/x":                  "https://[redacted]@git.test/x",
		"https://a.test:8443/@user/x?y=a@b https://[::1]:80/@x":    "https://a.test:8443/@user/x?y=a@b https://[::1]:80/@x",
		"/x?u=//ci:t0k@b.test/x&v=%2F%2Fci%3At0k%40b.test%2F":      "/x?u=//[redacted]@b.test/x&v=%2F%2F[redacted]%40b.test%2F",
		"//ci:t0k@b.test/x //b.test/@user //git@b.test/":           "//[redacted]@b.test/x //b.test/@user //git@b.test/",
		"https://cdn.test/npm//some-long-package@1.2.3/x.js":       "https://cdn.test/npm//some-long-package@1.2.3/x.js",
		"https://some-long-intranet-host/@user":                    "https://some-long-intranet-host/@user",
		"https://ci:to/ken@b.test/x":                               "https://[redacted]@b.test/x",
		// A "/" that is escaped once more than those of the URL is part of
		// the password.
		"/?next=https%3A%2F%2FghpA1b2C3%252FD4e5F6g7%40b.test%2F&p=2": "/?next=https%3A%2F%2F[redacted]%40b.test%2F&p=2",
		"/?next=https%3A%2F%2Fci%3A123%252Fabc%40b.test%2F&page=2":    "/?next=https%3A%2F%2F[redacted]%40b.test%2F&page=2",
		"/?next=https%3A%2F%2Fci%3A1%253F2%2523%40b.test%2F&page=2":   "/?next=https%3A%2F%2F[redacted]%40b.test%2F&page=2",
		"https:\\/\\/ci:123%2Fabc@b.test\\/x https:\\/\\/b.test\\/@u": "https:\\/\\/[redacted]@b.test\\/x https:\\/\\/b.test\\/@u",
		"https%3a%2F%2fb.test%2F%40a-long-user-name%2f":               "https%3a%2F%2fb.test%2F%40a-long-user-name%2f",
		"https%3a%2F%2fb.test/%40a-long-user-name":                    "https%3a%2F%2fb.test/%40a-long-user-name",
		// So are a space and a quote.
		"/?next=https%3A%2F%2Fci%3Aa%2520b%2522c%40b.test%2F c":         "/?next=https%3A%2F%2F[redacted]%40b.test%2F c",
		`"/?next=%2Flogin%3Fpassword%3Da%2520b%2527c%26d%3De" "?sig=1"`: `"/?next=%2Flogin%3Fpassword%3D[redacted]%26d%3De" "?sig=[redacted]"`,
		`{\"u\":\"/x?token=a\",\"v\":\"b\"}`:                            `{\"u\":\"/x?token=[redacted]",\"v\":\"b\"}`,
		"{&quot;u&quot;:&quot;/x?token=a&quot;,&quot;v&quot;:1}":        "{&quot;u&quot;:&quot;/x?token=[redacted]&quot;,&quot;v&quot;:1}",
		// Cut before the "@": what can't be a host is a credential.
		"u=https://ci:t0k… https://b.test:84… https://[::1…":                 "u=https://[redacted]… https://b.test:84… https://[::1…",
		"u=https://ci:1234567… https%3A%2F%2Fci%3At0k… //x:":                 "u=https://[redacted]… https%3A%2F%2F[redacted]… //x:",
		"https://ghp_0123456789abcdef… https://www.b.test…":                  "https://[redacted]… https://www.b.test…",
		"https://ci:t0k@en… https://git@git.te… https://b.test:x/ci:t0k@en…": "https://[redacted]… https://git@git.te… https://[redacted]@en…",
		"https://a.b." + strings.Repeat("c", 64) + "…":                       "https://[redacted]…",
		"/x?token[]=abc&user[password]=x&user%5Bpassword%5D=y":               "/x?token[]=[redacted]&user[password]=[redacted]&user%5Bpassword%5D=[redacted]",
		"/x?Authorization=Basic%20abc&user[name]=z&new_password=1":           "/x?Authorization=[redacted]&user[name]=z&new_password=[redacted]",
		// Fields in JSON, also in an address, and in JSON that is a string.
		`{"a":"b","access_token":"c:\"d\\","sid" : "","n":1}`:                 `{"a":"b","access_token":"[redacted]","sid" : "","n":1}`,
		`{'token': ['a', 1], "page_token": "2", "sid":3, "otp": ""}`:          `{'token': ['[redacted]', 1], "page_token": "2", "sid":3, "otp": ""}`,
		`/x?d={"password":+"a"}&e=%7B%22user%5Bpwd%5D%22%3A%22b%5C%22c%22%7D`: `/x?d={"password":+"[redacted]"}&e=%7B%22user%5Bpwd%5D%22%3A%22[redacted]%22%7D`,
		`{"a":"{\"api_key\":\"b\\\"c\",\"d\":\"{\\\"jwt\\\":\\\"e\\\"}\"}"}`:  `{"a":"{\"api_key\":\"[redacted]\",\"d\":\"{\\\"jwt\\\":\\\"[redacted]\\\"}\"}"}`,
		`{"token":"a%22b\u0022c%0Ad","e":1}`:                                  `{"token":"[redacted]","e":1}`,
		"/x?d=%7B%22jwt%22%3A%22a%2522b%255C%2522c%22%2C%22e%22%3A1%7D&f=%22": "/x?d=%7B%22jwt%22%3A%22[redacted]%22%2C%22e%22%3A1%7D&f=%22",
		`"{\"token\":\"a" "b" <a href="/x?d=%22token%22:%22c">"d"`:            `"{\"token\":\"[redacted]" "b" <a href="/x?d=%22token%22:%22[redacted]">"d"`,
		"{&quot;secret&quot;:&quot;a&amp;b&quot;,&quot;c&quot;:1}":            "{&quot;secret&quot;:&quot;[redacted]&quot;,&quot;c&quot;:1}",
		// All of a list, and nothing after it
		`{"token":["a","b" , "c\"]"],"d":["e","f"]}`:                    `{"token":["[redacted]","[redacted]" , "[redacted]"],"d":["e","f"]}`,
		`{"a":"{\"jwt\":[\"b\",\"c\"],\"d\":\"e\"}","jwt":"f","g":"h"}`: `{"a":"{\"jwt\":[\"[redacted]\",\"[redacted]\"],\"d\":\"e\"}","jwt":"[redacted]","g":"h"}`,
		// An "&" that is escaped once more than those between the parameters
		// is part of the value.
		"/?u=%2Fr%3Fpassword%3Da%253Bb%26d%3De%3Bjsessionid%3D1%3Bg&f=g":      "/?u=%2Fr%3Fpassword%3D[redacted]%26d%3De%3Bjsessionid%3D[redacted]%3Bg&f=g",
		"/?u=%2Fr%3Fpassword%3Da%2526b%2526c%26d%3De&f=g":                     "/?u=%2Fr%3Fpassword%3D[redacted]%26d%3De&f=g",
		"/r?password=a%26b&c=d /r;jsessionid=a/c?token=%26":                   "/r?password=[redacted]&c=d /r;jsessionid=[redacted]/c?token=[redacted]",
		"\"token\":\"a… \"b\":\"c\" \"token\":\"d\n\"e\":\"f\" \"token\":\"g": "\"token\":\"[redacted]… \"b\":\"c\" \"token\":\"[redacted]\n\"e\":\"f\" \"token\":\"[redacted]",
	} {
		if got := none.clean(in, 1000, false); got != want {
			t.Errorf("%s\n got %s\nwant %s", in, got, want)
		}
		if again := none.clean(want, 1000, false); again != want {
			t.Errorf("%s becomes %s when it is cleaned twice", want, again)
		}
	}
}

// Whatever is cut off, no part of a secret stays, and the reader is told.
func TestMaskAtTheLimit(t *testing.T) {
	secret := strings.ToUpper(randAlnum(t, 40))
	k := newMask([]string{secret[:20] + "-" + secret[20:]})
	for before := range 120 {
		for _, after := range []string{"", " and more", strings.Repeat(" x", 200)} {
			for _, dash := range []string{"-", "%2D", "%252d", "&#x2d;"} {
				text := strings.Repeat("é", before) + secret[:20] + dash + secret[20:] + after
				got := k.clean(text, 100, false)
				if strings.ContainsFunc(got, func(r rune) bool { return '0' <= r && r <= '9' || 'A' <= r && r <= 'Z' || r == '\uFFFD' }) {
					t.Fatalf("%d before, %d after: %q", before, len(after), got)
				}
				whole := strings.Repeat("é", before) + redacted + after
				if want := Truncate(whole, 100); got != want && !(strings.HasSuffix(got, cutMark) && strings.HasPrefix(whole, strings.TrimSuffix(got, cutMark))) {
					t.Fatalf("%d before, %d after: %q, want %q", before, len(after), got, want)
				}
			}
		}
	}
}

// Secrets can be found after others were already taken out.
func TestMaskGrows(t *testing.T) {
	m := &Message{}
	for _, s := range []string{"first-secret", "second-secret"} {
		if !m.Hide(s) || m.Hide(s) {
			t.Errorf("%s: Hide does not say what is new", s)
		}
		if got := m.Mask().clean("a "+s, 100, false); got != "a [redacted]" {
			t.Error(got)
		}
	}
	if m.Hide("short") {
		t.Error("a secret of five characters")
	}
}

// Secrets can begin with one another, in long chains and with branches. Of
// those that one begins with, within finds the longest that fits.
func TestMaskWithin(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	var secrets []string
	for range 60 {
		s := "secret"
		for range r.Intn(200) {
			if s += string("aaaaaaab"[r.Intn(8)]); r.Intn(3) > 0 {
				secrets = append(secrets, s)
			}
		}
	}
	k := newMask(secrets)
	deepest := 0
	for j, secret := range k.secrets {
		deepest = max(deepest, k.depth[j])
		for range 20 {
			n, want := r.Intn(len(secret)+2), 0
			for i, s := range k.secrets {
				if len(s) <= n && len(s) > len(k.secrets[want]) && strings.HasPrefix(secret, s) {
					want = i
				}
			}
			if got := k.within(j, n); got != want {
				t.Fatalf("at most %d bytes of %s: %q, not %q", n, secret, k.secrets[got], k.secrets[want])
			}
		}
	}
	if deepest < 50 {
		t.Errorf("no secret begins with more than %d others", deepest)
	}
}

// A response chooses its text and its secrets. The time to keep them apart
// must not grow with one times the other: 220 KiB took half a minute.
func TestMaskHostileTexts(t *testing.T) {
	long := "-----BEGIN PRIVATE KEY-----" + strings.Repeat("MIIEvQIBADANBgkqhkiG9w0B", 20<<10) + "-----END PRIVATE KEY-----"
	var many []string
	for i := range 20000 {
		many = append(many, fmt.Sprintf("%020d%%2B", i))
	}
	same := strings.Repeat("A", 40<<10)
	var nested []string
	for n := minSecret; n < 4000; n++ {
		nested = append(nested, same[:n])
	}
	texts := map[string]string{
		"cut marks":        strings.Repeat(cutMark, 300<<10),
		"one letter":       strings.Repeat("A", 1<<20),
		"zeros":            strings.Repeat("0", 1<<20),
		"parameters":       "/?" + strings.Repeat("a&", 300<<10),
		"codes":            "/?" + strings.Repeat("code=1&", 100<<10) + "state=1",
		"nested URLs":      strings.Repeat("?a=", 300<<10),
		"percent":          strings.Repeat("%25", 300<<10),
		"half an escape":   strings.Repeat("%2", 300<<10),
		"semicolons":       strings.Repeat("&;", 300<<10),
		"fields in JSON":   strings.Repeat(`"token":"`, 100<<10),
		"with more quotes": strings.Repeat(`\"token\":\\\"`, 100<<10),
		"the key, cut":     strings.Repeat(long[:90]+cutMark, 3000),
		"the key, encoded": url.QueryEscape(long),
	}
	start := time.Now()
	for _, secrets := range [][]string{{long, same}, many, nested} {
		k := newMask(secrets)
		for name, text := range texts {
			from := time.Now()
			f := Finding{URL: "https://a.test/" + text, Evidence: text, Description: text, OtherInfo: text, Data: map[string]any{"a": text}}
			f.Scrub(k)
			if d := time.Since(from); d > 2*time.Second {
				t.Errorf("%s with %d secrets: %s", name, len(secrets), d.Round(time.Millisecond))
			}
		}
	}
	t.Logf("%d findings in %s", 3*len(texts), time.Since(start).Round(time.Millisecond))
}

// Texts in which names of parameters are looked for can be much longer than
// what is shown of them.
func TestByNameInLongTexts(t *testing.T) {
	start := time.Now()
	for _, part := range []string{"?", "?a", "#a=", ";/"} {
		byName(strings.Repeat(part, fewer(4<<20)/len(part)), func(span) {})
	}
	if took := time.Since(start); took > 30*time.Second { // minutes, if each "?" is followed to the end
		t.Errorf("four texts took %s", took)
	}
}

// One message can have many findings, each with the message's URL. To take
// the secrets out of it once is enough: a thousand findings took 23 seconds.
func TestMaskManyFindings(t *testing.T) {
	m := &Message{URL: &url.URL{Scheme: "https", Host: "a.example", Path: "/" + strings.Repeat("a", 3900)}}
	for n := minSecret; n < 1400; n++ {
		m.Hide(strings.Repeat("a", n))
	}
	m.Mask()
	scrub := func(findings int) time.Duration {
		start := time.Now()
		for i := range findings {
			f := Base("d", m, fmt.Sprint(i))
			if f.Scrub(m.Mask()); f.URL != "https://a.example/[redacted]" {
				t.Fatalf("%.80s", f.URL)
			}
		}
		return time.Since(start)
	}
	if first, more := scrub(1), scrub(1000); more > 100*first {
		t.Errorf("the first finding took %s, a thousand more %s", first, more)
	}
}

// Shorten frees memory, and changes nothing that Scrub would keep.
func TestShortenedFindings(t *testing.T) {
	const secret = "s3cr3tvalue"
	for _, unit := range []string{"a", "é", "%2D", "a " + secret + " "} {
		text := strings.Repeat(unit, 100000/len(unit))
		long := Finding{Key: "k", URL: "https://a.example/", Param: text, Evidence: text, Description: text, OtherInfo: text, Data: map[string]any{"a": []string{text, "b"}, "n": 1}}
		short := long
		short.Shorten()
		if n := len(short.Param) + len(short.Evidence) + len(short.Description) + len(short.OtherInfo) + len(short.Data["a"].([]string)[0]); n > 30000 {
			t.Errorf("%q: %d bytes are left", unit, n)
		}
		k := newMask([]string{secret})
		long.Scrub(k)
		short.Scrub(k)
		if !reflect.DeepEqual(long, short) {
			t.Errorf("%q: the finding is another one", unit)
		}
	}
	a, b := Finding{Key: strings.Repeat("k", 1<<20) + "a"}, Finding{Key: strings.Repeat("k", 1<<20) + "b"}
	a.Shorten()
	b.Shorten()
	if len(a.Key) > maxKey || a.Key == b.Key {
		t.Errorf("keys of %d bytes, the same: %v", len(a.Key), a.Key == b.Key)
	}
}

// A finding that waits, for its lookup or to be raised, must not keep the
// page it is from in memory. Nor must what is remembered of a host.
func TestFindingsDoNotKeepThePage(t *testing.T) {
	const key = "k3j5h2g8f7d6s9a1"
	page := func() (weak.Pointer[byte], Finding, *Mask) {
		m := &Message{URL: &url.URL{Scheme: "https", Host: key + ".a.example", Path: "/"}, Status: 200, MIME: "text/html",
			RespHeader: http.Header{"Content-Type": {"text/html"}}, RespBody: []byte("version 1.2.3 " + key + strings.Repeat("x", 1<<20))}
		f := Base("d", m, "k")
		text := m.Text()
		f.Evidence = text[8:13]
		f.Data = map[string]any{"version": text[8:13], "list": []string{text[:3]}}
		m.Hide(text[14 : 14+len(key)])
		f.Scrub(m.Mask())
		return weak.Make(unsafe.StringData(text)), f, m.HostMask()
	}
	p, f, k := page()
	for range 10 {
		runtime.GC()
	}
	if p.Value() != nil {
		t.Error("the page is still in memory")
	}
	if f.Evidence != "1.2.3" || f.Data["version"] != "1.2.3" {
		t.Errorf("%+v", f)
	}
	f = Finding{Host: "https://" + key + ".a.example:443"}
	if f.Scrub(k); f.Host != "https://[redacted].a.example:443" {
		t.Errorf("host %q", f.Host)
	}
}
