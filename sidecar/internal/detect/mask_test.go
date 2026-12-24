package detect

import (
	"fmt"
	"math/rand"
	"net/http"
	"net/url"
	"reflect"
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
	var none *Mask
	for in, want := range map[string]string{
		"script https://a.test/x.js?v=3&sid=Zq8Rk2 and more":           "script https://a.test/x.js?v=3&sid=[redacted] and more",
		`<a href="/x?token=abc&amp;page=2">`:                           `<a href="/x?token=[redacted]&amp;page=2">`,
		`<a href="/x?page=2&amp;api_key=a%26b">`:                       `<a href="/x?page=2&amp;api_key=[redacted]">`,
		"https%3A%2F%2Fb.test%2Fcb%3Faccess_token%3DZq8%26x%3D1":       "https%3A%2F%2Fb.test%2Fcb%3Faccess_token%3D[redacted]%26x%3D1",
		"next=https://b.test/cb?password=Winter2026-now":               "next=https://b.test/cb?password=[redacted]",
		"/a?next=/b?c=1&d=/e?PASSWORD=x?y#z":                           "/a?next=/b?c=1&d=/e?PASSWORD=[redacted]",
		"https://a.test/cb#access_token=abc&token_type=bearer":         "https://a.test/cb#access_token=[redacted]&token_type=bearer",
		"/shop;jsessionid=0F1A/cart;PHPSESSID=7?item=5":                "/shop;jsessionid=[redacted]/cart;PHPSESSID=[redacted]?item=5",
		"https:\\/\\/a.test\\/x?sig=a\\/b&n=1":                         "https:\\/\\/a.test\\/x?sig=[redacted]&n=1",
		"/cb?code=4/0AX&state=1 /list?code=DE /cb?code=&iss=x":         "/cb?code=[redacted]&state=1 /list?code=DE /cb?code=&iss=x",
		"/go?u=%2Fcb%3Fcode%3D4%252F0AX%26state%3D1":                   "/go?u=%2Fcb%3Fcode%3D[redacted]%26state%3D1",
		"/api?token={var}&id={var} /api?token={var}x":                  "/api?token={var}&id={var} /api?token=[redacted]",
		"clone https://ci:t0k@git.test/x ssh://git@git.test/x a:b@c.d": "clone https://[redacted]@git.test/x ssh://git@git.test/x a:b@c.d",
		"access_token=eyJh******Xy (120 chars)":                        "access_token=eyJh******Xy (120 chars)",
		"/x?token=abcd… /y?page_token=1&mytoken=2&token=":              "/x?token=[redacted]… /y?page_token=1&mytoken=2&token=",
		"a = b == c & d; token = 5":                                    "a = b == c & d; token = 5",
		// URLs in URLs, and what has no value of its own to be known by.
		"https://a.test/?next=https://ci:t0k@b.test/x":             "https://a.test/?next=https://[redacted]@b.test/x",
		"https://a.test/?next=https%3A%2F%2Fci%3At0k%40b.test%2Fx": "https://a.test/?next=https%3A%2F%2F[redacted]%40b.test%2Fx",
		"/?next=https%3A%2F%2Fci%3At0k%252Fen%40b.test%2F&page=2":  "/?next=https%3A%2F%2F[redacted]%40b.test%2F&page=2",
		"https://ghp_0123456789abcdef@git.test/x":                  "https://[redacted]@git.test/x",
		"https://a.test:8443/@user/x?y=a@b https://[::1]:80/@x":    "https://a.test:8443/@user/x?y=a@b https://[::1]:80/@x",
		"/x?token[]=abc&user[password]=x&user%5Bpassword%5D=y":     "/x?token[]=[redacted]&user[password]=[redacted]&user%5Bpassword%5D=[redacted]",
		"/x?Authorization=Basic%20abc&user[name]=z&new_password=1": "/x?Authorization=[redacted]&user[name]=z&new_password=[redacted]",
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
// page it is from in memory.
func TestFindingsDoNotKeepThePage(t *testing.T) {
	page := func() (weak.Pointer[byte], Finding) {
		m := &Message{URL: &url.URL{Scheme: "https", Host: "a.example", Path: "/"}, Status: 200, MIME: "text/html",
			RespHeader: http.Header{"Content-Type": {"text/html"}}, RespBody: []byte("version 1.2.3" + strings.Repeat("x", 1<<20))}
		f := Base("d", m, "k")
		text := m.Text()
		f.Evidence = text[8:13]
		f.Data = map[string]any{"version": text[8:13], "list": []string{text[:3]}}
		f.Scrub(m.Mask())
		return weak.Make(unsafe.StringData(text)), f
	}
	p, f := page()
	for range 10 {
		runtime.GC()
	}
	if p.Value() != nil {
		t.Error("the page is still in memory")
	}
	if f.Evidence != "1.2.3" || f.Data["version"] != "1.2.3" {
		t.Errorf("%+v", f)
	}
}
