package tephra

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// HTTPResponse is one HTTP response as a sensor saw it. Headers keep their order and repeats.
type HTTPResponse struct {
	URL     string      `json:"url"`
	Status  int         `json:"status"`
	Headers [][2]string `json:"headers"`
	Body    string      `json:"body"`
	// RequestCookies are the name=value pairs of the request's Cookie header, when the sensor saw the request.
	RequestCookies []string `json:"request_cookies,omitempty"`
}

// Extraction is part of the specification (docs/SPEC.md, "Extracting fields from HTTP"); the other engines do the
// same, so they extract the same fields. Comments, the title and the meta, script and link tags are found by the
// scanners below, which take time linear in the page: as patterns they would make the backtracking engines
// (.NET, Python) take quadratic time on a page of unclosed comments or tags. The patterns here only ever run on one
// tag's attributes or one value.
var (
	reAttr   = regexp.MustCompile(`([A-Za-z_:][-A-Za-z0-9_:.]*)(?:[\t\n\f\r ]*=[\t\n\f\r ]*(?:"([^"]*)"|'([^']*)'|([^\t\n\f\r "'=<>` + "`" + `]+)))?`)
	reEntity = regexp.MustCompile(`&(?:#[0-9]{1,7}|#[xX][0-9A-Fa-f]{1,6}|amp|lt|gt|quot|apos|nbsp);`)
	reSpace  = regexp.MustCompile(`[ \t\n\v\f\r]+`)
)

// MaxTags caps how many meta, script and link tags are read from one page.
const MaxTags = 128

// Trim removes ASCII white space (space, tab, LF, VT, FF, CR) from both ends. The engines trim only these, because
// Go, .NET and Python disagree about which other characters are white space.
func Trim(s string) string { return strings.Trim(s, " \t\n\v\f\r") }

// Lower lower-cases ASCII letters only; field names use it so every engine lower-cases them the same way.
func Lower(s string) string {
	for i := 0; i < len(s); i++ {
		if 'A' <= s[i] && s[i] <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if 'A' <= b[j] && b[j] <= 'Z' {
					b[j] += 32
				}
			}
			return string(b)
		}
	}
	return s
}

// MediaType returns the lower-cased media type of a Content-Type value.
func MediaType(ct string) string {
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	return Lower(Trim(ct))
}

func isJS(mime, url string) bool {
	switch mime {
	case "application/javascript", "text/javascript", "application/x-javascript", "application/ecmascript", "text/ecmascript":
		return true
	}
	path := url
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	return strings.HasSuffix(Lower(path), ".js") && (mime == "" || mime == "text/plain" || mime == "application/octet-stream")
}

// DecodeEntities decodes the character references the specification lists: &amp; &lt; &gt; &quot; &apos; &nbsp;
// and numeric references. Others are left as they are.
func DecodeEntities(s string) string {
	if !strings.Contains(s, "&") {
		return s
	}
	return reEntity.ReplaceAllStringFunc(s, func(e string) string {
		switch e {
		case "&amp;":
			return "&"
		case "&lt;":
			return "<"
		case "&gt;":
			return ">"
		case "&quot;":
			return `"`
		case "&apos;":
			return "'"
		case "&nbsp;":
			return " "
		}
		var n int64
		var err error
		if e[2] == 'x' || e[2] == 'X' {
			n, err = strconv.ParseInt(e[3:len(e)-1], 16, 32)
		} else {
			n, err = strconv.ParseInt(e[2:len(e)-1], 10, 32)
		}
		if err != nil || n <= 0 || n > 0x10FFFF || (n >= 0xD800 && n <= 0xDFFF) {
			return "�"
		}
		return string(rune(n))
	})
}

// attrs parses the attributes of a tag; the first occurrence of a name wins and names are lower-cased.
func attrs(s string) map[string]string {
	out := map[string]string{}
	for _, m := range reAttr.FindAllStringSubmatch(s, -1) {
		k := Lower(m[1])
		if _, seen := out[k]; seen {
			continue
		}
		out[k] = m[2] + m[3] + m[4]
	}
	return out
}

// hasAttr reports whether a tag's attribute text names the attribute (with or without a value).
func hasAttr(s, name string) bool {
	for _, m := range reAttr.FindAllStringSubmatch(s, -1) {
		if Lower(m[1]) == name {
			return true
		}
	}
	return false
}

// SingleLine makes the value of a single-line field: each CR and LF becomes a space, then the value is trimmed.
// Single-line values hold no line break (docs/SPEC.md, "Fields"), which is what lets `$` mean the same in every
// engine.
func SingleLine(s string) string {
	if strings.ContainsAny(s, "\r\n") {
		s = strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
	}
	return Trim(s)
}

func isSpace(c byte) bool { return c == '\t' || c == '\n' || c == '\f' || c == '\r' || c == ' ' }

// hasFold reports whether s has lit (lower-case ASCII) at i, ignoring the case of ASCII letters only.
func hasFold(s string, i int, lit string) bool {
	if i < 0 || len(s)-i < len(lit) {
		return false
	}
	for j := 0; j < len(lit); j++ {
		c := s[i+j]
		if 'A' <= c && c <= 'Z' {
			c += 32
		}
		if c != lit[j] {
			return false
		}
	}
	return true
}

// StripComments removes each "<!--" up to the next "-->" after it. An unclosed "<!--" stays, with what follows.
func StripComments(s string) string {
	i := strings.Index(s, "<!--")
	if i < 0 {
		return s
	}
	var b strings.Builder
	last := 0
	for {
		end := strings.Index(s[i+4:], "-->")
		if end < 0 {
			break
		}
		b.WriteString(s[last:i])
		last = i + 4 + end + 3
		j := strings.Index(s[last:], "<!--")
		if j < 0 {
			break
		}
		i = last + j
	}
	b.WriteString(s[last:])
	return b.String()
}

// FindTitle returns the text of the first title element: after "<title>" or "<title", white space and anything up
// to the next ">", the text up to the next "</title". Tag names match in either case, ASCII letters only.
func FindTitle(page string) (string, bool) {
	for i := 0; ; {
		j := strings.IndexByte(page[i:], '<')
		if j < 0 {
			return "", false
		}
		i += j
		if !hasFold(page, i, "<title") {
			i++
			continue
		}
		k := i + 6
		switch {
		case k >= len(page):
			return "", false
		case page[k] == '>':
			k++
		case isSpace(page[k]):
			g := strings.IndexByte(page[k:], '>')
			if g < 0 {
				return "", false // no later title can close its tag either
			}
			k += g + 1
		default:
			i++
			continue
		}
		for e := k; ; e++ {
			x := strings.IndexByte(page[e:], '<')
			if x < 0 {
				return "", false // nor can a later title find an end
			}
			e += x
			if hasFold(page, e, "</title") {
				return page[k:e], true
			}
		}
	}
}

var tagNames = [...]string{"meta", "script", "link"}

// ScanTags calls each for every meta, script and link tag of a page, in order, with the tag's lower-case name and
// its attribute text. A tag is "<", the name (either case, ASCII letters only), then ">" or "/>", or white space
// and attribute text up to the first ">" outside quotes; a quote (" or ') opens a string that ends at the next
// same quote. A tag whose string never closes, or that no ">" ends, is not a tag, and the scan goes on from the
// character after its "<". That is what the pattern
// (?i)<(meta|script|link)([\t\n\f\r ](?:[^>"']|"[^"]*"|'[^']*')*)?/?> matches, found in linear time: the scan
// remembers the quotes from which a tag cannot close, so no part of the page is read again for a tag that fails.
func ScanTags(page string, each func(name, attrs string)) {
	n := len(page)
	special := func(p int) int {
		if x := strings.IndexAny(page[p:], `>"'`); x >= 0 {
			return p + x
		}
		return n
	}
	var fail []bool       // fail[q]: attribute text that reaches the quote at q, outside a string, never closes
	var chain []int       // the quotes this tag opened strings at
	from, first := -1, -1 // first: the first of > " ' at or after from, n when there is none
	for i := 0; i < n; i++ {
		j := strings.IndexByte(page[i:], '<')
		if j < 0 {
			return
		}
		i += j
		name := ""
		for _, t := range tagNames {
			if hasFold(page, i+1, t) {
				name = t
				break
			}
		}
		if name == "" {
			continue
		}
		k := i + 1 + len(name)
		switch {
		case k >= n:
			return
		case page[k] == '>':
			each(name, "")
			i = k
			continue
		case page[k] == '/' && k+1 < n && page[k+1] == '>':
			each(name, "")
			i = k + 1
			continue
		case !isSpace(page[k]):
			continue
		}
		if from < 0 || k+1 > first {
			from, first = k+1, special(k+1)
		}
		q, end := first, -1
		chain = chain[:0]
		for q < n && (fail == nil || !fail[q]) {
			if page[q] == '>' {
				end = q
				break
			}
			chain = append(chain, q)
			c := strings.IndexByte(page[q+1:], page[q])
			if c < 0 {
				break
			}
			q = special(q + c + 2)
		}
		if end < 0 {
			if len(chain) > 0 {
				if fail == nil {
					fail = make([]bool, n)
				}
				for _, x := range chain {
					fail[x] = true
				}
			}
			continue
		}
		each(name, page[k:end])
		i = end
	}
}

// HTMLFields extracts title, meta, script and link fields from a page into o.
func HTMLFields(o *Observation, body string) {
	page := StripComments(body)
	if m, ok := FindTitle(page); ok {
		t := Trim(reSpace.ReplaceAllString(DecodeEntities(m), " "))
		if t != "" {
			o.add("title", t)
		}
	}
	n := map[string]int{}
	ScanTags(page, func(tag, text string) {
		if n[tag] >= MaxTags {
			return
		}
		n[tag]++
		a := attrs(text)
		switch tag {
		case "meta":
			key := a["name"]
			if key == "" {
				key = a["property"]
			}
			if key == "" {
				key = a["http-equiv"]
			}
			if key == "" || !hasAttr(text, "content") {
				return
			}
			o.add("meta:"+Lower(SingleLine(DecodeEntities(key))), SingleLine(DecodeEntities(a["content"])))
		case "script":
			if src := SingleLine(DecodeEntities(a["src"])); src != "" {
				o.add("script", src)
			}
		case "link":
			rel := " " + Lower(a["rel"]) + " "
			rel = reSpace.ReplaceAllString(rel, " ")
			href := SingleLine(DecodeEntities(a["href"]))
			if href != "" && (strings.Contains(rel, " stylesheet ") || strings.Contains(rel, " preload ") || strings.Contains(rel, " modulepreload ")) {
				o.add("link", href)
			}
		}
	})
}

func (o *Observation) add(k, v string) {
	if o.Fields == nil {
		o.Fields = map[string][]string{}
	}
	o.Fields[k] = append(o.Fields[k], v)
}

// AddHeader adds one header's fields under prefix ("" for the page itself, "path:<p>." for a probe).
func AddHeader(o *Observation, prefix, name, value string) {
	k := Lower(Trim(name))
	v := SingleLine(value)
	o.add(prefix+"header:"+k, v)
	if k == "set-cookie" {
		addCookie(o, prefix, strings.SplitN(v, ";", 2)[0])
	}
}

func addCookie(o *Observation, prefix, pair string) {
	name, val, ok := strings.Cut(pair, "=")
	name = Trim(name)
	if !ok || name == "" {
		return
	}
	o.add(prefix+"cookie", name)
	o.add(prefix+"cookie:"+Lower(name), Trim(val))
}

// ExtractHTTP turns one HTTP response into observation fields (docs/SPEC.md, "Extracting fields from HTTP").
// prefix is "" for the service's page, or "path:<p>." for a probe response.
func ExtractHTTP(o *Observation, prefix string, r *HTTPResponse) {
	ct, seen, redirect := "", false, false
	for _, h := range r.Headers {
		AddHeader(o, prefix, h[0], h[1])
		switch Lower(Trim(h[0])) {
		case "content-type":
			if !seen { // the first one decides, even when it is empty
				ct, seen = h[1], true
			}
		case "location":
			if !redirect && r.Status >= 300 && r.Status <= 399 { // the first one is where a client goes
				redirect = true
				if v := SingleLine(h[1]); v != "" {
					o.add(prefix+"location", v)
				}
			}
		}
	}
	for _, c := range r.RequestCookies {
		addCookie(o, prefix, c)
	}
	if r.Status > 0 {
		o.add(prefix+"status", strconv.Itoa(r.Status))
	}
	if r.URL != "" && prefix == "" {
		o.add("url", r.URL)
	}
	mime := MediaType(ct)
	switch {
	case r.Body == "":
	case isJS(mime, r.URL):
		o.add(prefix+"js", r.Body)
		if prefix == "" && r.URL != "" {
			o.add("script", r.URL)
		}
	case mime == "text/css":
		o.add(prefix+"css", r.Body)
	default:
		o.add(prefix+"body", r.Body)
		if prefix == "" {
			HTMLFields(o, r.Body)
		} else {
			sub := &Observation{}
			HTMLFields(sub, r.Body)
			if t := sub.Fields["title"]; len(t) > 0 {
				o.add(prefix+"title", t[0])
			}
		}
	}
}

// HeadersFromMap turns a header map into an ordered list (names sorted, values in order).
func HeadersFromMap(h map[string][]string) [][2]string {
	names := make([]string, 0, len(h))
	for k := range h {
		names = append(names, k)
	}
	sort.Strings(names)
	var out [][2]string
	for _, k := range names {
		for _, v := range h[k] {
			out = append(out, [2]string{k, v})
		}
	}
	return out
}
