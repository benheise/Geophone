package detect

import (
	"cmp"
	"context"
	"fmt"
	"log"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unsafe"

	"github.com/benheise/geophone/sidecar/internal/tephra"
)

// TephraDetector names the products a response shows by the Tephra library's
// IDs, which Outcrop, Hinterland and Craton use as well, so that what several
// tools saw of one service can be put together. It runs beside TechDetector,
// whose fingerprints and findings stay as they are.
type TephraDetector struct {
	lib    *tephra.Library
	probes map[string]bool   // the paths that rules ask for by name
	basis  map[string]string // rule -> what it rests on
}

// NewTephraDetector makes the detector for a library.
func NewTephraDetector(lib *tephra.Library) *TephraDetector {
	d := &TephraDetector{lib: lib, probes: map[string]bool{}, basis: map[string]string{}}
	for _, r := range lib.Rules() {
		d.basis[r.ID] = r.Basis
		if r.Probe != nil {
			d.probes[r.Probe.Path] = true
		}
	}
	return d
}

func (d *TephraDetector) Name() string { return "tephra" }

// Limits on what is read of one response. Real pages come nowhere near them.
const (
	maxProducts     = 100
	maxHeaderNames  = 1000
	maxHeaderValues = 100     // of one name
	maxCookies      = 300     // of a request
	maxAttributes   = 8 << 10 // text of one tag; many shorter tags still cost what their sum costs, which the limit on a body bounds
)

// headerList returns the response's headers in the order of their names.
func headerList(h http.Header) [][2]string {
	names := slices.Sorted(maps.Keys(h))
	var out [][2]string
	for _, n := range names[:min(len(names), maxHeaderNames)] {
		for _, v := range h[n][:min(len(h[n]), maxHeaderValues)] {
			out = append(out, [2]string{n, v})
		}
	}
	return out
}

// requestCookies returns the name=value pairs of the request's cookies.
func requestCookies(h http.Header) (out []string) {
	for _, line := range h.Values("Cookie") {
		for c := range strings.SplitSeq(line, ";") {
			if len(out) == maxCookies {
				return out
			}
			out = append(out, strings.TrimSpace(c))
		}
	}
	return out
}

// pageFields adds the title and the tags of a page, without tags that are too
// long to be real.
func pageFields(o *tephra.Observation, body string) {
	page := tephra.StripComments(body) // HTMLFields reads it so
	var short strings.Builder
	at := 0
	start := uintptr(unsafe.Pointer(unsafe.StringData(page))) // #nosec G103 -- only compared, never read through
	tephra.ScanTags(page, func(_, attrs string) {
		if len(attrs) <= maxAttributes {
			return
		}
		// attrs is a piece of page. A search for it can find the same text in an earlier tag.
		i := int(uintptr(unsafe.Pointer(unsafe.StringData(attrs))) - start) // #nosec G103 -- as above
		if i >= at && i+len(attrs) <= len(page) {
			short.WriteString(page[at:i])
			at = i + len(attrs)
		}
	})
	if at == 0 {
		tephra.HTMLFields(o, body)
		return
	}
	short.WriteString(page[at:])
	// What is left can look like a comment, and HTMLFields takes those out.
	tephra.HTMLFields(o, strings.ReplaceAll(short.String(), "<!--", "<! --"))
}

// observe puts a response into the fields that the library's rules read.
func (d *TephraDetector) observe(m *Message) *tephra.Observation {
	o := &tephra.Observation{Fields: map[string][]string{}}
	host := m.Host() // it always ends with the port
	o.Port, _ = strconv.Atoi(host[strings.LastIndexByte(host, ':')+1:])
	r := &tephra.HTTPResponse{URL: m.Address(), Status: m.Status, Headers: headerList(m.RespHeader), RequestCookies: requestCookies(m.ReqHeader)}
	body := ""
	if m.MIME == "" || m.IsText() {
		body = m.Text()
	}
	tephra.ExtractHTTP(o, "", r)
	if !served(m.Status) { // an address that the site doesn't have says nothing
		delete(o.Fields, "url")
	}
	// What ExtractHTTP would do with the body, within limits.
	kind := "body"
	switch {
	case body == "":
	case m.IsJS():
		kind = "js"
		if served(m.Status) {
			o.Fields["script"] = []string{m.Address()}
		}
	case m.MIME == "text/css":
		kind = "css"
	case m.MIME == "" || m.IsHTML(): // a page quoted in JSON or plain text isn't the page of this site
		pageFields(o, body)
	}
	if body != "" {
		o.Fields[kind] = []string{body}
	}
	// Some rules are about the answer at one address, which the other tools
	// ask for. Here it counts when the browser happened to ask for it.
	path := m.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	if m.URL.RawQuery != "" {
		path += "?" + m.URL.RawQuery
	}
	if m.Method == "GET" && (path == "/" || d.probes[path]) {
		prefix := "path:" + path + "."
		tephra.ExtractHTTP(o, prefix, r)
		if body != "" {
			o.Fields[prefix+kind] = o.Fields[kind]
		}
		if t := o.Fields["title"]; len(t) > 0 {
			o.Fields[prefix+"title"] = t[:1]
		}
	}
	return o
}

// Products returns what the library names in a response.
func (d *TephraDetector) Products(m *Message) []tephra.Detection {
	return d.lib.Match(d.observe(m), tephra.Options{})
}

func (d *TephraDetector) Inspect(_ context.Context, m *Message, emit Emit) {
	found := d.Products(m)
	if len(found) > maxProducts {
		log.Printf("tephra: message %d shows %d products; the %d surest are reported", m.ID, len(found), maxProducts)
		slices.SortStableFunc(found, func(a, b tephra.Detection) int {
			if a.Implied != b.Implied {
				if b.Implied {
					return -1
				}
				return 1
			}
			return cmp.Compare(b.Confidence, a.Confidence)
		})
		found = found[:maxProducts]
	}
	for _, p := range found {
		info := d.lib.Product(p.Product)
		f := Base(d.Name(), m, p.Product+"@"+p.Version)
		f.Name = "Product Identified: " + info.Name
		f.Risk = Info
		if p.Implied || p.Confidence < 60 {
			f.Confidence = ConfLow
		}
		f.Evidence = tephraEvidence(p)
		f.Description = fmt.Sprintf("%s (%s) is in use on this site.", strings.TrimSpace(info.Name+" "+p.Version), info.Category)
		other := []string{"Tephra ID: " + p.Product}
		if p.VersionConflict {
			other = append(other, "The page shows more than one version.")
		}
		if len(p.CPE) > 0 {
			other = append(other, "CPE: "+strings.Join(p.CPE, ", "))
		}
		if p.Implied {
			other = append(other, "Implied by another product on the page.")
		} else {
			other = append(other, "Rules: "+strings.Join(p.Rules, ", "))
		}
		var bases []string
		for _, r := range p.Rules {
			if b := d.basis[r]; !slices.Contains(bases, b) {
				bases = append(bases, b)
			}
		}
		slices.Sort(bases)
		if len(bases) > 0 {
			other = append(other, "What the rules rest on: "+strings.Join(bases, ", "))
		}
		f.OtherInfo = strings.Join(append(other, "Library: Tephra "+d.lib.Version), "\n")
		f.Data = map[string]any{"product": p.Product, "name": info.Name, "category": info.Category, "version": p.Version,
			"version_conflict": p.VersionConflict, "confidence": p.Confidence, "implied": p.Implied,
			"cpe": p.CPE, "rules": p.Rules, "basis": bases, "library": d.lib.Version}
		emit(f)
	}
}

// open are the fields whose text a finding quotes. Of any other it has the
// name alone: a cookie, an address and many a header can hold a secret, and not
// every one is known as such.
var open = map[string]bool{"title": true, "meta:generator": true, "meta:application-name": true,
	"header:server": true, "header:x-powered-by": true, "header:x-generator": true}

// tephraEvidence is what the first rule matched.
func tephraEvidence(p tephra.Detection) string {
	if len(p.Evidence) == 0 {
		return ""
	}
	_, ev, _ := strings.Cut(p.Evidence[0], " ") // "<rule> <field>=<text>"
	field, _, _ := strings.Cut(ev, "=")
	if !open[field] {
		return field
	}
	return Truncate(ev, 120)
}
