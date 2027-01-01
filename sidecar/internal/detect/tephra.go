package detect

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/benheise/geophone/sidecar/internal/tephra"
)

// TephraDetector names the products a response shows by the Tephra library's
// IDs, which Outcrop, Hinterland and Craton use as well, so that what several
// tools saw of one service can be put together. It runs beside TechDetector,
// whose fingerprints and findings stay as they are.
type TephraDetector struct {
	lib    *tephra.Library
	probes map[string]bool // the paths that rules ask for by name
}

// NewTephraDetector makes the detector for a library.
func NewTephraDetector(lib *tephra.Library) *TephraDetector {
	d := &TephraDetector{lib: lib, probes: map[string]bool{}}
	for _, r := range lib.Rules() {
		if r.Probe != nil {
			d.probes[r.Probe.Path] = true
		}
	}
	return d
}

func (d *TephraDetector) Name() string { return "tephra" }

// maxProducts bounds the alerts for one response; no real page comes near it.
const maxProducts = 100

// observe puts a response into the fields that the library's rules read.
func (d *TephraDetector) observe(m *Message) *tephra.Observation {
	r := &tephra.HTTPResponse{URL: m.Address(), Status: m.Status, Headers: tephra.HeadersFromMap(m.RespHeader)}
	if m.MIME == "" || m.IsText() {
		r.Body = m.Text()
	}
	for _, line := range m.ReqHeader.Values("Cookie") {
		for _, c := range strings.Split(line, ";") {
			r.RequestCookies = append(r.RequestCookies, strings.TrimSpace(c))
		}
	}
	o := &tephra.Observation{Fields: map[string][]string{}}
	host := m.Host() // it always ends with the port
	o.Port, _ = strconv.Atoi(host[strings.LastIndexByte(host, ':')+1:])
	tephra.ExtractHTTP(o, "", r)
	if !served(m.Status) { // an address that the site doesn't have says nothing
		delete(o.Fields, "url")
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
		tephra.ExtractHTTP(o, "path:"+path+".", r)
	}
	return o
}

// Products returns what the library names in a response.
func (d *TephraDetector) Products(m *Message) []tephra.Detection {
	return d.lib.Match(d.observe(m), tephra.Options{})
}

func (d *TephraDetector) Inspect(_ context.Context, m *Message, emit Emit) {
	for i, p := range d.Products(m) {
		if i == maxProducts {
			return
		}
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
		f.OtherInfo = strings.Join(append(other, "Library: Tephra "+d.lib.Version), "\n")
		f.Data = map[string]any{"product": p.Product, "name": info.Name, "category": info.Category, "version": p.Version,
			"version_conflict": p.VersionConflict, "confidence": p.Confidence, "implied": p.Implied,
			"cpe": p.CPE, "rules": p.Rules, "library": d.lib.Version}
		emit(f)
	}
}

// tephraEvidence is what the first rule matched. Of a cookie and of an
// address it is the name of the field alone: their values are often secrets,
// and not every one is known as such.
func tephraEvidence(p tephra.Detection) string {
	if len(p.Evidence) == 0 {
		return ""
	}
	_, ev, _ := strings.Cut(p.Evidence[0], " ") // "<rule> <field>=<text>"
	field, _, _ := strings.Cut(ev, "=")
	private := []string{"cookie", "location", "url", "script", "authenticate"}
	if slices.ContainsFunc(private, func(s string) bool { return strings.Contains(field, s) }) {
		return field
	}
	return Truncate(ev, 120)
}
