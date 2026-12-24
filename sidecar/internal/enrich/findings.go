package enrich

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/benheise/geophone/sidecar/internal/detect"
)

// Thresholds for raising a vulnerable component to High.
const (
	epssHigh = 0.10 // 10% probability of exploitation in the next 30 days
)

func str(v any) string { s, _ := v.(string); return s }

func strs(v any) []string {
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		var out []string
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// cveContext describes CVEs with their KEV and EPSS status, worst first.
type cveContext struct {
	CVE  string
	KEV  *KEV
	EPSS *EPSS
}

func (e *Enricher) contextFor(cves []string) []cveContext {
	seen := map[string]bool{}
	var out []cveContext
	for _, c := range cves {
		c = strings.ToUpper(c)
		if seen[c] {
			continue
		}
		seen[c] = true
		cc := cveContext{CVE: c}
		if k, ok := e.KEVEntry(c); ok {
			cc.KEV = &k
		}
		if s, ok := e.EPSSScore(c); ok {
			cc.EPSS = &s
		}
		out = append(out, cc)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if (a.KEV != nil) != (b.KEV != nil) {
			return a.KEV != nil
		}
		as, bs := 0.0, 0.0
		if a.EPSS != nil {
			as = a.EPSS.Score
		}
		if b.EPSS != nil {
			bs = b.EPSS.Score
		}
		return as > bs
	})
	return out
}

func (c cveContext) line() string {
	s := c.CVE
	if c.EPSS != nil {
		s += fmt.Sprintf("  EPSS %.1f%% (%.0fth percentile)", c.EPSS.Score*100, c.EPSS.Percentile*100)
	}
	if c.KEV != nil {
		s += "  CISA KEV since " + c.KEV.DateAdded
		if c.KEV.Ransomware == "Known" {
			s += ", used by ransomware"
		}
	}
	return s
}

func kevFinding(base detect.Finding, subject string, ctxs []cveContext) (detect.Finding, bool) {
	var kev []cveContext
	for _, c := range ctxs {
		if c.KEV != nil {
			kev = append(kev, c)
		}
	}
	if len(kev) == 0 {
		return detect.Finding{}, false
	}
	f := base
	f.Key = "kev:" + base.Key
	f.Name = "Known Exploited Vulnerability (CISA KEV)"
	f.Risk = detect.High
	f.Confidence = detect.ConfMedium
	var ids, lines []string
	for _, c := range kev {
		ids = append(ids, c.CVE)
		lines = append(lines, c.line()+"  "+c.KEV.Name)
	}
	f.Evidence = strings.Join(ids, ", ")
	f.Description = fmt.Sprintf("%s is affected by %d vulnerabilit%s that CISA lists as exploited in the wild.", subject, len(kev), plural(len(kev), "y", "ies"))
	f.Solution = kev[0].KEV.Action
	f.OtherInfo = strings.Join(lines, "\n")
	f.References = []string{"https://www.cisa.gov/known-exploited-vulnerabilities-catalog"}
	for _, c := range kev[:min(3, len(kev))] {
		f.References = append(f.References, "https://nvd.nist.gov/vuln/detail/"+c.CVE)
	}
	f.Data = map[string]any{"kev": ids}
	return f, true
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// Component looks up a technology finding's version in OSV or the NVD and
// endoflife.date, and emits vulnerable-component, KEV and end-of-life
// findings for it.
func (e *Enricher) Component(ctx context.Context, tech detect.Finding, emit detect.Emit) error {
	d := tech.Data
	version := str(d["version"])
	if version == "" || d["implied"] == true {
		return nil
	}
	name := str(d["name"]) + " " + version
	base := tech
	base.Detector = "enrich"
	base.Param, base.CWE, base.WASC = "", 1395, 0

	var errs []error
	var vulns []Vuln
	var source string
	if pkg := str(d["npm"]); pkg != "" {
		v, err := e.NPMVulns(ctx, pkg, version)
		vulns, source = v, "OSV (npm "+pkg+")"
		if err != nil {
			errs = append(errs, err)
		}
	} else if cpes := strs(d["cpe"]); len(cpes) > 0 {
		for _, c := range cpes {
			v, err := e.CPEVulns(ctx, c)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			vulns = append(vulns, v...)
			source = "NVD (" + c + ")"
		}
	}
	if len(vulns) > 0 {
		var cves []string
		worstCVSS, worst := 0.0, 0
		for _, v := range vulns {
			cves = append(cves, v.CVEs...)
			worstCVSS = max(worstCVSS, v.CVSS)
			worst = max(worst, v.rank())
		}
		ctxs := e.contextFor(cves)
		if f, ok := kevFinding(base, name, ctxs); ok {
			emit(f)
		}
		f := base
		f.Name = "Vulnerable Component: " + str(d["name"])
		f.Risk = detect.Medium
		maxEPSS := 0.0
		for _, c := range ctxs {
			if c.EPSS != nil && c.EPSS.Score > maxEPSS {
				maxEPSS = c.EPSS.Score
			}
		}
		switch {
		case maxEPSS >= epssHigh || worstCVSS >= 9 || worst == 4:
			f.Risk = detect.High
		case worst == 1:
			f.Risk = detect.Low // every one of them is rated low
		}
		// The rating is part of the key: when a feed raises it, the component
		// is reported again at the new one.
		f.Key = "vuln:" + tech.Key + ":" + f.Risk.String()
		f.Confidence = detect.ConfMedium
		f.Evidence = name
		f.Description = fmt.Sprintf("%s has %d known vulnerabilit%s (%s). The version was read from the response, so a backported fix would not show.", name, len(vulns), plural(len(vulns), "y", "ies"), source)
		f.Solution = "Upgrade " + str(d["name"]) + " to a fixed release."
		var lines []string
		for _, c := range ctxs[:min(25, len(ctxs))] {
			lines = append(lines, c.line())
		}
		for _, v := range vulns {
			if len(v.CVEs) == 0 && len(lines) < 30 {
				lines = append(lines, v.ID+"  "+detect.Truncate(v.Summary, 100))
			}
		}
		if len(ctxs) > 25 {
			lines = append(lines, fmt.Sprintf("... and %d more CVEs", len(ctxs)-25))
		}
		f.OtherInfo = strings.Join(lines, "\n")
		f.References = nil
		for _, c := range ctxs[:min(5, len(ctxs))] {
			f.References = append(f.References, "https://nvd.nist.gov/vuln/detail/"+c.CVE)
		}
		ids := make([]string, 0, len(vulns))
		for _, v := range vulns {
			ids = append(ids, v.ID)
		}
		f.Data = map[string]any{"vulns": ids, "max_epss": maxEPSS, "max_cvss": worstCVSS, "source": source}
		emit(f)
	}

	if slug := str(d["eol"]); slug != "" {
		st, err := e.EOL(ctx, slug, version)
		if err != nil && !errors.Is(err, errNotFound) {
			errs = append(errs, err)
		}
		if st != nil && st.EOL {
			f := base
			f.Key = "eol:" + tech.Key
			f.Name = "End-of-Life Software: " + str(d["name"])
			f.Risk = detect.Medium
			f.Confidence = detect.ConfMedium
			f.Evidence = name
			when := ""
			if st.EOLFrom != "" {
				when = " on " + st.EOLFrom
			}
			f.Description = fmt.Sprintf("%s belongs to the %s %s release cycle, which reached end of life%s. It no longer receives security fixes.", name, str(d["name"]), st.Cycle, when)
			f.Solution = "Move to a supported release of " + str(d["name"]) + "."
			if st.Latest != "" {
				f.OtherInfo = "Last release in the " + st.Cycle + " cycle: " + st.Latest
			}
			f.References = []string{"https://endoflife.date/" + slug}
			f.Data = map[string]any{"cycle": st.Cycle, "eol_from": st.EOLFrom}
			emit(f)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s: %w", name, errors.Join(errs...))
	}
	return nil
}

// rank orders severities from 1 (low) to 4 (critical). One that is missing
// (a CVE waiting for analysis, a malicious package) is taken from the score,
// or counts as medium: not knowing is no reason to call something low.
func (v Vuln) rank() int {
	switch strings.ToUpper(v.Severity) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MODERATE", "MEDIUM":
		return 2
	case "LOW":
		return 1
	}
	switch {
	case v.CVSS >= 9:
		return 4
	case v.CVSS >= 7:
		return 3
	case v.CVSS > 0 && v.CVSS < 4:
		return 1
	}
	return 2
}

var cveRe = regexp.MustCompile(`CVE-\d{4}-\d{4,7}`)

// CVEsIn returns the CVE IDs mentioned in a text.
func CVEsIn(s string) []string {
	return cveRe.FindAllString(strings.ToUpper(s), -1)
}

// ZAPAlert is the part of a ZAP alert the enricher reads.
type ZAPAlert struct {
	ID, PluginID, Name, URL, Param, Evidence string
	MessageID                                int
	Text                                     string // description, other info, references, tags
}

// Alert adds KEV and EPSS context to one of ZAP's own alerts that names
// CVEs, when it comes from a rule in Config.AlertPlugins (Retire.js's
// "Vulnerable JS Library").
func (e *Enricher) Alert(a ZAPAlert, emit detect.Emit) {
	if !e.c.AlertPlugins[a.PluginID] {
		return // see Config.AlertPlugins
	}
	cves := CVEsIn(a.Text)
	if len(cves) == 0 {
		return
	}
	ctxs := e.contextFor(cves)
	subject := fmt.Sprintf("The issue ZAP reported as %q", a.Name)
	if a.Evidence != "" {
		subject += " (" + detect.Truncate(a.Evidence, 60) + ")"
	}
	base := detect.Finding{Detector: "enrich", MessageID: a.MessageID, URL: a.URL, Key: "zap:" + a.PluginID + ":" + a.Evidence + ":" + strings.Join(cves, ","), CWE: 1395}
	if f, ok := kevFinding(base, subject, ctxs); ok {
		f.Param = a.Param
		emit(f)
		return
	}
	if len(ctxs) == 0 || ctxs[0].EPSS == nil || ctxs[0].EPSS.Score < epssHigh {
		return
	}
	f := base
	f.Key = "epss:" + base.Key
	f.Name = "High Exploit Probability (EPSS)"
	f.Risk = detect.Medium
	f.Confidence = detect.ConfMedium
	f.Param = a.Param
	f.Evidence = ctxs[0].CVE
	f.Description = fmt.Sprintf("%s involves %s, which EPSS gives a %.0f%% chance of exploitation in the next 30 days.", subject, ctxs[0].CVE, ctxs[0].EPSS.Score*100)
	var lines []string
	for _, c := range ctxs {
		lines = append(lines, c.line())
	}
	f.OtherInfo = strings.Join(lines, "\n") + "\nEPSS scores: FIRST / Empirical Security (https://www.first.org/epss/)."
	f.References = []string{"https://nvd.nist.gov/vuln/detail/" + ctxs[0].CVE}
	emit(f)
}
