// Package enrich adds vulnerability context to detections: CISA's Known
// Exploited Vulnerabilities catalog and FIRST/Empirical Security EPSS scores
// (both downloaded daily), OSV for npm packages, the NVD CVE API for
// products with a CPE, and endoflife.date for support status.
//
// Everything it fetches is cached under its directory, so a restart doesn't
// refetch and the sidecar keeps working from the last copy when offline.
package enrich

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Endpoints, overridable for tests.
type Endpoints struct {
	KEV, EPSS, OSV, NVD, EOL string
}

var DefaultEndpoints = Endpoints{
	KEV:  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
	EPSS: "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
	OSV:  "https://api.osv.dev/v1/query",
	NVD:  "https://services.nvd.nist.gov/rest/json/cves/2.0",
	EOL:  "https://endoflife.date/api/v1/products/",
}

type Config struct {
	Dir       string // cache directory
	Online    bool   // false: use cached data only
	Client    *http.Client
	NVDKey    string
	UserAgent string
	Endpoints Endpoints
	FeedTTL   time.Duration // KEV/EPSS refresh interval (24h)
	LookupTTL time.Duration // OSV/NVD/EOL answers (24h)
	// AlertPlugins are the ZAP scan rules whose alerts name CVEs from the
	// rule's own data. Only their alerts get KEV and EPSS context: other
	// rules quote the page (rule 10027 quotes its comments), and a page that
	// writes "CVE-2021-44228" in a comment must not earn a KEV finding.
	// nil: Retire.js's "Vulnerable JS Library" (10003).
	AlertPlugins map[string]bool
	Now          func() time.Time
}

// KEV is one CISA KEV catalog entry.
type KEV struct {
	CVE        string `json:"cveID"`
	Vendor     string `json:"vendorProject"`
	Product    string `json:"product"`
	Name       string `json:"vulnerabilityName"`
	DateAdded  string `json:"dateAdded"`
	DueDate    string `json:"dueDate"`
	Ransomware string `json:"knownRansomwareCampaignUse"`
	Action     string `json:"requiredAction"`
}

// EPSS is a CVE's exploit prediction score and percentile.
type EPSS struct {
	Score      float64 `json:"score"`
	Percentile float64 `json:"percentile"`
}

// Vuln is one known vulnerability of a component.
type Vuln struct {
	ID       string   `json:"id"`
	CVEs     []string `json:"cves,omitempty"`
	Summary  string   `json:"summary,omitempty"`
	Severity string   `json:"severity,omitempty"` // CRITICAL, HIGH, MODERATE/MEDIUM, LOW
	CVSS     float64  `json:"cvss,omitempty"`
	Source   string   `json:"source"`
}

// EOLStatus is a release cycle's support status.
type EOLStatus struct {
	Product string `json:"product"`
	Cycle   string `json:"cycle"`
	EOL     bool   `json:"eol"`
	EOLFrom string `json:"eol_from,omitempty"`
	Latest  string `json:"latest,omitempty"`
}

type Enricher struct {
	c Config

	mu       sync.RWMutex
	kev      map[string]KEV
	epss     map[string]EPSS
	epssDate string
	kevAt    time.Time
	epssAt   time.Time

	cacheMu     sync.Mutex
	fetches     int // lookups fetched in the hour from fetchWindow
	fetchWindow time.Time
	nvdMu       sync.Mutex
	nvdNext     time.Time
}

func New(c Config) *Enricher {
	if c.Client == nil {
		c.Client = &http.Client{Timeout: 90 * time.Second}
	}
	if c.Endpoints == (Endpoints{}) {
		c.Endpoints = DefaultEndpoints
	}
	if c.FeedTTL == 0 {
		c.FeedTTL = 24 * time.Hour
	}
	if c.LookupTTL == 0 {
		c.LookupTTL = 24 * time.Hour
	}
	if c.AlertPlugins == nil {
		c.AlertPlugins = map[string]bool{"10003": true}
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.UserAgent == "" {
		c.UserAgent = "geophone-sidecar"
	}
	return &Enricher{c: c, kev: map[string]KEV{}, epss: map[string]EPSS{}}
}

// Ready reports whether KEV or EPSS data is loaded.
func (e *Enricher) Ready() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.kev) > 0 || len(e.epss) > 0
}

// Status summarises what is loaded.
func (e *Enricher) Status() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return fmt.Sprintf("KEV %d entries, EPSS %d scores (%s)", len(e.kev), len(e.epss), e.epssDate)
}

func (e *Enricher) get(ctx context.Context, u string, hdr map[string]string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", e.c.UserAgent)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	return e.do(req, limit)
}

func (e *Enricher) do(req *http.Request, limit int64) ([]byte, error) {
	resp, err := e.c.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, errNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", req.URL.Host, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = fmt.Errorf("%s: response larger than %d bytes", req.URL.Host, limit)
	}
	return b, err
}

var errNotFound = errors.New("not found")

func (e *Enricher) path(name string) string { return filepath.Join(e.c.Dir, name) }

func writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ---------------------------------------------------------------- feeds --

// Refresh loads KEV and EPSS from the cache, then downloads them again if
// they are older than FeedTTL and the enricher is online.
func (e *Enricher) Refresh(ctx context.Context) error {
	var errs []error
	if err := e.refreshKEV(ctx); err != nil {
		errs = append(errs, fmt.Errorf("KEV: %w", err))
	}
	if err := e.refreshEPSS(ctx); err != nil {
		errs = append(errs, fmt.Errorf("EPSS: %w", err))
	}
	return errors.Join(errs...)
}

func (e *Enricher) stale(path string) bool {
	st, err := os.Stat(path)
	return err != nil || e.c.Now().Sub(st.ModTime()) > e.c.FeedTTL
}

func (e *Enricher) refreshKEV(ctx context.Context) error {
	p := e.path("kev.json")
	var fetchErr error
	if e.c.Online && e.stale(p) {
		b, err := e.get(ctx, e.c.Endpoints.KEV, nil, 64<<20)
		if err == nil {
			_, err = parseKEV(b)
		}
		if err == nil {
			err = writeAtomic(p, b)
		}
		fetchErr = err
	}
	st, err := os.Stat(p)
	if err != nil {
		return errors.Join(fetchErr, err)
	}
	e.mu.RLock()
	loaded := e.kevAt.Equal(st.ModTime())
	e.mu.RUnlock()
	if loaded {
		return fetchErr
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	m, err := parseKEV(b)
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.kev, e.kevAt = m, st.ModTime()
	e.mu.Unlock()
	return fetchErr
}

func parseKEV(b []byte) (map[string]KEV, error) {
	var doc struct {
		Vulnerabilities []KEV `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	if len(doc.Vulnerabilities) == 0 {
		return nil, errors.New("empty catalog")
	}
	m := make(map[string]KEV, len(doc.Vulnerabilities))
	for _, v := range doc.Vulnerabilities {
		m[strings.ToUpper(v.CVE)] = v
	}
	return m, nil
}

func (e *Enricher) refreshEPSS(ctx context.Context) error {
	p := e.path("epss.csv.gz")
	var fetchErr error
	if e.c.Online && e.stale(p) {
		b, err := e.get(ctx, e.c.Endpoints.EPSS, nil, 64<<20)
		if err == nil {
			_, _, err = parseEPSS(b)
		}
		if err == nil {
			err = writeAtomic(p, b)
		}
		fetchErr = err
	}
	st, err := os.Stat(p)
	if err != nil {
		return errors.Join(fetchErr, err)
	}
	e.mu.RLock()
	loaded := e.epssAt.Equal(st.ModTime())
	e.mu.RUnlock()
	if loaded {
		return fetchErr
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	m, date, err := parseEPSS(b)
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.epss, e.epssDate, e.epssAt = m, date, st.ModTime()
	e.mu.Unlock()
	return fetchErr
}

// parseEPSS reads the gzipped CSV: a "#model_version:...,score_date:..."
// comment line, a header, then cve,epss,percentile rows.
func parseEPSS(gz []byte) (map[string]EPSS, string, error) {
	zr, err := gzip.NewReader(strings.NewReader(string(gz)))
	if err != nil {
		return nil, "", err
	}
	br := bufio.NewReader(io.LimitReader(zr, 256<<20))
	date := ""
	if first, _ := br.Peek(1); len(first) == 1 && first[0] == '#' {
		line, _ := br.ReadString('\n')
		for _, part := range strings.Split(strings.TrimSpace(strings.TrimPrefix(line, "#")), ",") {
			if k, v, ok := strings.Cut(part, ":"); ok && k == "score_date" {
				date = v
			}
		}
	}
	r := csv.NewReader(br)
	r.ReuseRecord = true
	m := make(map[string]EPSS, 320000)
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, "", err
		}
		if len(rec) < 3 || !strings.HasPrefix(rec[0], "CVE-") {
			continue
		}
		s, err1 := strconv.ParseFloat(rec[1], 64)
		p, err2 := strconv.ParseFloat(rec[2], 64)
		if err1 == nil && err2 == nil {
			m[rec[0]] = EPSS{s, p}
		}
	}
	if len(m) == 0 {
		return nil, "", errors.New("no scores")
	}
	return m, date, nil
}

// KEVEntry reports whether CISA lists the CVE as exploited.
func (e *Enricher) KEVEntry(cve string) (KEV, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	k, ok := e.kev[strings.ToUpper(cve)]
	return k, ok
}

// EPSSScore returns the CVE's EPSS score.
func (e *Enricher) EPSSScore(cve string) (EPSS, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	s, ok := e.epss[strings.ToUpper(cve)]
	return s, ok
}

// --------------------------------------------------------- lookup cache --

type cached struct {
	At   time.Time       `json:"at"`
	Data json.RawMessage `json:"data"`
}

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func (e *Enricher) cachePath(kind, key string) string {
	return e.path(filepath.Join(kind, cacheKey(key)+".json"))
}

// LookupsPerHour bounds how many answers are fetched (not read from the
// cache) in an hour. The versions looked up are read from pages, so a page
// could otherwise make the sidecar query OSV and the NVD without end.
var LookupsPerHour = 300

var errLimited = errors.New("lookup limit reached (the versions looked up come from pages; at most a few hundred an hour)")

// IsLimited reports whether err means the hourly lookup limit was reached.
func IsLimited(err error) bool { return errors.Is(err, errLimited) }

func (e *Enricher) allowFetch() bool {
	e.cacheMu.Lock()
	defer e.cacheMu.Unlock()
	now := e.c.Now()
	if now.Sub(e.fetchWindow) >= time.Hour {
		e.fetchWindow, e.fetches = now, 0
	}
	if e.fetches >= LookupsPerHour {
		return false
	}
	e.fetches++
	return true
}

// Prune deletes cached lookups that are older than thirty days, and the
// oldest beyond 5,000 of a kind. It returns how many files it deleted.
func (e *Enricher) Prune() int {
	deleted := 0
	for _, kind := range []string{"osv", "nvd", "eol"} {
		entries, err := os.ReadDir(e.path(kind))
		if err != nil {
			continue
		}
		type file struct {
			name string
			mod  time.Time
		}
		var files []file
		for _, en := range entries {
			if info, err := en.Info(); err == nil && !en.IsDir() {
				files = append(files, file{en.Name(), info.ModTime()})
			}
		}
		sort.Slice(files, func(i, j int) bool { return files[i].mod.After(files[j].mod) })
		for i, f := range files {
			if i >= 5000 || e.c.Now().Sub(f.mod) > 30*24*time.Hour {
				e.cacheMu.Lock()
				err := os.Remove(filepath.Join(e.path(kind), f.name))
				e.cacheMu.Unlock()
				if err == nil {
					deleted++
				}
			}
		}
	}
	return deleted
}

// cacheKey makes a file name from a lookup key. Characters that are unsafe in
// a file name become "_", so a short hash of the whole key keeps two keys that
// differ only in those from sharing a file (and one's answer from being
// served for the other).
func cacheKey(key string) string {
	h := sha256.Sum256([]byte(key))
	name := unsafeName.ReplaceAllString(key, "_")
	if len(name) > 120 {
		name = name[:120]
	}
	return name + "-" + hex.EncodeToString(h[:6])
}

// lookup returns a cached answer, or calls fetch (when online) and caches it.
func (e *Enricher) lookup(ctx context.Context, kind, key string, out any, fetch func(context.Context) (any, error)) error {
	p := e.cachePath(kind, key)
	e.cacheMu.Lock()
	b, err := os.ReadFile(p)
	e.cacheMu.Unlock()
	var c cached
	if err == nil && json.Unmarshal(b, &c) == nil && (e.c.Now().Sub(c.At) < e.c.LookupTTL || !e.c.Online) {
		return json.Unmarshal(c.Data, out)
	}
	if !e.c.Online {
		return errOffline
	}
	if !e.allowFetch() {
		return errLimited
	}
	v, err := fetch(ctx)
	if err != nil {
		return err
	}
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	c = cached{At: e.c.Now(), Data: data}
	b, _ = json.Marshal(c)
	e.cacheMu.Lock()
	err = writeAtomic(p, b)
	e.cacheMu.Unlock()
	if err != nil {
		return err
	}
	return json.Unmarshal(data, out)
}

var errOffline = errors.New("offline and not cached")

// IsOffline reports whether err means the answer wasn't available offline.
func IsOffline(err error) bool { return errors.Is(err, errOffline) }

// ------------------------------------------------------------------ OSV ---

// NPMVulns asks OSV for the vulnerabilities of an npm package version.
func (e *Enricher) NPMVulns(ctx context.Context, pkg, version string) ([]Vuln, error) {
	var out []Vuln
	err := e.lookup(ctx, "osv", "npm_"+pkg+"_"+version, &out, func(ctx context.Context) (any, error) {
		body, _ := json.Marshal(map[string]any{"package": map[string]string{"name": pkg, "ecosystem": "npm"}, "version": version})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.c.Endpoints.OSV, strings.NewReader(string(body)))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", e.c.UserAgent)
		b, err := e.do(req, 16<<20)
		if err != nil {
			return nil, err
		}
		return parseOSV(b)
	})
	return out, err
}

func parseOSV(b []byte) ([]Vuln, error) {
	var doc struct {
		Vulns []struct {
			ID        string   `json:"id"`
			Aliases   []string `json:"aliases"`
			Summary   string   `json:"summary"`
			Withdrawn string   `json:"withdrawn"`
			DB        struct {
				Severity string `json:"severity"`
			} `json:"database_specific"`
		} `json:"vulns"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	out := []Vuln{}
	for _, v := range doc.Vulns {
		if v.Withdrawn != "" {
			continue
		}
		var cves []string
		for _, a := range append([]string{v.ID}, v.Aliases...) {
			if strings.HasPrefix(a, "CVE-") {
				cves = append(cves, a)
			}
		}
		out = append(out, Vuln{ID: v.ID, CVEs: cves, Summary: v.Summary, Severity: strings.ToUpper(v.DB.Severity), Source: "OSV"})
	}
	return out, nil
}

// ------------------------------------------------------------------ NVD ---

// CPEVulns asks the NVD for CVEs whose vulnerable configurations include
// this CPE name (cpeName with isVulnerable, which matches version ranges).
// Requests are spaced to NVD's public rate limits: 6 s apart without an
// API key, 0.7 s with one.
func (e *Enricher) CPEVulns(ctx context.Context, cpe string) ([]Vuln, error) {
	var out []Vuln
	err := e.lookup(ctx, "nvd", cpe, &out, func(ctx context.Context) (any, error) {
		if err := e.nvdWait(ctx); err != nil {
			return nil, err
		}
		q := url.Values{"cpeName": {cpe}, "resultsPerPage": {"500"}}
		u := e.c.Endpoints.NVD + "?" + q.Encode() + "&isVulnerable&noRejected"
		hdr := map[string]string{}
		if e.c.NVDKey != "" {
			hdr["apiKey"] = e.c.NVDKey
		}
		b, err := e.get(ctx, u, hdr, 64<<20)
		if err != nil {
			return nil, err
		}
		return parseNVD(b)
	})
	return out, err
}

func (e *Enricher) nvdWait(ctx context.Context) error {
	gap := 6 * time.Second
	if e.c.NVDKey != "" {
		gap = 700 * time.Millisecond
	}
	e.nvdMu.Lock()
	now := time.Now()
	at := e.nvdNext
	if at.Before(now) {
		at = now
	}
	e.nvdNext = at.Add(gap)
	e.nvdMu.Unlock()
	select {
	case <-time.After(time.Until(at)):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func parseNVD(b []byte) ([]Vuln, error) {
	type metric struct {
		CVSSData struct {
			BaseScore    float64 `json:"baseScore"`
			BaseSeverity string  `json:"baseSeverity"`
		} `json:"cvssData"`
		Type string `json:"type"`
	}
	var doc struct {
		Vulnerabilities []struct {
			CVE struct {
				ID           string `json:"id"`
				Status       string `json:"vulnStatus"`
				Descriptions []struct {
					Lang  string `json:"lang"`
					Value string `json:"value"`
				} `json:"descriptions"`
				Metrics map[string][]metric `json:"metrics"`
			} `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	out := []Vuln{}
	for _, v := range doc.Vulnerabilities {
		c := v.CVE
		if c.Status == "Rejected" {
			continue
		}
		vu := Vuln{ID: c.ID, CVEs: []string{c.ID}, Source: "NVD"}
		for _, d := range c.Descriptions {
			if d.Lang == "en" {
				vu.Summary = d.Value
				break
			}
		}
		// Newest CVSS version first; primary (NVD) scores before secondary.
		for _, k := range []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"} {
			ms := c.Metrics[k]
			sort.SliceStable(ms, func(i, j int) bool { return ms[i].Type == "Primary" && ms[j].Type != "Primary" })
			if len(ms) > 0 {
				vu.CVSS = ms[0].CVSSData.BaseScore
				vu.Severity = strings.ToUpper(ms[0].CVSSData.BaseSeverity)
				break
			}
		}
		out = append(out, vu)
	}
	return out, nil
}

// --------------------------------------------------------- endoflife.date

type eolRelease struct {
	Name    string `json:"name"`
	IsEOL   bool   `json:"isEol"`
	EOLFrom string `json:"eolFrom"`
	Latest  struct {
		Name string `json:"name"`
	} `json:"latest"`
}

// EOL returns the support status of the release cycle a version belongs to:
// the longest cycle name that prefixes the version at a dot boundary.
func (e *Enricher) EOL(ctx context.Context, product, version string) (*EOLStatus, error) {
	var rels []eolRelease
	err := e.lookup(ctx, "eol", product, &rels, func(ctx context.Context) (any, error) {
		b, err := e.get(ctx, e.c.Endpoints.EOL+url.PathEscape(product), map[string]string{"Accept": "application/json"}, 8<<20)
		if err != nil {
			return nil, err
		}
		var doc struct {
			Result struct {
				Releases []eolRelease `json:"releases"`
			} `json:"result"`
		}
		if err := json.Unmarshal(b, &doc); err != nil {
			return nil, err
		}
		return doc.Result.Releases, nil
	})
	if err != nil {
		return nil, err
	}
	var best *eolRelease
	for i := range rels {
		r := &rels[i]
		if version == r.Name || strings.HasPrefix(version, r.Name+".") {
			if best == nil || len(r.Name) > len(best.Name) {
				best = r
			}
		}
	}
	if best == nil {
		return nil, nil
	}
	return &EOLStatus{Product: product, Cycle: best.Name, EOL: best.IsEOL, EOLFrom: best.EOLFrom, Latest: best.Latest.Name}, nil
}
