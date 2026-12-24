// Package enrich adds vulnerability context to detections: CISA's Known
// Exploited Vulnerabilities catalog and FIRST/Empirical Security EPSS scores
// (both downloaded daily), OSV for npm packages, the NVD CVE API for
// products with a CPE, and endoflife.date for support status.
//
// Everything it fetches is cached under its directory, so a restart doesn't
// refetch and the sidecar keeps working from the last copy when offline, or
// when a source is down.
package enrich

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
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
	Dir       string // cache directory; "": keep everything in memory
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

// feed is one of the two daily downloads.
type feed struct {
	name string
	file string // in the cache directory
	url  string
	// use parses a download and, if it is good, replaces the loaded data.
	use func([]byte) error
	at  time.Time // the loaded data's age: its file's time, or when it was downloaded; zero: not loaded
}

type Enricher struct {
	c Config

	feedMu   sync.Mutex // one refresh at a time
	kevFeed  feed
	epssFeed feed
	mu       sync.RWMutex
	kev      map[string]KEV
	epss     *epssTable
	epssDate string

	cacheMu     sync.Mutex
	memory      map[string]cached // answers that could not be written to Dir
	unwritten   bool              // the last cache write failed (logged once)
	fetches     int               // lookups fetched in the hour from fetchWindow
	fetchWindow time.Time
	nvdMu       sync.Mutex
	nvdNext     time.Time
	nvdGap      time.Duration // between two requests to the NVD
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
	e := &Enricher{c: c, kev: map[string]KEV{}, epss: &epssTable{}, memory: map[string]cached{}}
	// NVD's public rate limits: 5 requests in 30 seconds without an API key,
	// 50 with one.
	if e.nvdGap = 6 * time.Second; c.NVDKey != "" {
		e.nvdGap = 700 * time.Millisecond
	}
	e.kevFeed = feed{name: "KEV", file: "kev.json", url: c.Endpoints.KEV, use: e.useKEV}
	e.epssFeed = feed{name: "EPSS", file: "epss.csv.gz", url: c.Endpoints.EPSS, use: e.useEPSS}
	return e
}

// Ready reports whether KEV or EPSS data is loaded.
func (e *Enricher) Ready() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.kev) > 0 || e.epss.len() > 0
}

// Complete reports whether KEV and EPSS data are both loaded.
func (e *Enricher) Complete() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.kev) > 0 && e.epss.len() > 0
}

// Online reports whether the enricher may use the network.
func (e *Enricher) Online() bool { return e.c.Online }

// Status summarises what is loaded.
func (e *Enricher) Status() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return fmt.Sprintf("KEV %d entries, EPSS %d scores (%s)", len(e.kev), e.epss.len(), e.epssDate)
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

// path is a file in the cache directory.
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

// Refresh loads KEV and EPSS from the cache, or downloads them if what is
// there is older than FeedTTL and the enricher is online. A download is used
// also when it can't be kept in the cache.
func (e *Enricher) Refresh(ctx context.Context) error {
	e.feedMu.Lock()
	defer e.feedMu.Unlock()
	var errs []error
	for _, f := range []*feed{&e.kevFeed, &e.epssFeed} {
		if err := e.refresh(ctx, f); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", f.name, err))
		}
	}
	return errors.Join(errs...)
}

func (e *Enricher) refresh(ctx context.Context, f *feed) error {
	p := e.path(f.file)
	var file time.Time // when the cached copy was written; zero: there is none
	if e.c.Dir != "" {
		if st, err := os.Stat(p); err == nil {
			file = st.ModTime()
		}
	}
	newest := file
	if f.at.After(newest) {
		newest = f.at // in use, but it could not be cached
	}
	stale := e.c.Now().Sub(newest) > e.c.FeedTTL
	var errs []error
	if e.c.Online && stale {
		err := e.download(ctx, f, p)
		if err == nil || errors.Is(err, errNotCached) {
			return err
		}
		errs = append(errs, err)
	}
	if !f.at.IsZero() && !file.After(f.at) {
		return errors.Join(errs...) // the cached copy is the one in use
	}
	if file.IsZero() {
		return errors.Join(append(errs, errNoFeed)...)
	}
	b, err := os.ReadFile(p)
	if err == nil {
		err = f.use(b)
	}
	if err == nil {
		f.at = file
		return errors.Join(errs...)
	}
	errs = append(errs, fmt.Errorf("cached copy: %w", err))
	if e.c.Online && !stale {
		return e.download(ctx, f, p) // it is damaged
	}
	return errors.Join(errs...)
}

// download fetches a feed and loads it, then keeps it in the cache.
func (e *Enricher) download(ctx context.Context, f *feed, p string) error {
	b, err := e.get(ctx, f.url, nil, 64<<20)
	if err == nil {
		err = f.use(b)
	}
	if err != nil {
		return err
	}
	f.at = e.c.Now()
	if e.c.Dir == "" {
		return nil
	}
	if err := writeAtomic(p, b); err != nil {
		return fmt.Errorf("%w: %w", errNotCached, err)
	}
	if st, err := os.Stat(p); err == nil {
		f.at = st.ModTime()
	}
	return nil
}

var errNotCached = errors.New("downloaded and in use, but not cached")

var errNoFeed = errors.New("no copy in the cache")

func (e *Enricher) useKEV(b []byte) error {
	m, err := parseKEV(b)
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.kev = m
	e.mu.Unlock()
	return nil
}

func (e *Enricher) useEPSS(b []byte) error {
	m, date, err := parseEPSS(b)
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.epss, e.epssDate = m, date
	e.mu.Unlock()
	return nil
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

// epssTable holds the EPSS scores by CVE ID. A map keyed by the ID strings
// took 33 MiB for 425,000 scores and gave the garbage collector as many
// strings to visit in every cycle. Here an ID of the usual form is packed
// into a number, and the scores are one sorted array without pointers
// (10 MiB, which the collector does not look into). IDs of any other form
// keep their string, in other; lookups give what the map gave.
type epssTable struct {
	rows  []epssRow // sorted by key, each key once
	other map[string]EPSS
}

type epssRow struct {
	key uint64
	EPSS
}

// epssKey packs "CVE-" + four digits + "-" + one to ten digits. The count
// of digits is part of the key, so two IDs have the same key only if they
// are the same string.
func epssKey(id string) (uint64, bool) {
	if len(id) < 10 || len(id) > 19 || id[:4] != "CVE-" || id[8] != '-' {
		return 0, false
	}
	var year, num uint64
	for _, c := range []byte(id[4:8]) {
		if c < '0' || c > '9' {
			return 0, false
		}
		year = year*10 + uint64(c-'0')
	}
	for _, c := range []byte(id[9:]) {
		if c < '0' || c > '9' {
			return 0, false
		}
		num = num*10 + uint64(c-'0')
	}
	return year<<40 | uint64(len(id)-9)<<36 | num, true
}

func (t *epssTable) len() int { return len(t.rows) + len(t.other) }

func (t *epssTable) get(id string) (EPSS, bool) {
	key, ok := epssKey(id)
	if !ok {
		s, ok := t.other[id]
		return s, ok
	}
	i, found := slices.BinarySearchFunc(t.rows, key, func(r epssRow, k uint64) int { return cmp.Compare(r.key, k) })
	if !found {
		return EPSS{}, false
	}
	return t.rows[i].EPSS, true
}

// add records a score; finish must follow the last one.
func (t *epssTable) add(id string, s EPSS) {
	if key, ok := epssKey(id); ok {
		t.rows = append(t.rows, epssRow{key, s})
		return
	}
	if t.other == nil {
		t.other = map[string]EPSS{}
	}
	t.other[strings.Clone(id)] = s
}

// finish sorts the rows. Of an ID listed twice the later score is kept, as
// a map would.
func (t *epssTable) finish() {
	slices.SortStableFunc(t.rows, func(a, b epssRow) int { return cmp.Compare(a.key, b.key) })
	n := 0
	for i, r := range t.rows {
		if i+1 < len(t.rows) && t.rows[i+1].key == r.key {
			continue
		}
		t.rows[n] = r
		n++
	}
	t.rows = slices.Clip(t.rows[:n])
}

// epssMax bounds the scores in the EPSS feed, so that a broken or hostile
// feed can't fill the container's memory. There were about 425,000 at the end
// of 2026.
const epssMax = 2_000_000

// parseEPSS reads the gzipped CSV: a "#model_version:...,score_date:..."
// comment line, a header, then cve,epss,percentile rows.
func parseEPSS(gz []byte) (*epssTable, string, error) {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, "", err
	}
	br := bufio.NewReader(zr)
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
	m := &epssTable{rows: make([]epssRow, 0, 450000)}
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
			m.add(rec[0], EPSS{s, p})
		}
		if len(m.rows)+len(m.other) > epssMax {
			return nil, "", fmt.Errorf("more than %d scores", epssMax)
		}
	}
	m.finish()
	if m.len() == 0 {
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
	return e.epss.get(strings.ToUpper(cve))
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
	if e.c.Dir == "" {
		return 0
	}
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
// When a new answer can't be had, an old one is used.
func (e *Enricher) lookup(ctx context.Context, kind, key string, out any, fetch func(context.Context) (any, error)) error {
	old, have := e.readCache(kind, key)
	if have && (e.c.Now().Sub(old.At) < e.c.LookupTTL || !e.c.Online) {
		return json.Unmarshal(old.Data, out)
	}
	var v any
	err := errOffline
	switch {
	case !e.c.Online:
	case !e.allowFetch():
		err = errLimited
	default:
		v, err = fetch(ctx)
	}
	if err != nil {
		if have && !errors.Is(err, errNotFound) {
			return json.Unmarshal(old.Data, out)
		}
		return err
	}
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	e.writeCache(kind, key, cached{At: e.c.Now(), Data: data})
	return json.Unmarshal(data, out)
}

func (e *Enricher) readCache(kind, key string) (cached, bool) {
	e.cacheMu.Lock()
	defer e.cacheMu.Unlock()
	if c, ok := e.memory[kind+"/"+key]; ok {
		return c, true
	}
	if e.c.Dir == "" {
		return cached{}, false
	}
	var c cached
	b, err := os.ReadFile(e.cachePath(kind, key))
	if err != nil || json.Unmarshal(b, &c) != nil {
		return cached{}, false
	}
	return c, true
}

// writeCache keeps an answer on disk, or in memory when there is no cache
// directory or it can't be written.
func (e *Enricher) writeCache(kind, key string, c cached) {
	e.cacheMu.Lock()
	defer e.cacheMu.Unlock()
	if e.c.Dir != "" {
		b, _ := json.Marshal(c)
		err := writeAtomic(e.cachePath(kind, key), b)
		if err == nil {
			delete(e.memory, kind+"/"+key)
			e.unwritten = false
			return
		}
		if !e.unwritten {
			e.unwritten = true
			log.Printf("enrichment: lookup answers can't be cached, and are kept in memory until a restart: %v", err)
		}
	}
	if len(e.memory) >= 5000 {
		clear(e.memory)
	}
	e.memory[kind+"/"+key] = c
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

// nvdPage is how many CVEs are asked for at a time (each can be tens of
// kilobytes), and nvdPages how many pages at most.
const (
	nvdPage  = 500
	nvdPages = 20
)

// CPEVulns asks the NVD for CVEs whose vulnerable configurations include
// this CPE name (cpeName with isVulnerable, which matches version ranges).
func (e *Enricher) CPEVulns(ctx context.Context, cpe string) ([]Vuln, error) {
	var out []Vuln
	err := e.lookup(ctx, "nvd", cpe, &out, func(ctx context.Context) (any, error) {
		all := []Vuln{}
		for start := 0; start < nvdPage*nvdPages; start += nvdPage {
			if err := e.nvdWait(ctx); err != nil {
				return nil, err
			}
			q := url.Values{"cpeName": {cpe}, "resultsPerPage": {strconv.Itoa(nvdPage)}, "startIndex": {strconv.Itoa(start)}}
			u := e.c.Endpoints.NVD + "?" + q.Encode() + "&isVulnerable&noRejected"
			hdr := map[string]string{}
			if e.c.NVDKey != "" {
				hdr["apiKey"] = e.c.NVDKey
			}
			b, err := e.get(ctx, u, hdr, 64<<20)
			if errors.Is(err, errNotFound) {
				// The NVD's answer to a CPE name it can't read: the version in
				// it comes from a page. It would be the same next time.
				return all, nil
			}
			if err != nil {
				return nil, err
			}
			vs, total, err := parseNVD(b)
			if err != nil {
				return nil, err
			}
			all = append(all, vs...)
			if start+nvdPage >= total {
				break
			}
		}
		return all, nil
	})
	return out, err
}

// nvdWait spaces requests to the NVD.
func (e *Enricher) nvdWait(ctx context.Context) error {
	e.nvdMu.Lock()
	now := time.Now()
	at := e.nvdNext
	if at.Before(now) {
		at = now
	}
	e.nvdNext = at.Add(e.nvdGap)
	e.nvdMu.Unlock()
	select {
	case <-time.After(time.Until(at)):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// parseNVD returns the CVEs on a page of results, and how many results there
// are in all.
func parseNVD(b []byte) ([]Vuln, int, error) {
	type metric struct {
		CVSSData struct {
			BaseScore    float64 `json:"baseScore"`
			BaseSeverity string  `json:"baseSeverity"`
		} `json:"cvssData"`
		BaseSeverity string `json:"baseSeverity"` // where CVSS 2 has it
		Type         string `json:"type"`
	}
	var doc struct {
		Total           int `json:"totalResults"`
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
		return nil, 0, err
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
				vu.Severity = strings.ToUpper(cmp.Or(ms[0].CVSSData.BaseSeverity, ms[0].BaseSeverity))
				break
			}
		}
		out = append(out, vu)
	}
	return out, doc.Total, nil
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
