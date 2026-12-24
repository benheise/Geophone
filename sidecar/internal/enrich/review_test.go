package enrich

// Regression tests for the December 2026 code review. Each one failed before
// its fix.

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/benheise/geophone/sidecar/internal/detect"
)

func component(t *testing.T, e *Enricher, tech detect.Finding) (map[string]detect.Finding, error) {
	t.Helper()
	got := map[string]detect.Finding{}
	err := e.Component(context.Background(), tech, func(f detect.Finding) { got[f.Name] = f })
	return got, err
}

// Yesterday's answer is better than none.
func TestOldAnswerServedWhenSourceIsDown(t *testing.T) {
	var down atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			http.Error(w, "rate limited", http.StatusServiceUnavailable)
			return
		}
		io.WriteString(w, osvJSON)
	}))
	defer srv.Close()
	now := time.Now()
	e := New(Config{Dir: t.TempDir(), Online: true, Endpoints: Endpoints{OSV: srv.URL}, Now: func() time.Time { return now }})
	ask := func(what string) {
		t.Helper()
		if v, err := e.NPMVulns(context.Background(), "lodash", "4.17.15"); err != nil || len(v) != 1 {
			t.Errorf("%s: %d vulnerabilities, %v", what, len(v), err)
		}
	}
	ask("first lookup")
	now = now.Add(25 * time.Hour)
	down.Store(true)
	ask("source down")
	old := LookupsPerHour
	LookupsPerHour = 0
	defer func() { LookupsPerHour = old }()
	ask("lookup limit reached")
	if _, err := e.NPMVulns(context.Background(), "react", "16.0.0"); !IsLimited(err) {
		t.Errorf("nothing cached: %v", err)
	}
}

// What was downloaded is used when it can't be written, and not asked for
// again.
func TestDownloadsUsedWhenTheCacheCannotBeWritten(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	f := newFake(t)
	file := filepath.Join(t.TempDir(), "file")
	os.WriteFile(file, nil, 0o600)
	e := f.enricher(t, filepath.Join(file, "cache"), true) // a file is in the way of the directory
	if err := e.Refresh(context.Background()); err == nil || !strings.Contains(err.Error(), "not cached") {
		t.Errorf("Refresh: %v", err)
	}
	if !e.Complete() {
		t.Fatal("the feeds were downloaded but are not loaded")
	}
	for i := 0; i < 3; i++ {
		if v, err := e.NPMVulns(context.Background(), "lodash", "4.17.15"); err != nil || len(v) != 1 {
			t.Fatalf("lookup %d: %d vulnerabilities, %v", i, len(v), err)
		}
	}
	e.CPEVulns(context.Background(), "cpe:2.3:a:jquery:jquery:1.8.1:*:*:*:*:*:*:*")
	if err := e.Refresh(context.Background()); err != nil {
		t.Errorf("second Refresh: %v", err)
	}
	if n := f.calls.Load(); n != 4 {
		t.Errorf("%d requests, want 4: KEV, EPSS, OSV and NVD once each", n)
	}
	if n := strings.Count(logs.String(), "can't be cached"); n != 1 {
		t.Errorf("logged %d times:\n%s", n, logs.String())
	}
}

// Without a cache directory (scan-har outside the container) nothing is
// written to the working directory.
func TestNoCacheDirectoryMeansNoFiles(t *testing.T) {
	f := newFake(t)
	wd := t.TempDir()
	t.Chdir(wd)
	e := f.enricher(t, "", true)
	if err := e.Refresh(context.Background()); err != nil || !e.Complete() {
		t.Errorf("Refresh: %v", err)
	}
	for i := 0; i < 2; i++ {
		if v, err := e.NPMVulns(context.Background(), "lodash", "4.17.15"); err != nil || len(v) != 1 {
			t.Errorf("%v %v", v, err)
		}
	}
	e.Prune()
	if left, _ := os.ReadDir(wd); len(left) > 0 {
		t.Errorf("files in the working directory: %v", left)
	}
	if n := f.calls.Load(); n != 3 {
		t.Errorf("%d requests, want 3", n)
	}
}

// A damaged copy of a feed in the cache is downloaded again, not kept for a day.
func TestDamagedFeedIsDownloadedAgain(t *testing.T) {
	f := newFake(t)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "kev.json"), []byte(`{"vulnerabilities":[{"cve`), 0o600)
	os.WriteFile(filepath.Join(dir, "epss.csv.gz"), epssGz()[:20], 0o600)
	if err := f.enricher(t, dir, false).Refresh(context.Background()); err == nil {
		t.Error("offline: damaged files were accepted")
	}
	e := f.enricher(t, dir, true)
	if err := e.Refresh(context.Background()); err != nil || !e.Complete() {
		t.Errorf("online: %v, complete %v", err, e.Complete())
	}
	if e = f.enricher(t, dir, false); e.Refresh(context.Background()) != nil || !e.Complete() {
		t.Error("the new copies were not cached")
	}
	os.Remove(filepath.Join(dir, "epss.csv.gz"))
	if e = f.enricher(t, dir, false); e.Refresh(context.Background()) == nil || !e.Ready() || e.Complete() {
		t.Errorf("with one feed: ready %v, complete %v", e.Ready(), e.Complete())
	}
}

// The NVD gives its results in pages.
func TestNVDResultsBeyondTheFirstPage(t *testing.T) {
	const total = 1200
	var starts []string
	nvd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var start, per int
		fmt.Sscan(r.URL.Query().Get("startIndex"), &start)
		fmt.Sscan(r.URL.Query().Get("resultsPerPage"), &per)
		starts = append(starts, r.URL.Query().Get("startIndex"))
		var items []string
		for i := start; i < min(total, start+per); i++ {
			id := fmt.Sprintf("CVE-2015-%04d", 1000+i)
			if i == total-1 {
				id = "CVE-2021-44228" // the last one, and in KEV
			}
			items = append(items, fmt.Sprintf(`{"cve":{"id":%q,"vulnStatus":"Analyzed","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":5.0,"baseSeverity":"MEDIUM"}}]}}}`, id))
		}
		fmt.Fprintf(w, `{"resultsPerPage":%d,"startIndex":%d,"totalResults":%d,"vulnerabilities":[%s]}`, len(items), start, total, strings.Join(items, ","))
	}))
	defer nvd.Close()
	e := newFake(t).enricher(t, t.TempDir(), true)
	e.c.Endpoints.NVD, e.nvdGap = nvd.URL, time.Millisecond
	if err := e.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, err := component(t, e, techFinding("PHP", "5.3.0", []string{"cpe:2.3:a:php:php:5.3.0:*:*:*:*:*:*:*"}, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	if ids, _ := got["Vulnerable Component: PHP"].Data["vulns"].([]string); len(ids) != total {
		t.Errorf("%d of %d CVEs read", len(ids), total)
	}
	if _, ok := got["Known Exploited Vulnerability (CISA KEV)"]; !ok {
		t.Error("the KEV-listed CVE on the last page was missed")
	}
	if fmt.Sprint(starts) != "[0 500 1000]" {
		t.Errorf("pages asked for: %v", starts)
	}
}

// The NVD answers 404 to a CPE name it can't read, and the version in the
// name comes from a page. Asking again every time the page is seen would use
// up the hourly lookups.
func TestUnreadableCPEIsAskedOnce(t *testing.T) {
	f := newFake(t)
	e := f.enricher(t, t.TempDir(), true)
	e.c.Endpoints.NVD, e.nvdGap = f.srv.URL+"/nowhere", time.Millisecond
	for i := 0; i < 3; i++ {
		if v, err := e.CPEVulns(context.Background(), "cpe:2.3:a:jquery:jquery:1.8.1-x\\/y:*:*:*:*:*:*:*"); err != nil || len(v) != 0 {
			t.Errorf("%v %v", v, err)
		}
	}
	if n := f.calls.Load(); n != 1 {
		t.Errorf("%d requests", n)
	}
}

// CVEs without a usable severity must not make a component Low. CVSS 2 keeps
// its severity outside cvssData.
func TestRatingWithMissingSeverities(t *testing.T) {
	cve := func(id, metrics string) string {
		return fmt.Sprintf(`{"cve":{"id":%q,"vulnStatus":"Analyzed","metrics":{%s}}}`, id, metrics)
	}
	low := cve("CVE-2019-0002", `"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":3.1,"baseSeverity":"LOW"}}]`)
	v2 := cve("CVE-2012-0001", `"cvssMetricV2":[{"type":"Primary","cvssData":{"baseScore":7.5},"baseSeverity":"HIGH"}]`)
	waiting := cve("CVE-2026-0003", ``)
	vs, _, err := parseNVD([]byte(`{"vulnerabilities":[` + v2 + `]}`))
	if err != nil || len(vs) != 1 || vs[0].Severity != "HIGH" || vs[0].CVSS != 7.5 {
		t.Errorf("CVSS 2: %+v %v", vs, err)
	}
	for name, c := range map[string]struct {
		doc  string
		want detect.Risk
	}{
		"CVSS 2 high and a low one": {v2 + "," + low, detect.Medium},
		"unrated and a low one":     {waiting + "," + low, detect.Medium},
		"unrated":                   {waiting, detect.Medium},
		"only low ones":             {low, detect.Low},
	} {
		nvd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, `{"vulnerabilities":[`+c.doc+`]}`)
		}))
		e := New(Config{Dir: t.TempDir(), Online: true, NVDKey: "k", Endpoints: Endpoints{NVD: nvd.URL}})
		got, _ := component(t, e, techFinding("Thing", "1.0", []string{"cpe:2.3:a:x:thing:1.0:*:*:*:*:*:*:*"}, "", ""))
		nvd.Close()
		if f := got["Vulnerable Component: Thing"]; f.Risk != c.want {
			t.Errorf("%s: %v, want %v", name, f.Risk, c.want)
		}
	}
}

// When a feed that arrives later raises the rating, the component is
// reported again: the rating is part of what identifies the finding.
func TestRatingIsPartOfTheKey(t *testing.T) {
	e := newFake(t).enricher(t, t.TempDir(), true)
	tech := techFinding("jQuery", "1.8.1", []string{"cpe:2.3:a:jquery:jquery:1.8.1:*:*:*:*:*:*:*"}, "", "")
	before, err := component(t, e, tech)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	after, err := component(t, e, tech)
	if err != nil {
		t.Fatal(err)
	}
	const name = "Vulnerable Component: jQuery"
	if before[name].Risk != detect.Medium || after[name].Risk != detect.High || before[name].Key == after[name].Key {
		t.Errorf("before the feeds: %v %q; after: %v %q", before[name].Risk, before[name].Key, after[name].Risk, after[name].Key)
	}
}

func TestComponentErrorsKeepTheirCause(t *testing.T) {
	old := LookupsPerHour
	LookupsPerHour = 0
	defer func() { LookupsPerHour = old }()
	tech := techFinding("Lodash", "4.17.15", nil, "lodash", "")
	if _, err := component(t, New(Config{Dir: t.TempDir(), Online: true}), tech); !IsLimited(err) {
		t.Errorf("IsLimited(%v) = false", err)
	}
	if _, err := component(t, New(Config{Dir: t.TempDir(), Online: false}), tech); !IsOffline(err) {
		t.Errorf("IsOffline(%v) = false", err)
	}
}

// A feed can't fill the container's memory.
func TestEPSSFeedIsBounded(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a feed of two million rows")
	}
	var csv bytes.Buffer
	csv.WriteString("cve,epss,percentile\n")
	for i := 0; i <= epssMax; i++ {
		fmt.Fprintf(&csv, "CVE-2026-%07d,0.1,0.2\n", i)
	}
	if _, _, err := parseEPSS(gz(csv.Bytes())); err == nil {
		t.Errorf("a feed of more than %d scores was accepted", epssMax)
	}
}
