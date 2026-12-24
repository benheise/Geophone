package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/benheise/geophone/sidecar/internal/detect"
)

// TestShippedDatabase lints the database as shipped, against the record of
// verified CPEs, EOL slugs and npm names.
func TestShippedDatabase(t *testing.T) {
	problems, err := lintFiles("../../"+dbPath, "../../"+verifiedPath, "../../"+fieldPath, "../../"+probesPath, "../../"+corpusDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Error(p)
	}
}

// TestLintRules checks that lint reports rules that can't work as written.
func TestLintRules(t *testing.T) {
	db, err := detect.ParseTechDB(strings.NewReader(`{"_meta": {}, "technologies": [
	 {"id": "aaa", "name": "Aaa", "category": "CMS", "basis": "docs",
	  "rules": [{"in": "meta", "key": "generator", "match": "^Aaa (?P<v>[\\d.]+)", "version_only": true}]},
	 {"id": "bbb", "name": "Bbb", "category": "CMS", "basis": "docs", "rules": [{"in": "cookie", "key": "sid"}]},
	 {"id": "ccc", "name": "Ccc", "category": "CMS", "basis": "npm", "rules": [{"in": "title", "key": "x", "match": "^Ccc Admin$"}]},
	 {"id": "ddd", "name": "Ddd", "category": "CMS", "basis": "lab", "rules": [{"in": "html", "match": "ddd-console"}]},
	 {"id": "eee", "name": "Eee", "category": "CMS", "basis": "docs", "rules": [{"in": "cookie", "key": "(?i)^sid$"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	got := lint(db, &Verified{}, &Field{})
	want := []string{
		"aaa: no rules but version_only ones, not implied and no package name: it can never be detected",
		`bbb: cookie name "sid" must start with ^, or it matches the end of other names`,
		`ccc: a title rule has no use for key "x"`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("lint: %q", got)
	}
	got = lintBasis(db, []Probe{{Tech: "gone"}}, nil)
	want = []string{
		"ccc: basis npm needs a probe in fingerprints/npm-probes.json",
		"ddd: basis lab needs a page in fingerprints/corpus/lab that expects it",
		"gone: in fingerprints/npm-probes.json but not in the database",
	}
	if !slices.Equal(got, want) {
		t.Errorf("lintBasis: %q", got)
	}
	lab := map[string]*detect.CorpusCase{"a": {Expect: map[string]string{"ddd": "*", "eee": "-"}}}
	if got = lintBasis(db, []Probe{{Tech: "ccc"}}, lab); len(got) != 0 {
		t.Errorf("backed: %q", got)
	}
}

// TestLintNever checks that lint reports the rules nothing can match, and
// only those.
func TestLintNever(t *testing.T) {
	for _, c := range []struct {
		rule detect.TechRule
		bad  bool
	}{
		{detect.TechRule{In: "url", Match: `/ui/#/login`}, true},
		{detect.TechRule{In: "url", Match: `/ui/(?:#/|\?x=é)login`}, true},
		{detect.TechRule{In: "url", Match: `/my files/`}, true},
		{detect.TechRule{In: "url", Match: `/ui/(?:[?#]|$)`}, false},
		{detect.TechRule{In: "url", Match: `/ui/(?:#/)?login`}, false},
		{detect.TechRule{In: "title", Match: `^\s+Login$`}, true},
		{detect.TechRule{In: "title", Match: `^( Login)`}, true},
		{detect.TechRule{In: "title", Match: `Login(?: |\t)$`}, true},
		{detect.TechRule{In: "title", Match: "Log\tin"}, true},
		{detect.TechRule{In: "title", Match: `^\s*Login - .+ [\d.]+\s*$`}, false},
		{detect.TechRule{In: "title", Match: `\s+Login`}, false},
		{detect.TechRule{In: "header", Key: "server "}, true},
		{detect.TechRule{In: "header", Key: "x:y"}, true},
		{detect.TechRule{In: "header", Key: "x-powered_by.2"}, false},
		{detect.TechRule{In: "cookie", Key: `^a b$`}, true},
		{detect.TechRule{In: "cookie", Key: `^(?:a=b|c;)$`}, true},
		{detect.TechRule{In: "cookie", Key: `(?i)^sess(?: |_)id$`}, false},
		{detect.TechRule{In: "html", Match: "a\tb  c#"}, false},
	} {
		if got := never(c.rule); got != "" != c.bad {
			t.Errorf("%s %q %q: %q", c.rule.In, c.rule.Key, c.rule.Match, got)
		}
	}
}

func TestCaptureBadURL(t *testing.T) {
	if err := capture("../../"+dbPath, t.TempDir(), "x", ":", "nginx", ""); err == nil {
		t.Error("no error")
	}
}

// A saved page expects everything that was seen on it, in the version that
// was seen. With "any version" it would pass whatever a rule reads later on.
func TestCaptureExpectsWhatItSaw(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.27.3")
		w.Header().Set("X-Powered-By", "PHP/8.3.1")
		w.Write([]byte("<title>Welcome</title>"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	if err := capture("../../"+dbPath, dir, "x", srv.URL+"/adfs/ls/", "nginx=*,tomcat=-", "image"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "x.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"nginx": "1.27.3"`, `"php": "8.3.1"`, `"tomcat": "-"`, `"source": "lab:image"`, `"body": "<title>Welcome</title>"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the saved page lacks %s:\n%s", want, b)
		}
	}
	if strings.Contains(string(b), `"adfs"`) {
		t.Errorf("only the address shows AD FS, not the page:\n%s", b)
	}
}

type answers func(*http.Request) (int, string)

func (f answers) RoundTrip(r *http.Request) (*http.Response, error) {
	code, body := f(r)
	return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: r}, nil
}

// TestVerifySaysWhatItCouldNotCheck checks that a source that doesn't answer
// is neither a success nor the end of an earlier record.
func TestVerifySaysWhatItCouldNotCheck(t *testing.T) {
	defer func(c *http.Client) { client = c }(client)
	npm := http.StatusBadGateway
	client = &http.Client{Transport: answers(func(r *http.Request) (int, string) {
		if r.URL.Host == "endoflife.date" {
			var names []string
			for i := range 100 {
				names = append(names, fmt.Sprintf(`{"name": "p%d"}`, i))
			}
			return http.StatusOK, `{"result": [` + strings.Join(names, ",") + `]}`
		}
		return npm, "{}"
	})}
	dir := t.TempDir()
	db, record := filepath.Join(dir, "db.json"), filepath.Join(dir, "verified.json")
	if err := errors.Join(
		os.WriteFile(db, []byte(`{"_meta": {}, "technologies": [{"id": "a", "name": "A", "category": "CMS", "npm": "a-js", "rules": []}]}`), 0o600),
		saveVerified(record, &Verified{NPM: map[string]string{"a-js": "2026-01-02"}})); err != nil {
		t.Fatal(err)
	}
	if err := verify(db, record, true); err == nil || !strings.Contains(err.Error(), "1 check(s) not made") {
		t.Errorf("registry down: %v", err)
	}
	if v, err := loadVerified(record); err != nil || v.NPM["a-js"] != "2026-01-02" {
		t.Errorf("record lost: %+v, %v", v, err)
	}
	npm = http.StatusNotFound
	if err := verify(db, record, true); err == nil || !strings.Contains(err.Error(), "1 failed") {
		t.Errorf("no such package: %v", err)
	}
	npm = http.StatusOK
	if err := verify(db, record, true); err != nil {
		t.Errorf("all well: %v", err)
	}
}

func TestExcerptKeepsUTF8(t *testing.T) {
	body := "/*! lib v1.2.3 © 2026 */" + string(make([]byte, 5000)) + "version:\"1.2.3\"" + string(make([]byte, 5000))
	ex := excerpt(body, "1.2.3")
	if len(ex) >= len(body) || !containsAll(ex, "© 2026", "version:\"1.2.3\"") {
		t.Errorf("excerpt lost content: %d bytes", len(ex))
	}
}

func containsAll(s string, subs ...string) bool {
	for _, x := range subs {
		found := false
		for i := 0; i+len(x) <= len(s); i++ {
			if s[i:i+len(x)] == x {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
