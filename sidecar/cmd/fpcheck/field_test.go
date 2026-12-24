package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/benheise/geophone/sidecar/internal/detect"
)

const testDB = `{"_meta": {}, "technologies": [
 {"id": "bar", "name": "Bar", "category": "CMS", "basis": "field", "implies": ["baz"],
  "rules": [{"in": "html", "match": "bar-widget-(?P<v>\\d+)"}]},
 {"id": "baz", "name": "Baz", "category": "Programming language", "basis": "docs", "rules": []},
 {"id": "foo", "name": "Foo", "category": "Web server", "basis": "docs", "cpe": ["cpe:2.3:a:foo:foo"],
  "rules": [{"in": "header", "key": "Server", "match": "^Foo/(?P<v>[\\d.]+)"},
            {"in": "title", "match": "(?i)Foo (?:Admin|Console)"}]}
]}`

func parseTestDB(t *testing.T) *detect.TechDB {
	t.Helper()
	db, err := detect.ParseTechDB(strings.NewReader(testDB))
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func harEntry(url, server, mimeType, body string) map[string]any {
	headers := []map[string]string{}
	if server != "" {
		headers = append(headers, map[string]string{"name": "Server", "value": server})
	}
	return map[string]any{
		"startedDateTime": "2026-12-12T10:00:00.000Z",
		"request":         map[string]any{"method": "GET", "url": url, "headers": []any{}},
		"response": map[string]any{"status": 200, "headers": headers,
			"content": map[string]any{"size": len(body), "mimeType": mimeType, "text": body}},
	}
}

func TestScanHAR(t *testing.T) {
	db := parseTestDB(t)
	doc := map[string]any{"log": map[string]any{"entries": []any{
		harEntry("https://site.test/", "Foo/2", "text/html", "<p>bar-widget-1</p>"),
		harEntry("https://site.test/a", "Foo/2.4.1", "text/html", "<p>bar-widget-3</p>"),
		harEntry("http://[::1", "", "text/html", ""), // unparsable URL: skipped
	}}}
	b, _ := json.Marshal(doc)
	rep, err := scanHAR(db, bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Entries != 3 || rep.Skipped != 1 {
		t.Errorf("entries %d skipped %d, want 3 and 1", rep.Entries, rep.Skipped)
	}
	got := map[string]harDetection{}
	for _, d := range rep.Detections {
		got[d.ID] = d
	}
	if d := got["foo"]; d.Version != "2.4.1" || d.Hits != 2 || len(d.Versions) != 0 || d.URL != "https://site.test/a" {
		t.Errorf("foo = %+v, want 2.4.1 refined from 2, in 2 responses", d)
	}
	if d := got["bar"]; !reflect.DeepEqual(d.Versions, []string{"1", "3"}) {
		t.Errorf("bar versions = %v, want [1 3]", d.Versions)
	}
	if d := got["baz"]; !d.Implied {
		t.Errorf("baz = %+v, want implied", d)
	}
}

// TestScanHARSaysWhere checks the list by which the field test tells a
// detection on the site from one that it caused itself or that a third party
// made: address, status and kinds of rule.
func TestScanHARSaysWhere(t *testing.T) {
	db, err := detect.ParseTechDB(strings.NewReader(`{"_meta": {}, "technologies": [
	 {"id": "box", "name": "Box", "category": "VPN", "basis": "docs",
	  "rules": [{"in": "url", "match": "/remote/login"}, {"in": "header", "key": "server", "match": "^boxd(?:/(?P<v>[\\d.]+))?"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	entry := func(url string, status int, server string) any {
		e := harEntry(url, server, "text/html", "")
		e["response"].(map[string]any)["status"] = status
		return e
	}
	b, _ := json.Marshal(map[string]any{"log": map[string]any{"entries": []any{
		entry("https://vpn.test/", 200, "boxd/7"),
		entry("https://vpn.test/a", 200, "boxd/7"),
		entry("https://vpn.test/remote/login", 200, "boxd/7"),
		entry("https://vpn.test/remote/login?x=1", 302, ""),
		entry("https://vpn.test/remote/login", 404, "boxd"),
		entry("https://cdn.other.test/x", 200, "boxd/7"),
	}}})
	rep, err := scanHAR(db, bytes.NewReader(b))
	if err != nil || len(rep.Detections) != 1 {
		t.Fatalf("%+v, %v", rep, err)
	}
	d := rep.Detections[0]
	want := []harHit{
		{URL: "https://vpn.test/", Status: 200, In: []string{"header"}, Via: "server: boxd/7", Version: "7", Hits: 2},
		{URL: "https://vpn.test/remote/login", Status: 200, In: []string{"url", "header"}, Via: "server: boxd/7", Version: "7", Hits: 1},
		{URL: "https://vpn.test/remote/login?x=1", Status: 302, In: []string{"url"}, Via: "URL", Hits: 1},
		{URL: "https://vpn.test/remote/login", Status: 404, In: []string{"header"}, Via: "server: boxd", Hits: 1},
		{URL: "https://cdn.other.test/x", Status: 200, In: []string{"header"}, Via: "server: boxd/7", Version: "7", Hits: 1},
	}
	if d.Hits != 6 || !reflect.DeepEqual(d.At, want) {
		t.Errorf("hits %d, at:", d.Hits)
		for _, h := range d.At {
			t.Errorf("  %+v", h)
		}
	}
}

func TestFieldPlan(t *testing.T) {
	p := filepath.Join(t.TempDir(), "db.json")
	if err := os.WriteFile(p, []byte(testDB), 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := fieldPlan(p, "docs", &out); err != nil {
		t.Fatal(err)
	}
	var plan struct{ Techs []planTech }
	if err := json.Unmarshal(out.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	if len(plan.Techs) != 2 || plan.Techs[1].ID != "foo" {
		t.Fatalf("plan = %+v, want baz and foo (docs only)", plan.Techs)
	}
	rules := plan.Techs[1].Rules
	if rules[0].Key != "server" || !reflect.DeepEqual(rules[0].Literals, []string{"Foo/"}) {
		t.Errorf("header rule = %+v, want key server and literal Foo/", rules[0])
	}
	if !reflect.DeepEqual(rules[1].Literals, []string{"foo admin", "foo console"}) {
		t.Errorf("title literals = %v, want one per branch, lower-cased", rules[1].Literals)
	}
}

func TestLintFieldBasis(t *testing.T) {
	db := parseTestDB(t)
	v := &Verified{CPE: map[string]string{"cpe:2.3:a:foo:foo": "2026-12-12"}}
	has := func(problems []string, s string) bool {
		for _, p := range problems {
			if strings.Contains(p, s) {
				return true
			}
		}
		return false
	}
	f := &Field{Techs: map[string]FieldResult{}}
	if p := lint(db, v, f); !has(p, "bar: basis field needs 2") {
		t.Errorf("no field record: %v", p)
	}
	f.Techs["bar"] = FieldResult{Confirmed: 2}
	if p := lint(db, v, f); has(p, "bar:") {
		t.Errorf("2 confirmed hosts should do: %v", p)
	}
	f.Techs["bar"] = FieldResult{Confirmed: 5, FalsePositive: 1}
	if p := lint(db, v, f); !has(p, "bar: basis field needs") {
		t.Errorf("a false positive should block basis field: %v", p)
	}
	f.Techs["gone"] = FieldResult{Confirmed: 1}
	if p := lint(db, v, f); !has(p, "gone: in fingerprints/field.json but not in the database") {
		t.Errorf("stale field record not reported: %v", p)
	}
}

func TestSearchLiterals(t *testing.T) {
	cases := map[string][]string{
		`^Foo/(?P<v>[\d.]+)`:                             {"Foo/"},
		`(?i)Foo (?:Admin|Console)`:                      {"foo admin", "foo console"},
		`/wp-content/plugins/my-plugin/.*\.js`:           {"/wp-content/plugins/my-plugin/"},
		`[Ff]rob ?nicator`:                               {"nicator"},
		`foo[._-]barbaz`:                                 {"barbaz"},
		`[Ff]robnicator v\d`:                             {"frobnicator v"},
		`(?:abc|def)-[0-9]+-(?:ghij|klmn)`:               {"-ghij", "-klmn"},
		`^(?:ECAcc|ECS|ECD) \(`:                          {"ECAcc (", "ECD (", "ECS ("},
		`\d+\.\d+`:                                       nil,
		`(?:a|b|c|d|e)(?:f|g|h|i|j)(?:k|l|m|n)xyz-panel`: {"xyz-panel"},
	}
	for pat, want := range cases {
		if got := searchLiterals(pat); !reflect.DeepEqual(got, want) {
			t.Errorf("searchLiterals(%q) = %q, want %q", pat, got, want)
		}
	}
}
