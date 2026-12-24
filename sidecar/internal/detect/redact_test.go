package detect

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// stored is what findings.jsonl and ZAP get of a finding: all but its key.
func stored(f Finding) string {
	f.Key = ""
	b, err := json.Marshal(f)
	if err != nil {
		return err.Error()
	}
	return string(b)
}

// leaks reports whether s has twelve characters of the secret or more.
func leaks(s, secret string) bool {
	for i := 0; i+12 <= len(secret); i++ {
		if strings.Contains(s, secret[i:i+12]) {
			return true
		}
	}
	return false
}

// everyDetector returns the message detectors in the order of runner.Build.
func everyDetector(t *testing.T) []Detector {
	return []Detector{&TechDetector{DB: loadDB(t)}, &SecretsDetector{Rules: fixtureRules(t), HMACKey: []byte("k")},
		JWTDetector{}, OAuthDetector{}, CORSDetector{}, BigIPDetector{}, ParamsDetector{},
		ExposureDetector{}, ReferencesDetector{}, JSEndpointsDetector{}, FaviconDetector{}}
}

// A secret in a response or a URL must not be in what is stored about the
// message, in whichever finding and field, whole or in part.
func TestNoSecretIsStored(t *testing.T) {
	detectors := everyDetector(t)
	tok := "tok_" + randAlnum(t, 24)
	opaque := randAlnum(t, 40)
	mixed := randAlnum(t, 10) + "/" + randAlnum(t, 10) + "+" + randAlnum(t, 10) + "=="
	token := jwt(map[string]any{"alg": "none"}, map[string]any{"sub": "u1", "password": "x"}, randAlnum(t, 43))
	code := "4/0A" + randAlnum(t, 60)
	sig := randAlnum(t, 43)
	padded := func(n int) string { return strings.Repeat("a", n) }
	type page struct{ url, mime, body string }
	cases := map[string]struct {
		page
		secret string
		finds  string // the detector that has to say something
	}{
		"in a script's endpoint": {page{"https://a.test/app.js", "text/javascript", `fetch("/api/login?key=` + tok + `&v=2")`}, tok, "js-endpoints"},
		"cut by the tech evidence": {page{"https://a.test/", "text/html",
			`<script src="https://maps.googleapis.com/maps/api/js?v=weekly&libraries=places&callback=initMap&language=en&key=` + tok + `"></script>`}, tok, "tech"},
		"cut by the endpoints evidence": {page{"https://a.test/app.js", "text/javascript", `fetch("/api/v1/` + padded(167) + `?k=` + tok + `")`}, tok, "js-endpoints"},
		"in the URL":                    {page{"https://a.test/x?redirect=https://b.test/" + tok, "text/html", "<p>ok</p>"}, tok, "params"},
		"in the URL's path":             {page{"https://a.test/reset/" + tok + "/form?next=/home", "text/html", "<p>ok</p>"}, tok, "params"},
		"OAuth token":                   {page{"https://a.test/cb?access_token=" + opaque + "&next=/home", "text/html", "<p>ok</p>"}, opaque, "oauth"},
		"OAuth token, encoded":          {page{"https://a.test/cb?refresh_token=" + strings.NewReplacer("/", "%2F", "+", "%2B", "=", "%3D").Replace(mixed) + "&next=/home", "text/html", "<p>ok</p>"}, mixed, "oauth"},
		"OAuth code":                    {page{"https://a.test/cb?code=" + strings.ReplaceAll(code, "/", "%2F") + "&state=abc&next=/home", "text/html", "<p>ok</p>"}, code, "params"},
		"JWT in the query":              {page{"https://a.test/x?t=" + token + "&next=/home", "text/html", "<p>ok</p>"}, token, "jwt"},
		"JWT in the path":               {page{"https://a.test/x/" + token + "?next=/home", "text/html", "<p>ok</p>"}, token, "jwt"},
		"JWT in the page":               {page{"https://a.test/app.js", "text/javascript", `fetch("/api/me?t=` + token + `")`}, token, "js-endpoints"},
		"SAS signature": {page{"https://a.test/app.js", "text/javascript",
			`var u = "https://acct01.blob.core.windows.net/c/r.txt?sv=2022-11-02&sp=r&sig=` + sig + `%3D"`}, sig, "js-endpoints"},
		"session in the URL": {page{"https://a.test/x?sid=" + opaque + "&next=/home", "text/html", "<p>ok</p>"}, opaque, "params"},
	}
	for name, c := range cases {
		m := msg(t, c.url, c.mime, nil, c.body)
		var found []Finding
		for _, d := range detectors {
			d.Inspect(t.Context(), m, func(f Finding) { found = append(found, f) })
		}
		saw := false
		for _, f := range found {
			f.Scrub(m.Sensitive)
			saw = saw || f.Detector == c.finds
			if s := stored(f); leaks(s, c.secret) {
				t.Errorf("%s: %q of the %s detector keeps it: %s", name, f.Name, f.Detector, s)
			}
		}
		if !saw {
			t.Errorf("%s: nothing from %s, so this case shows nothing", name, c.finds)
		}
		if s := m.SafeURL(); leaks(s, c.secret) {
			t.Errorf("%s: SafeURL is %s", name, s)
		}
	}
}

func TestSafeURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://a.test/x?token=abc&page=2":                       "https://a.test/x?token=[redacted]&page=2",
		"https://u:p@a.test/x?page=2&API_KEY=abc":                 "https://a.test/x?page=2&API_KEY=[redacted]",
		"https://a.test/x?X-Amz-Signature=0f&X-Amz-Date=20261224": "https://a.test/x?X-Amz-Signature=[redacted]&X-Amz-Date=20261224",
		"https://a.test/x?tokens=5&mytoken=1&page_token=2&token=": "https://a.test/x?tokens=5&mytoken=1&page_token=2&token=",
		"https://a.test/cb?code=abc&state=xyz":                    "https://a.test/cb?code=[redacted]&state=xyz",
		"https://a.test/countries?code=DE":                        "https://a.test/countries?code=DE",
		"https://a.test/x?q=%zz;password=abc":                     "https://a.test/x?q=%zz;password=[redacted]",
		"https://a.test/a%2Fb?q=%C3%A9":                           "https://a.test/a%2Fb?q=%C3%A9",
		"http://[bad":                                             "http://[bad",
	} {
		f := Finding{URL: in}
		if f.Scrub(nil); f.URL != want {
			t.Errorf("%s\n got %s\nwant %s", in, f.URL, want)
		}
	}
}

func TestScrubReachesEverything(t *testing.T) {
	long := "s3cr3t-" + randAlnum(t, 30)
	short := long[:20] // a secret that is the beginning of another
	list := []string{"/a?k=" + long, "/b"}
	f := Finding{
		URL:         "https://a.test/" + long,
		Param:       strings.Repeat("p", 500),
		Evidence:    "x " + Truncate(long, 15) + " y " + Truncate(long, 7) + " z " + Truncate("plain text", 5),
		Description: long + " and " + short,
		OtherInfo:   strings.Repeat("é", 20000),
		Data: map[string]any{"list": list, "deep": map[string]any{"any": []any{long, 5, true, map[string]any{"k": short}}},
			"n": 7, "big": strings.Repeat("A", 1<<20), "key " + long: "v"},
	}
	f.Scrub([]string{short, long, "short"})
	if s := stored(f); leaks(s, long) || strings.Contains(s, long[:7]) {
		t.Errorf("a secret is left in %.600s", s)
	}
	if f.Description != "[redacted] and [redacted]" {
		t.Errorf("description %q", f.Description)
	}
	if !strings.Contains(f.Evidence, "plain…") || strings.Count(f.Evidence, "[redacted]…") != 2 {
		t.Errorf("evidence %q", f.Evidence)
	}
	if f.Data["n"] != 7 || fmt.Sprint(f.Data["list"]) != "[/a?k=[redacted] /b]" {
		t.Errorf("data %.300v", f.Data)
	}
	if list[0] != "/a?k="+long {
		t.Error("Scrub changed the detector's own list")
	}
	if len(f.Param) > 210 || len(f.OtherInfo) > 20010 || len(stored(f)) > 30000 {
		t.Errorf("lengths: param %d, other info %d, all %d", len(f.Param), len(f.OtherInfo), len(stored(f)))
	}
	if strings.ContainsRune(f.OtherInfo, '\uFFFD') || strings.Contains(stored(f), `\ufffd`) {
		t.Error("a character was cut in two")
	}
}
