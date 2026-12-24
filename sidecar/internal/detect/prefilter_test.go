package detect

import (
	"math/rand"
	"strings"
	"testing"
)

// The literal prefilters must never hide a match: wherever a regexp matches,
// its gate has to let it run.
func TestPrefiltersNeverHideAMatch(t *testing.T) {
	gated := map[string]*litRegexp{
		"phpinfo": phpinfoRe, "werkzeug": werkzeugRe, "django": djangoDebugRe, "whoops": whoopsRe, "rails": railsDebugRe,
		"apache": apacheStatusRe, "stub_status": stubStatusRe, "sourcemap": sourceMapRefRe, "openapi": openapiYAMLRe, "sas": sasRe, "jwt": jwtRe,
	}
	for _, c := range cloudRefs {
		gated["cloud "+c.re.String()] = c.re
	}
	for name, re := range gated {
		if len(re.lits) == 0 {
			t.Errorf("%s: no literal found, so its regexp runs on every response", name)
		}
	}
	texts := []string{
		`<title>PHP 8.2.1 - phpinfo()</title>`, `<h1 class="p">PHP Version 8`, `x // Werkzeug Debugger</title>`,
		`The debugger caught an exception in your WSGI application`, `You're seeing this error because you have <code>DEBUG = True</code>`,
		`<title>Whoops! There was an error.</title>`, `Whoops, looks like something went wrong.`, `<title>Action Controller: Exception caught</title>`,
		`<title>Apache Status</title>`, "Active connections: 2 \nserver accepts handled requests", "a\n//# sourceMappingURL=a.js.map\n",
		"openapi: 3.0.1", `swagger: "2.0"`, `https://acct1.blob.core.windows.net/c/b?sig=abcdefghijklmnopqrstuvwxyz`,
		`eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.`, `b.s3.eu-west-1.amazonaws.com`, `s3.amazonaws.com/bucket`, `storage.googleapis.com/bucket`,
		`bucket.storage.googleapis.com`, `acct1.blob.core.windows.net`, `sp.nyc3.digitaloceanspaces.com`, `proj.firebaseio.com`,
		`firebasestorage.googleapis.com/v0/b/proj.appspot.com`,
		`http://db.corp.internal:5432/x`, `wss://user:pw@files.home.arpa/ws`, `ftp://a.b.lan`, `https://x.localdomain/`, `https://wiki.intranet`,
		`ftp://x:ftp://b.internal`, `http://a://c.corp`, `http://example.com/a.local`, "http://us\ner@db.internal http://a.b.internal",
	}
	toks := []string{"://", ".internal", ".local", ".corp", ".lan", ".home.arpa", "http", "https", "ws", "ftp", "@", ":", "/", " ", "\n", `"`, "a", "b-c", ".", "<", ">", "'", "?"}
	r := rand.New(rand.NewSource(1))
	for i := 0; i < 1000; i++ {
		var b strings.Builder
		for j := r.Intn(30); j >= 0; j-- {
			if r.Intn(8) == 0 {
				b.WriteString(texts[r.Intn(len(texts))])
			} else {
				b.WriteString(toks[r.Intn(len(toks))])
			}
		}
		texts = append(texts, b.String())
	}
	for _, text := range texts {
		for name, re := range gated {
			if re.Regexp.MatchString(text) && !re.canMatch(text) {
				t.Fatalf("%s matches %q, but its prefilter skips it", name, text)
			}
		}
		if lower := strings.ToLower(text); internalHostRe.MatchString(lower) && !mayNameInternalHost(lower) {
			t.Fatalf("internalHostRe matches %q, but mayNameInternalHost says it cannot", lower)
		}
	}
}

// sourceMapRef reads only from the first " sourceMappingURL=" on; it must
// find what the regexp finds in the whole script.
func TestSourceMapRef(t *testing.T) {
	bodies := []string{
		"//# sourceMappingURL=a.map", "var a;\n//# sourceMappingURL=a.js.map\n", "var a;\n//@ sourceMappingURL=b.map  \n\nx",
		"x//# sourceMappingURL=not-at-line-start.map", "é//# sourceMappingURL=after-a-wide-rune.map", "\n\n//# sourceMappingURL=c.map",
		"a //# sourceMappingURL=first-is-inline.map\n//# sourceMappingURL=second.map", "/# sourceMappingURL=d.map", " sourceMappingURL=e.map",
		"//#  sourceMappingURL=two-spaces.map", "//# sourceMappingURL=\n", "//# sourceMappingURL=data:application/json;base64,AAAA", "no reference here",
		"\r//# sourceMappingURL=after-cr.map", "//# sourceMappingURL=f.map trailing words", "ab\n//# sourceMappingURL=g.map\t\n\n",
	}
	for _, body := range bodies {
		want := sourceMapRefRe.Regexp.FindStringSubmatch(body)
		got := sourceMapRef(body)
		if len(got) != len(want) || len(got) > 0 && (got[0] != want[0] || got[1] != want[1]) {
			t.Errorf("%q: got %q, the regexp finds %q", body, got, want)
		}
	}
}

// The JSON reading is skipped only when no name the checks look up can be
// in the body; a name written with an escape still counts.
func TestExposureJSONGate(t *testing.T) {
	for body, want := range map[string]bool{
		`{"openapi":"3.0.0","paths":{}}`:      true,
		`{"open\u0061pi":"3.0.0","paths":{}}`: true,
		`{"items":[1,2,3]}`:                   false,
		`{"_links":{}}`:                       true,
		`not json, but it says sources`:       false,
	} {
		eb := &exposureBody{text: body}
		if got := eb.json() != nil; got != want {
			t.Errorf("%s: parsed = %v, want %v", body, got, want)
		}
		if eb.json() != nil != want {
			t.Errorf("%s: the second call disagrees", body)
		}
	}
}
