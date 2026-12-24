package detect

import (
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// CorpusCase is one captured response with the technologies it must show.
// fingerprints/corpus holds them: npm/ (excerpts of published library files)
// and lab/ (pages from running copies of products).
type CorpusCase struct {
	Source   string              `json:"source"`
	Captured string              `json:"captured"`
	URL      string              `json:"url"`
	Status   int                 `json:"status"`
	Headers  map[string][]string `json:"headers"`
	Body     string              `json:"body"`
	// Expect maps technology IDs to versions: "" for presence only, "*" for
	// any version as long as one is found, "-" for a technology that must not
	// be detected (a false positive the case guards against).
	Expect map[string]string `json:"expect"`
}

// Message turns the case into a message for Fingerprint.
func (c *CorpusCase) Message() (*Message, error) {
	u, err := url.Parse(c.URL)
	if err != nil {
		return nil, err
	}
	h := http.Header{}
	for k, vs := range c.Headers {
		for _, v := range vs {
			h.Add(k, v)
		}
	}
	mt, _, _ := mime.ParseMediaType(h.Get("Content-Type"))
	return &Message{ID: 1, Method: "GET", URL: u, ReqHeader: http.Header{}, Status: c.Status, RespHeader: h, RespBody: []byte(c.Body), MIME: strings.ToLower(mt)}, nil
}

// Check runs the database over the case and describes what's wrong.
//
// Where the address alone shows a technology, the case would pass whatever
// happened to the rules for the page, so that technology has to be detected
// without the address, too.
func (db *TechDB) Check(c *CorpusCase) []string {
	out := db.check(c, c.Expect)
	u, err := url.Parse(c.URL)
	if len(out) > 0 || err != nil {
		return out
	}
	bare, unnamed := *c, *c
	bare.Headers, bare.Body = map[string][]string{"Content-Type": c.Headers["Content-Type"]}, ""
	unnamed.URL = u.Scheme + "://" + u.Host + "/"
	for id, want := range c.Expect {
		one := map[string]string{id: want}
		if want == "-" || len(db.check(&bare, one)) > 0 {
			continue
		}
		for _, p := range db.check(&unnamed, one) {
			out = append(out, p+" once the address is left out")
		}
	}
	sort.Strings(out)
	return out
}

func (db *TechDB) check(c *CorpusCase, expect map[string]string) []string {
	m, err := c.Message()
	if err != nil {
		return []string{err.Error()}
	}
	got := map[string]Detection{}
	for _, d := range db.Fingerprint(m) {
		got[d.Tech.ID] = d
	}
	var out []string
	ids := make([]string, 0, len(expect))
	for id := range expect {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		want := expect[id]
		d, ok := got[id]
		switch {
		case db.Tech(id) == nil:
			out = append(out, fmt.Sprintf("expects unknown technology %q", id))
		case want == "-":
			if ok {
				out = append(out, fmt.Sprintf("%s detected, but must not be", id))
			}
		case !ok:
			out = append(out, fmt.Sprintf("%s not detected", id))
		case want == "*" && d.Version == "":
			out = append(out, fmt.Sprintf("%s detected without a version", id))
		case want != "" && want != "*" && d.Version != want:
			out = append(out, fmt.Sprintf("%s version %q, want %q", id, d.Version, want))
		}
	}
	return out
}

// LoadCorpus reads every case under dir.
func LoadCorpus(dir string) (map[string]*CorpusCase, error) {
	out := map[string]*CorpusCase{}
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".json") {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		var c CorpusCase
		if err := json.Unmarshal(b, &c); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		if len(c.Expect) == 0 {
			return fmt.Errorf("%s: no expectations", p)
		}
		out[p] = &c
		return nil
	})
	return out, err
}
