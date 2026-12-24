package main

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/benheise/geophone/sidecar/internal/detect"
)

func loadDB(p string) (*detect.TechDB, error) { return detect.LoadTechDB(p) }

func runCorpus(dbPath, dir string) ([]string, error) {
	db, err := loadDB(dbPath)
	if err != nil {
		return nil, err
	}
	cases, err := detect.LoadCorpus(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for p, c := range cases {
		for _, f := range db.Check(c) {
			out = append(out, p+": "+f)
		}
	}
	sort.Strings(out)
	fmt.Printf("%d corpus cases\n", len(cases))
	return out, nil
}

func writeCase(dir, name string, c *detect.CorpusCase) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false) // for people to read
	enc.SetIndent("", " ")
	if err := enc.Encode(c); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, name+".json"), b.Bytes(), 0o644)
}

// ------------------------------------------------------------------ npm ---

// Probe names the files of a package whose banner or content shows the
// technology and version, and the versions to check (latest is always
// checked).
type Probe struct {
	Tech     string   `json:"tech"`
	Package  string   `json:"package"`
	Files    []string `json:"files"`
	Versions []string `json:"versions,omitempty"`
	// Shows is for a file that names another version than its package's, as
	// a banner a release behind does: package version -> what the file says.
	Shows map[string]string `json:"shows,omitempty"`
	// NoVersion is for files that don't say which version they are: only the
	// technology is expected.
	NoVersion bool `json:"no_version,omitempty"`
}

// maxBody is as much of a body as the sidecar takes (SIDECAR_MAX_BODY_MB).
const maxBody = 4 << 20

func loadProbes(p string) ([]Probe, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var probes []Probe
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&probes); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	return probes, nil
}

type packument struct {
	DistTags map[string]string `json:"dist-tags"`
	Versions map[string]struct {
		License json.RawMessage `json:"license"`
		Dist    struct {
			Tarball string `json:"tarball"`
		} `json:"dist"`
	} `json:"versions"`
}

// permissive lists the licences whose files may be excerpted into the
// corpus (an Apache-2.0 repository). Others are still checked, not stored.
var permissive = regexp.MustCompile(`^\(?(?:MIT|ISC|BSD-[23]-Clause|Apache-2\.0|0BSD|MPL-2\.0|CC0-1\.0|Unlicense)(?: OR (?:MIT|ISC|BSD-[23]-Clause|Apache-2\.0|MPL-2\.0|GPL-[23]\.0(?:-only|-or-later)?))*\)?$`)

func licenseOf(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var o struct{ Type string }
	json.Unmarshal(raw, &o)
	return o.Type
}

func fetchFiles(tarball string, want map[string]bool) (map[string][]byte, error) {
	resp, err := client.Get(tarball)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", tarball, resp.StatusCode)
	}
	zr, err := gzip.NewReader(resp.Body)
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(zr)
	out := map[string][]byte{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		// Tarballs put files under package/ (sometimes another top directory).
		name := h.Name
		if i := strings.IndexByte(name, '/'); i >= 0 {
			name = name[i+1:]
		}
		if want[name] {
			b, err := io.ReadAll(io.LimitReader(tr, 32<<20))
			if err != nil {
				return nil, err
			}
			out[name] = b
		}
	}
	return out, nil
}

// excerpt keeps the start of a file and the text around each occurrence of
// what (its version, or the text that a rule matched), enough for the rules to
// match again in the corpus test.
func excerpt(body, what string) string {
	const head, around = 1500, 400
	if len(body) <= head+2*around {
		return body
	}
	keep := make([]bool, len(body))
	for i := 0; i < head && i < len(body); i++ {
		keep[i] = true
	}
	for _, loc := range regexp.MustCompile(regexp.QuoteMeta(what)).FindAllStringIndex(body, 20) {
		for i := max(0, loc[0]-around); i < min(len(body), loc[1]+around); i++ {
			keep[i] = true
		}
	}
	var b strings.Builder
	gap := false
	for i := 0; i < len(body); i++ { // bytes, not runes
		if keep[i] {
			if gap {
				b.WriteString("\n/* … */\n")
				gap = false
			}
			b.WriteByte(body[i])
		} else {
			gap = true
		}
	}
	return b.String()
}

func mimeFor(file string) string {
	switch path.Ext(file) {
	case ".css":
		return "text/css"
	case ".mjs", ".js":
		return "application/javascript"
	}
	return "text/plain"
}

func npmProbes(dbPath, probesPath, outDir, only string) error {
	db, err := loadDB(dbPath)
	if err != nil {
		return err
	}
	probes, err := loadProbes(probesPath)
	if err != nil {
		return err
	}
	sel := map[string]bool{}
	for _, id := range strings.Split(only, ",") {
		if id != "" {
			sel[id] = true
		}
	}
	today := time.Now().UTC().Format(time.DateOnly)
	failures := 0
	for _, p := range probes {
		if len(sel) > 0 && !sel[p.Tech] {
			continue
		}
		if db.Tech(p.Tech) == nil {
			return fmt.Errorf("probe for unknown technology %q", p.Tech)
		}
		var pk packument
		if code, err := getJSON("https://registry.npmjs.org/"+strings.Replace(p.Package, "/", "%2F", 1), nil, &pk); err != nil || code != http.StatusOK {
			return fmt.Errorf("%s: registry HTTP %d %v", p.Package, code, err)
		}
		versions := append([]string{pk.DistTags["latest"]}, p.Versions...)
		for _, ver := range versions {
			info, ok := pk.Versions[ver]
			if !ok {
				fmt.Printf("FAIL %s@%s: no such version\n", p.Package, ver)
				failures++
				continue
			}
			want := map[string]bool{}
			for _, f := range p.Files {
				want[f] = true
			}
			files, err := fetchFiles(info.Dist.Tarball, want)
			if err != nil {
				return err
			}
			for _, f := range p.Files {
				body, ok := files[f]
				if !ok {
					fmt.Printf("skip %s@%s: no %s\n", p.Package, ver, f)
					continue
				}
				shown := ver
				if s := p.Shows[ver]; s != "" {
					shown = s
				}
				if p.NoVersion {
					shown = ""
				}
				c := &detect.CorpusCase{
					Source: "npm:" + p.Package + "@" + ver + " " + f, Captured: today,
					URL: "https://static.example/" + path.Base(f), Status: 200,
					Headers: map[string][]string{"Content-Type": {mimeFor(f)}},
					Body:    string(body[:min(len(body), maxBody)]), Expect: map[string]string{p.Tech: shown},
				}
				problems := db.Check(c)
				if keep := cmp.Or(shown, matched(db, c, p.Tech)); keep != "" {
					c.Body = excerpt(c.Body, keep)
				}
				if len(problems) == 0 {
					problems = db.Check(c)
					if len(problems) > 0 {
						problems = append(problems, "(on the excerpt only)")
					}
				}
				if len(problems) > 0 {
					fmt.Printf("FAIL %s@%s %s: %s\n", p.Package, ver, f, strings.Join(problems, "; "))
					failures++
					continue
				}
				name := strings.NewReplacer("@", "", "/", "_").Replace(p.Package) + "-" + ver + "-" + strings.ReplaceAll(path.Base(f), ".", "_")
				if lic := licenseOf(info.License); !permissive.MatchString(lic) {
					os.Remove(filepath.Join(outDir, name+".json"))
					fmt.Printf("ok   %s@%s %s (licence %q: checked, not stored)\n", p.Package, ver, f, lic)
					continue
				}
				if err := writeCase(outDir, name, c); err != nil {
					return err
				}
				fmt.Printf("ok   %s@%s %s\n", p.Package, ver, f)
			}
		}
	}
	if failures > 0 {
		return fmt.Errorf("%d probe failure(s)", failures)
	}
	return nil
}

// matched returns the start of the text by which a rule for bodies knew the
// technology, or "".
func matched(db *detect.TechDB, c *detect.CorpusCase, id string) string {
	m, err := c.Message()
	if err != nil {
		return ""
	}
	m.URL = &url.URL{Scheme: "https", Host: "static.example", Path: "/"} // not by the file's name
	for _, d := range db.Fingerprint(m) {
		if _, text, ok := strings.Cut(d.Via, ": "); ok && d.Tech.ID == id && !d.Implied {
			return text[:min(len(text), 40)]
		}
	}
	return ""
}

// -------------------------------------------------------------- capture ---

func parseExpect(s string) (map[string]string, error) {
	out := map[string]string{}
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		id, ver, _ := strings.Cut(item, "=")
		out[id] = ver
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("-expect is empty")
	}
	return out, nil
}

func capture(dbPath, outDir, name, u, expect, source string) error {
	if name == "" || u == "" {
		return fmt.Errorf("-name and -url are required")
	}
	db, err := loadDB(dbPath)
	if err != nil {
		return err
	}
	exp, err := parseExpect(expect)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
	noRedirect := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := noRedirect.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return fmt.Errorf("%s: %w", u, err)
	}
	hdr := map[string][]string{}
	for k, v := range resp.Header {
		switch strings.ToLower(k) {
		case "date", "expires", "last-modified", "etag", "content-length":
			continue // volatile or wrong after trimming
		}
		hdr[k] = v
	}
	c := &detect.CorpusCase{Source: "lab:" + source, Captured: time.Now().UTC().Format(time.DateOnly), URL: u, Status: resp.StatusCode, Headers: hdr, Body: string(body), Expect: exp}
	// Keep fixtures small: the first 48 KiB is where products identify
	// themselves.
	if len(c.Body) > 48<<10 {
		c.Body = c.Body[:48<<10]
	}
	m, err := c.Message()
	if err != nil {
		return err
	}
	var seen []string
	for _, d := range db.Fingerprint(m) {
		seen = append(seen, d.Tech.ID+"="+d.Version)
	}
	if problems := db.Check(c); len(problems) > 0 {
		return fmt.Errorf("%s: %s (detected: %s)", name, strings.Join(problems, "; "), strings.Join(seen, ", "))
	}
	// From here on the page has to show all that it showed now.
	for _, d := range db.Fingerprint(m) {
		want, asked := c.Expect[d.Tech.ID]
		if (asked && want != "*") || (!asked && d.Implied) {
			continue
		}
		c.Expect[d.Tech.ID] = d.Version
		if len(db.Check(c)) > 0 { // only the address shows it
			delete(c.Expect, d.Tech.ID)
		}
	}
	if err := writeCase(outDir, name, c); err != nil {
		return err
	}
	fmt.Printf("ok   %s: %s\n", name, strings.Join(seen, ", "))
	return nil
}

func show(dbPath string, files []string) error {
	db, err := loadDB(dbPath)
	if err != nil {
		return err
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		var c detect.CorpusCase
		if err := json.Unmarshal(b, &c); err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		m, err := c.Message()
		if err != nil {
			return err
		}
		var out []string
		for _, d := range db.Fingerprint(m) {
			s := d.Tech.ID
			if d.Version != "" {
				s += "=" + d.Version
			}
			if d.Implied {
				s += "(implied)"
			}
			out = append(out, s)
		}
		fmt.Printf("%s: %s\n", strings.TrimSuffix(path.Base(f), ".json"), strings.Join(out, " "))
	}
	return nil
}
