package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/benheise/geophone/sidecar/internal/detect"
)

var client = &http.Client{Timeout: 60 * time.Second}

func getJSON(u string, hdr map[string]string, out any) (int, error) {
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "geophone-fpcheck (+https://github.com/benheise/Geophone)")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return 0, err
	}
	if resp.StatusCode != http.StatusOK || out == nil {
		return resp.StatusCode, nil
	}
	return resp.StatusCode, json.Unmarshal(b, out)
}

func verify(dbPath, verifiedPath string, recheck bool) error {
	f, err := os.Open(dbPath)
	if err != nil {
		return err
	}
	db, err := detect.ParseTechDB(f)
	f.Close()
	if err != nil {
		return err
	}
	v, err := loadVerified(verifiedPath)
	if err != nil {
		return err
	}
	today := time.Now().UTC().Format(time.DateOnly)
	var failed []string
	unchecked := 0 // a source did not answer

	// endoflife.date: one list of every product.
	var products struct {
		Result []struct {
			Name    string   `json:"name"`
			Aliases []string `json:"aliases"`
		} `json:"result"`
	}
	if _, err := getJSON("https://endoflife.date/api/v1/products", nil, &products); err != nil {
		return fmt.Errorf("endoflife.date: %w", err)
	}
	slugs := map[string]bool{}
	for _, p := range products.Result {
		slugs[p.Name] = true
	}
	if len(slugs) < 100 {
		return fmt.Errorf("endoflife.date returned only %d products", len(slugs))
	}

	gap := 6500 * time.Millisecond
	hdr := map[string]string{}
	if k := os.Getenv("NVD_API_KEY"); k != "" {
		hdr["apiKey"] = k
		gap = 700 * time.Millisecond
	}
	var last time.Time
	for _, t := range db.Techs {
		for _, c := range t.CPE {
			if v.CPE[c] != "" && !recheck {
				continue
			}
			time.Sleep(time.Until(last.Add(gap)))
			last = time.Now()
			var res struct {
				Total int `json:"totalResults"`
			}
			var code int
			var err error
			for attempt := 0; attempt < 4; attempt++ {
				code, err = getJSON("https://services.nvd.nist.gov/rest/json/cpes/2.0?resultsPerPage=1&cpeMatchString="+url.QueryEscape(c), hdr, &res)
				if code != http.StatusTooManyRequests && code != http.StatusServiceUnavailable {
					break
				}
				time.Sleep(time.Duration(30*(attempt+1)) * time.Second) // NVD's rolling window
			}
			switch {
			case err != nil || code != http.StatusOK:
				fmt.Printf("%s %s: NVD error (HTTP %d, %v)\n", t.ID, c, code, err)
				unchecked++
			case res.Total == 0:
				failed = append(failed, fmt.Sprintf("%s: CPE %s is not in the NVD CPE dictionary", t.ID, c))
				delete(v.CPE, c)
			default:
				v.CPE[c] = today
				fmt.Printf("ok  %s (%d names)\n", c, res.Total)
			}
		}
		if t.EOL != "" && (v.EOL[t.EOL] == "" || recheck) {
			if slugs[t.EOL] {
				v.EOL[t.EOL] = today
			} else {
				failed = append(failed, fmt.Sprintf("%s: endoflife.date has no product %q", t.ID, t.EOL))
				delete(v.EOL, t.EOL)
			}
		}
		if t.NPM != "" && (v.NPM[t.NPM] == "" || recheck) {
			code, err := getJSON("https://registry.npmjs.org/"+strings.Replace(t.NPM, "/", "%2F", 1), map[string]string{"Accept": "application/vnd.npm.install-v1+json"}, nil)
			switch {
			case code == http.StatusOK && err == nil:
				v.NPM[t.NPM] = today
			case code != http.StatusNotFound: // no answer, or one about the registry
				fmt.Printf("%s %s: npm error (HTTP %d, %v)\n", t.ID, t.NPM, code, err)
				unchecked++
			default:
				failed = append(failed, fmt.Sprintf("%s: npm has no package %q (HTTP %d)", t.ID, t.NPM, code))
				delete(v.NPM, t.NPM)
			}
		}
		if err := saveVerified(verifiedPath, v); err != nil {
			return err
		}
	}
	for _, f := range failed {
		fmt.Println("FAIL", f)
	}
	switch {
	case len(failed) > 0:
		return fmt.Errorf("%d failed check(s), %d not made", len(failed), unchecked)
	case unchecked > 0:
		return fmt.Errorf("%d check(s) not made; run it again later", unchecked)
	}
	return nil
}
