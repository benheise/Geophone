package enrich

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

// The table must answer every lookup as a map keyed by the ID strings
// would: IDs of unusual forms, IDs listed twice (the later score counts) and
// IDs that are not there.
func TestEPSSTableIsAMap(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	forms := []func() string{
		func() string { return fmt.Sprintf("CVE-%d-%04d", 1999+r.Intn(30), r.Intn(3000)) },
		func() string { return fmt.Sprintf("CVE-%d-%d", 1999+r.Intn(30), r.Intn(3000)) },
		func() string { return fmt.Sprintf("CVE-%d-%07d", 2020+r.Intn(3), r.Intn(50)) },
		func() string { return fmt.Sprintf("CVE-%d-%010d", 2024, r.Intn(50)) },
		func() string { return fmt.Sprintf("CVE-%d-%011d", 2024, r.Intn(50)) }, // too long to pack
		func() string { return fmt.Sprintf("CVE-%d-%dX", 2024, r.Intn(50)) },
		func() string { return fmt.Sprintf("CVE-20%c4-%d", 'A'+r.Intn(3), r.Intn(50)) },
		func() string { return fmt.Sprintf("CVE-%d_%d", 2024, r.Intn(50)) },
		func() string { return "CVE-" + strings.Repeat("9", r.Intn(12)) },
		func() string { return fmt.Sprintf("CVE-%d-", 2024) },
		func() string { return fmt.Sprintf("cve-%d-%04d", 2024, r.Intn(50)) }, // not "CVE-": the feed reader skips it
	}
	var csv strings.Builder
	csv.WriteString("#model_version:v1,score_date:2026-12-01\ncve,epss,percentile\n")
	want := map[string]EPSS{}
	var ids []string
	for i := 0; i < 20000; i++ {
		id := forms[r.Intn(len(forms))]()
		s := EPSS{Score: float64(r.Intn(100000)) / 100000, Percentile: float64(r.Intn(100000)) / 100000}
		fmt.Fprintf(&csv, "%s,%g,%g\n", id, s.Score, s.Percentile)
		ids = append(ids, id)
		if strings.HasPrefix(id, "CVE-") {
			want[id] = s
		}
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte(csv.String()))
	zw.Close()
	got, date, err := parseEPSS(gz.Bytes())
	if err != nil || date != "2026-12-01" {
		t.Fatalf("parseEPSS: %v, date %q", err, date)
	}
	if got.len() != len(want) {
		t.Errorf("%d scores, want %d", got.len(), len(want))
	}
	for i := 0; i < 5000; i++ {
		ids = append(ids, forms[r.Intn(len(forms))]()) // mostly absent
	}
	for _, id := range ids {
		g, gok := got.get(id)
		w, wok := want[id]
		if g != w || gok != wok {
			t.Fatalf("%s: got %v %v, a map gives %v %v", id, g, gok, w, wok)
		}
	}
}
