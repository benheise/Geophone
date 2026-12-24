package runner

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/benheise/geophone/sidecar/internal/detect"
)

func lines(t *testing.T, p string) int {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		n++
	}
	return n
}

func TestSinkDedupe(t *testing.T) {
	dir := t.TempDir()
	f := detect.Finding{Detector: "exposure", Name: "Git Repository Exposed", Host: "https://s.test:443", Key: "/.git/config", MessageID: 3, Risk: detect.High}
	other := f
	other.Host = "https://t.test:443"
	noMsg := f
	noMsg.Key, noMsg.MessageID = "x", 0

	s := NewSink(dir, "Sidecar: ", 60, nil)
	if err := s.SetSession("/home/zap/session/passive-2026-W50.session"); err != nil {
		t.Fatal(err)
	}
	s.Emit(f)
	s.Emit(f) // duplicate
	s.Emit(other)
	s.Emit(noMsg)
	s.Close()
	if n := lines(t, filepath.Join(dir, "findings.jsonl")); n != 3 {
		t.Fatalf("recorded %d, want 3", n)
	}

	// A restart in the same session remembers what was raised.
	s = NewSink(dir, "Sidecar: ", 60, nil)
	s.SetSession("/home/zap/session/passive-2026-W50.session")
	s.Emit(f)
	s.Close()
	if n := lines(t, filepath.Join(dir, "findings.jsonl")); n != 3 {
		t.Fatalf("after restart: %d lines", n)
	}

	// A new session raises it again, and going back to the old one does not.
	s = NewSink(dir, "Sidecar: ", 60, nil)
	s.SetSession("/home/zap/session/passive-2026-W51.session")
	s.Emit(f)
	s.SetSession("/home/zap/session/passive-2026-W50.session")
	s.Emit(f)
	if n := lines(t, filepath.Join(dir, "findings.jsonl")); n != 4 {
		t.Fatalf("new session: %d lines", n)
	}
	// Only the sets of the sessions used last are kept.
	for i := range 20 {
		s.SetSession(fmt.Sprintf("/home/zap/session/other-%d.session", i))
		s.Emit(f)
	}
	s.Close()
	if seen, _ := filepath.Glob(filepath.Join(dir, "seen-*.txt")); len(seen) != sessionsKept {
		t.Errorf("seen files: %v", seen)
	}
	if queues, _ := filepath.Glob(filepath.Join(dir, "alerts-*.jsonl")); len(queues) != sessionsKept {
		t.Errorf("alert queues: %v", queues)
	}
	if st, _ := os.Stat(filepath.Join(dir, "findings.jsonl")); st.Mode().Perm() != 0o600 {
		t.Errorf("findings.jsonl mode %v", st.Mode())
	}
}

func TestAlertText(t *testing.T) {
	s := NewSink("", "Sidecar: ", 60, nil)
	a := s.alertText(detect.Finding{Detector: "tls", Name: "Weak Key", Risk: detect.Medium, Confidence: detect.ConfHigh, MessageID: 9,
		OtherInfo: "leaf RSA 1024-bit", References: []string{"https://a.test", "https://b.test"}, CWE: 326})
	if a.Name != "Sidecar: Weak Key" || a.Risk != 2 || a.Confidence != 3 || a.MessageID != 9 || a.CWE != 326 ||
		a.References != "https://a.test\nhttps://b.test" || a.OtherInfo != "leaf RSA 1024-bit\n\nRaised by geophone-sidecar (tls detector)." {
		t.Errorf("%+v", a)
	}
}

func TestParseOrigins(t *testing.T) {
	// The detector names stay in step with Build.
	c := &Config{FilesDir: "../../fingerprints", Detectors: map[string]bool{"tech": true, "jwt": true, "tls": true}}
	set, err := Build(c)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Message) != 2 || len(set.Origin) != 1 || set.Enrich != nil {
		t.Errorf("message %d, origin %d, enrich %v", len(set.Message), len(set.Origin), set.Enrich != nil)
	}
}
