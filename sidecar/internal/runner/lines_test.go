package runner

import (
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/benheise/geophone/sidecar/internal/detect"
)

// A line that was written in part, on a full disk, doesn't spoil the next.
func TestLinesAfterAFullDisk(t *testing.T) {
	r, w, err := os.Pipe() // which takes only so much when nobody reads
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	l := &lineFile{f: w}
	w.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
	if err := l.write([]byte(strings.Repeat("x", 1<<20) + "\n")); err == nil {
		t.Fatal("the pipe took everything")
	}
	if err := l.write([]byte("no room\n")); err == nil {
		t.Fatal("the pipe took more")
	}
	w.SetWriteDeadline(time.Time{})
	got := make(chan string)
	go func() { b, _ := io.ReadAll(r); got <- string(b) }()
	for _, s := range []string{"second\n", "third\n"} {
		if err := l.write([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	l.close()
	if s := strings.TrimLeft(<-got, "x"); s != "\nsecond\nthird\n" {
		t.Errorf("after the torn line: %q", s)
	}
}

// Each file of a session goes on after a line that a crash cut off.
func TestFilesWithATornLine(t *testing.T) {
	dir := t.TempDir()
	emit := func(names ...string) {
		s := NewSink(dir, "", 60, nil)
		defer s.Close()
		if err := s.SetSession("x"); err != nil {
			t.Fatal(err)
		}
		for _, n := range names {
			s.Emit(detect.Finding{Detector: "d", Host: "h", Name: n})
		}
	}
	emit("a")
	seen, _ := (&Sink{dir: dir}).sessionFiles("x")
	for _, p := range []string{seen, filepath.Join(dir, "findings.jsonl")} {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, append(b, b[:10]...), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	emit("b")
	emit("a", "b")
	if b := findings(dir); strings.Count(b, "\n") != 3 || strings.Count(b, `"name":"a"`) != 1 || strings.Count(b, `"name":"b"`) != 1 {
		t.Errorf("findings.jsonl:\n%s", b)
	}
}

// What could not be written is found again after a restart. The updater can
// go back to a version that takes each line of the seen file for a key.
func TestSeenFile(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "findings.jsonl")
	if err := os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}
	f := detect.Finding{Detector: "d", Host: "https://a.example:443", Name: "N"}
	key := dedupeKey(f)
	seen, _ := (&Sink{dir: dir}).sessionFiles("x")
	for _, want := range []bool{false, true} {
		s := NewSink(dir, "", 60, nil)
		if err := s.SetSession("x"); err != nil {
			t.Fatal(err)
		}
		s.Emit(f)
		s.Close()
		b, err := os.ReadFile(seen)
		if err != nil {
			t.Fatal(err)
		}
		known := false
		for l := range strings.Lines(string(b)) {
			known = known || strings.TrimSuffix(l, "\n") == hex.EncodeToString(key[:])
		}
		if known != want {
			t.Errorf("known: %v, want %v\n%s", known, want, b)
		}
		os.Remove(out) // now it can be written
	}
}
