package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHealthy(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SIDECAR_DATA_DIR", dir)
	if healthy() == nil {
		t.Error("healthy although ZAP was never read")
	}
	for _, c := range []struct {
		poll string
		age  time.Duration
		ok   bool
	}{
		{"", 0, true},
		{"", 90 * time.Second, true},
		{"", 3 * time.Minute, false},
		{"300", 6 * time.Minute, true}, // the next poll is not even due
		{"300", 12 * time.Minute, false},
		{"soon", 0, false},
	} {
		t.Setenv("SIDECAR_POLL_SECONDS", c.poll)
		at := time.Now().Add(-c.age)
		p := filepath.Join(dir, ".heartbeat")
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
		if err := healthy(); (err == nil) != c.ok {
			t.Errorf("poll %q, read %s ago: %v", c.poll, c.age, err)
		}
	}
}
