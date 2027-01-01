package runner

import "testing"

func TestBuildTephra(t *testing.T) {
	s, err := Build(&Config{Detectors: map[string]bool{"tephra": true}})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Message) != 1 || s.Message[0].Name() != "tephra" {
		t.Errorf("detectors: %v", s.Message)
	}
	s, err = Build(&Config{Detectors: map[string]bool{"jwt": true}})
	if err != nil || len(s.Message) != 1 || s.Message[0].Name() != "jwt" {
		t.Errorf("without it: %v, %v", s.Message, err)
	}
}
