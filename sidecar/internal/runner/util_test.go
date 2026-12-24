package runner

import (
	"errors"
	"io"
	"net/url"
	"strings"
	"testing"
)

func TestClosedHint(t *testing.T) {
	closed := &url.Error{Op: "Get", URL: "https://zap/JSON/core/view/version/", Err: io.EOF}
	if h := closedHint(closed); !strings.Contains(h, "ZAP_API_ALLOW must include") {
		t.Errorf("closed connection: %q", h)
	}
	if h := closedHint(errors.New("connection refused")); h != "" {
		t.Errorf("another error: %q", h)
	}
}
