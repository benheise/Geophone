package zapapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

// client returns one whose requests go to handler.
func client(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	srv, caPEM, _, _ := fakeZAP(t, "zap")
	srv.Config.Handler = handler
	dir := t.TempDir()
	for name, b := range map[string][]byte{"k": []byte("k1"), "ca": caPEM} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return New(strings.TrimPrefix(srv.URL, "https://"), filepath.Join(dir, "k"), filepath.Join(dir, "ca"), 1<<20)
}

// ZAP does not say that the key is wrong: it closes the connection. The
// client must look for a new key then too.
func TestNewKeyAfterAClosedConnection(t *testing.T) {
	var tries atomic.Int32
	c := client(t, func(w http.ResponseWriter, r *http.Request) {
		tries.Add(1)
		if r.Header.Get("X-ZAP-API-Key") != "k2" {
			panic(http.ErrAbortHandler)
		}
		io.WriteString(w, `{"version":"2.17.1"}`)
	})
	if _, err := c.Version(t.Context()); err == nil || Answered(err) {
		t.Fatalf("with the old key: %v", err)
	}
	if err := os.WriteFile(c.keyFile, []byte("k2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if v, err := c.Version(t.Context()); err != nil || v != "2.17.1" {
		t.Errorf("with a new key: %q, %v", v, err)
	}
	tries.Store(0)
	if _, err := c.Version(t.Context()); err != nil || tries.Load() != 1 {
		t.Errorf("afterwards: %d requests, %v", tries.Load(), err)
	}
}

// What a page says must not look like ZAP's own errors, and a message is
// fetched once.
func TestPageTextIsNotAnError(t *testing.T) {
	var tries atomic.Int32
	page := `{"code":"bad_api_key"} does_not_exist`
	c := client(t, func(w http.ResponseWriter, _ *http.Request) {
		tries.Add(1)
		b, _ := json.Marshal(page)
		fmt.Fprintf(w, `{"log":{"entries":[{"request":{"method":"GET","url":"http://t/"},"response":{"status":200,"content":{"text":%s}},"_zapMessageId":"1","_zapMessageType":"1"}]}}`, b)
	})
	e, err := c.MessageHAR(t.Context(), 1)
	if err != nil || e.Response.Content.Text != page || tries.Load() != 1 {
		t.Errorf("%d requests, %v, %+v", tries.Load(), err, e)
	}
	if ok, err := c.Exists(t.Context(), 1); !ok || err != nil {
		t.Errorf("Exists: %v, %v", ok, err)
	}
}

func TestErrors(t *testing.T) {
	var status int
	var body string
	c := client(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		io.WriteString(w, body)
	})
	for _, x := range []struct {
		status   int
		body     string
		missing  bool
		answered bool
		text     string
	}{
		{200, `{"code":"does_not_exist","message":"Does Not Exist"}`, true, true, "does not exist"},
		{400, `{"code":"does_not_exist","message":"Does Not Exist"}`, true, true, "does not exist"},
		{500, `{"code":"internal_error","message":"Internal Error"}`, false, true, "internal_error (Internal Error)"},
		{502, "Bad Gateway", false, true, "HTTP 502 (Bad Gateway)"},
	} {
		status, body = x.status, x.body
		_, err := c.MessageHAR(t.Context(), 1)
		if err == nil || errors.Is(err, ErrNotExist) != x.missing || Answered(err) != x.answered || !strings.Contains(err.Error(), x.text) {
			t.Errorf("%d %s: %v", x.status, x.body, err)
		}
		ok, err := c.Exists(t.Context(), 1)
		if ok || (err == nil) != x.missing {
			t.Errorf("%d %s: Exists %v, %v", x.status, x.body, ok, err)
		}
	}
	status, body = 200, strings.Repeat("x", 2<<20)
	if _, err := c.MessageHAR(t.Context(), 1); !errors.Is(err, ErrTooLarge) || !Answered(err) {
		t.Errorf("too large: %v", err)
	}
}

// ZAP counts the messages in its list from 1.
func TestLastVisibleID(t *testing.T) {
	ids := []int{1, 2, 90}
	c := client(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/JSON/core/view/numberOfMessages/":
			fmt.Fprintf(w, `{"numberOfMessages":"%d"}`, len(ids))
		case "/JSON/core/view/messages/":
			start, _ := strconv.Atoi(r.URL.Query().Get("start"))
			fmt.Fprintf(w, `{"messages":[{"id":"%d"}]}`, ids[max(start, 1)-1])
		}
	})
	for len(ids) > 0 {
		want := ids[len(ids)-1]
		if id, err := c.LastVisibleID(t.Context()); id != want || err != nil {
			t.Errorf("last of %v: %d, %v", ids, id, err)
		}
		ids = ids[:len(ids)-1]
	}
	if id, err := c.LastVisibleID(t.Context()); id != 0 || err != nil {
		t.Errorf("of none: %d, %v", id, err)
	}
}

// Long strings of a message are cut while it is read.
func TestMessageStringsAreCut(t *testing.T) {
	c := client(t, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"log":{"entries":[{"request":{"method":"GET","url":"http://t/"},"response":{"status":200,"content":{"text":%q}},"_zapMessageId":"5","_zapMessageType":"1"}]}}`,
			strings.Repeat("a", 5000))
	})
	c.MaxString = 1000
	e, err := c.MessageHAR(t.Context(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if id, _ := e.ZAP(); id != 5 || len(e.Response.Content.Text) != 1000 {
		t.Errorf("message %d with %d characters", id, len(e.Response.Content.Text))
	}
}
