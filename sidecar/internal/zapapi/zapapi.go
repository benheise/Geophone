// Package zapapi is a small client for the ZAP API as Geophone serves
// it: HTTPS only, the API key in a header, and a certificate for the name
// "zap" issued by ZAP's root CA, which the launcher shares in the share
// directory together with the key.
package zapapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/benheise/geophone/sidecar/internal/har"
)

// ErrNotExist is ZAP's "does_not_exist" answer.
var ErrNotExist = errors.New("does not exist")

// ErrTooLarge means the answer exceeded the configured maximum.
var ErrTooLarge = errors.New("response larger than SIDECAR_MAX_HAR_MB")

// APIError is any other error ZAP answered with.
type APIError struct {
	Path    string
	Code    string // ZAP's error code, or "HTTP 500" for an answer that has none
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("ZAP API %s: %s (%s)", e.Path, e.Code, e.Message)
}

// Answered reports whether err is something ZAP said about the request, so
// that asking the same again is unlikely to help. Any other error means the
// request did not get through.
func Answered(err error) bool {
	var ae *APIError
	return errors.Is(err, ErrNotExist) || errors.Is(err, ErrTooLarge) || errors.As(err, &ae)
}

type Client struct {
	addr    string // host:port dialled for https://zap/
	keyFile string
	caFile  string
	maxResp int64

	// MaxString cuts each string of a fetched message (its body is one)
	// after this many characters, and its lists (keep). 0: strings are not cut.
	MaxString int

	mu   sync.Mutex
	key  string
	http *http.Client
	// keyRaw and caRaw are the files as loaded.
	keyRaw, caRaw []byte
}

// New makes a client that dials addr (e.g. "zap:8090") for the API.
func New(addr, keyFile, caFile string, maxResponse int64) *Client {
	return &Client{addr: addr, keyFile: keyFile, caFile: caFile, maxResp: maxResponse}
}

// load reads the key and CA from the share directory. They change when the
// launcher regenerates them, so a request that is refused looks at them again
// (reload).
func (c *Client) load() error {
	key, err := os.ReadFile(c.keyFile)
	if err != nil {
		return fmt.Errorf("API key: %w", err)
	}
	pem, err := os.ReadFile(c.caFile)
	if err != nil {
		return fmt.Errorf("ZAP root CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return fmt.Errorf("ZAP root CA: no certificate in %s", c.caFile)
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{
		// Never through a proxy: the request goes to ZAP itself.
		Proxy: nil,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, c.addr)
		},
		TLSClientConfig:     &tls.Config{RootCAs: pool, ServerName: "zap", MinVersion: tls.VersionTLS12},
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     60 * time.Second,
		ForceAttemptHTTP2:   false,
	}
	c.mu.Lock()
	if c.http != nil {
		c.http.CloseIdleConnections()
	}
	c.key = strings.TrimSpace(string(key))
	c.keyRaw, c.caRaw = key, pem
	// Callers bound each request with a context; this is only a backstop.
	c.http = &http.Client{Transport: tr, Timeout: 15 * time.Minute}
	c.mu.Unlock()
	return nil
}

// reload loads the key and CA again if either file has changed, and reports
// whether it did.
func (c *Client) reload() bool {
	key, err1 := os.ReadFile(c.keyFile)
	pem, err2 := os.ReadFile(c.caFile)
	if err1 != nil || err2 != nil {
		return false
	}
	c.mu.Lock()
	same := bytes.Equal(key, c.keyRaw) && bytes.Equal(pem, c.caRaw)
	c.mu.Unlock()
	return !same && c.load() == nil
}

func (c *Client) client() (*http.Client, string, error) {
	c.mu.Lock()
	h, k := c.http, c.key
	c.mu.Unlock()
	if h == nil {
		if err := c.load(); err != nil {
			return nil, "", err
		}
		return c.client()
	}
	return h, k, nil
}

// do sends a request and returns what k says of ZAP's answer. When it fails in
// a way a new key or CA explains, and the launcher has written one, it is sent
// once more. ZAP does not say that a key is wrong: it closes the connection.
func (c *Client) do(ctx context.Context, method, path string, form url.Values, k keep) ([]byte, error) {
	b, err := c.once(ctx, method, path, form, k)
	if err == nil || ctx.Err() != nil {
		return b, err
	}
	var ae *APIError
	if refused := errors.As(err, &ae) && (ae.Code == "bad_api_key" || ae.Code == "HTTP 401" || ae.Code == "HTTP 403"); refused || !Answered(err) {
		if c.reload() {
			return c.once(ctx, method, path, form, k)
		}
	}
	return b, err
}

// send makes the request and returns the response, whose body the caller
// closes.
func (c *Client) send(ctx context.Context, method, path string, form url.Values) (*http.Response, error) {
	h, key, err := c.client()
	if err != nil {
		return nil, err
	}
	var body io.Reader
	u := "https://zap" + path
	if method == http.MethodGet && len(form) > 0 {
		u += "?" + form.Encode()
	} else if len(form) > 0 {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-ZAP-API-Key", key)
	if body != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	return h.Do(req)
}

func (c *Client) once(ctx context.Context, method, path string, form url.Values, k keep) ([]byte, error) {
	resp, err := c.send(ctx, method, path, form)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.ContentLength > c.maxResp {
		return nil, ErrTooLarge
	}
	b, err := readJSON(resp.Body, resp.ContentLength, c.maxResp, k)
	if err != nil {
		return nil, err
	}
	return b, answer(path, resp.StatusCode, b)
}

// answer returns the error in ZAP's answer, if it is one.
func answer(path string, status int, b []byte) error {
	if bytes.HasPrefix(b, []byte(`{"code":`)) {
		var e struct{ Code, Message string }
		if json.Unmarshal(b, &e) == nil {
			if e.Code == "does_not_exist" {
				return ErrNotExist
			}
			return &APIError{Path: path, Code: e.Code, Message: e.Message}
		}
	}
	if status != http.StatusOK {
		return &APIError{Path: path, Code: "HTTP " + strconv.Itoa(status), Message: strings.TrimSpace(string(b[:min(len(b), 200)]))}
	}
	return nil
}

func (c *Client) view(ctx context.Context, path string, q url.Values, out any) error {
	// Nothing the sidecar reads through a view is this long; an alert's text
	// can quote a page.
	b, err := c.do(ctx, http.MethodGet, path, q, keep{chars: 1 << 20})
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

// Version returns ZAP's version.
func (c *Client) Version(ctx context.Context) (string, error) {
	var v struct{ Version string }
	return v.Version, c.view(ctx, "/JSON/core/view/version/", nil, &v)
}

// SessionLocation identifies the current session; it changes on rotation.
func (c *Client) SessionLocation(ctx context.Context) (string, error) {
	var v struct {
		Loc string `json:"sessionLocation"`
	}
	return v.Loc, c.view(ctx, "/JSON/core/view/sessionLocation/", nil, &v)
}

// LastVisibleID is the ID of the newest message in ZAP's history list
// (which leaves out some message types, so newer IDs can exist). ZAP reads
// every message of the session, bodies included, once to count them and once
// to find the last: seconds for a week of browsing, and more on a Raspberry
// Pi. Ask rarely, and give it time.
func (c *Client) LastVisibleID(ctx context.Context) (int, error) {
	var n struct {
		N string `json:"numberOfMessages"`
	}
	if err := c.view(ctx, "/JSON/core/view/numberOfMessages/", nil, &n); err != nil {
		return 0, err
	}
	if n.N == "0" {
		return 0, nil
	}
	var v struct {
		Messages []struct {
			ID string `json:"id"`
		} `json:"messages"`
	}
	// Only the ID is needed, but the view returns whole messages; asking for
	// one keeps it small. ZAP counts them from 1.
	if err := c.view(ctx, "/JSON/core/view/messages/", url.Values{"start": {n.N}, "count": {"1"}}, &v); err != nil {
		return 0, err
	}
	if len(v.Messages) == 0 {
		return 0, nil
	}
	return strconv.Atoi(v.Messages[0].ID)
}

const messageHAR = "/OTHER/core/other/messageHar/"

// maxItems is how many elements of a list in a message are kept: headers,
// and parameters of an address or a form.
const maxItems = 5000

// Exists reports whether ZAP has a message with this ID.
func (c *Client) Exists(ctx context.Context, id int) (bool, error) {
	_, err := c.beginning(ctx, id)
	if errors.Is(err, ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

var startedRe = regexp.MustCompile(`"startedDateTime"\s*:\s*"([^"]*)"`)

// MessageTime returns when a message was sent, which with its ID identifies
// it.
func (c *Client) MessageTime(ctx context.Context, id int) (time.Time, error) {
	b, err := c.beginning(ctx, id)
	if err != nil {
		return time.Time{}, err
	}
	m := startedRe.FindSubmatch(b)
	if m == nil {
		return time.Time{}, &APIError{Path: messageHAR, Code: "no_time", Message: "the answer doesn't begin with the message's time"}
	}
	return har.ParseTime(string(m[1])), nil
}

// beginning returns the first kilobyte of a message as MessageHAR has it. For
// ZAP it is one indexed lookup.
func (c *Client) beginning(ctx context.Context, id int) ([]byte, error) {
	resp, err := c.send(ctx, http.MethodGet, messageHAR, url.Values{"id": {strconv.Itoa(id)}})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<10))
	if err != nil {
		return nil, err
	}
	// The connection can be used again only when the answer is read to its
	// end, which for most messages takes less than a new one.
	io.CopyN(io.Discard, resp.Body, 256<<10)
	return b, answer(messageHAR, resp.StatusCode, b)
}

// MessageHAR fetches one message as a HAR entry.
func (c *Client) MessageHAR(ctx context.Context, id int) (*har.Entry, error) {
	b, err := c.do(ctx, http.MethodGet, messageHAR, url.Values{"id": {strconv.Itoa(id)}}, keep{c.MaxString, maxItems})
	if err != nil {
		return nil, err
	}
	var l har.Log
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, err
	}
	if len(l.Log.Entries) == 0 {
		return nil, ErrNotExist
	}
	return &l.Log.Entries[0], nil
}

// Alert is the part of a ZAP alert the sidecar reads.
type Alert struct {
	ID          string            `json:"id"`
	PluginID    string            `json:"pluginId"`
	Name        string            `json:"name"`
	URL         string            `json:"url"`
	Param       string            `json:"param"`
	Evidence    string            `json:"evidence"`
	MessageID   string            `json:"messageId"`
	Description string            `json:"description"`
	OtherInfo   string            `json:"other"`
	Reference   string            `json:"reference"`
	Tags        map[string]string `json:"tags"`
}

// Alerts lists alerts by position.
func (c *Client) Alerts(ctx context.Context, start, count int) ([]Alert, error) {
	var v struct {
		Alerts []Alert `json:"alerts"`
	}
	err := c.view(ctx, "/JSON/alert/view/alerts/", url.Values{"start": {strconv.Itoa(start)}, "count": {strconv.Itoa(count)}}, &v)
	return v.Alerts, err
}

// NewAlert is what AddAlert raises.
type NewAlert struct {
	MessageID                                                     int
	Name                                                          string
	Risk, Confidence                                              int
	Description, Param, OtherInfo, Solution, References, Evidence string
	CWE, WASC                                                     int
}

// AddAlert raises an alert on a message (ZAP gives it plugin ID -1).
func (c *Client) AddAlert(ctx context.Context, a NewAlert) (string, error) {
	f := url.Values{
		"messageId":    {strconv.Itoa(a.MessageID)},
		"name":         {a.Name},
		"riskId":       {strconv.Itoa(a.Risk)},
		"confidenceId": {strconv.Itoa(a.Confidence)},
		"description":  {a.Description},
		"param":        {a.Param},
		"attack":       {""},
		"otherInfo":    {a.OtherInfo},
		"solution":     {a.Solution},
		"references":   {a.References},
		"evidence":     {a.Evidence},
		"cweId":        {strconv.Itoa(a.CWE)},
		"wascId":       {strconv.Itoa(a.WASC)},
	}
	b, err := c.do(ctx, http.MethodPost, "/JSON/alert/action/addAlert/", f, keep{})
	if err != nil {
		return "", err
	}
	var v struct {
		ID string `json:"addAlert"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return "", err
	}
	return v.ID, nil
}
