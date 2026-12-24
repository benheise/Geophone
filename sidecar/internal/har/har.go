// Package har turns HAR entries (ZAP's messageHar output, or a HAR file
// exported from a browser) into the messages the detectors inspect.
package har

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/benheise/geophone/sidecar/internal/detect"
)

type nv struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Entry is one HAR entry, with ZAP's extra fields.
type Entry struct {
	Started string `json:"startedDateTime"`
	Request struct {
		Method   string `json:"method"`
		URL      string `json:"url"`
		Headers  []nv   `json:"headers"`
		PostData *struct {
			MimeType string `json:"mimeType"`
			Text     string `json:"text"`
		} `json:"postData"`
	} `json:"request"`
	Response struct {
		Status  int  `json:"status"`
		Headers []nv `json:"headers"`
		Content struct {
			Size     int64  `json:"size"`
			MimeType string `json:"mimeType"`
			Text     string `json:"text"`
			Encoding string `json:"encoding"`
		} `json:"content"`
	} `json:"response"`
	ZAPID   json.RawMessage `json:"_zapMessageId"`
	ZAPType json.RawMessage `json:"_zapMessageType"`
}

// Log is a HAR document.
type Log struct {
	Log struct {
		Entries []Entry `json:"entries"`
	} `json:"log"`
}

func rawInt(r json.RawMessage) int {
	s := strings.Trim(string(r), `"`)
	n, _ := strconv.Atoi(s)
	return n
}

// ZAP returns ZAP's history ID and type for the entry (0, -1 if absent).
func (e *Entry) ZAP() (id, typ int) {
	if len(e.ZAPType) == 0 {
		return rawInt(e.ZAPID), -1
	}
	return rawInt(e.ZAPID), rawInt(e.ZAPType)
}

// Time is when the request was sent (zero when the entry doesn't say).
func (e *Entry) Time() time.Time { return ParseTime(e.Started) }

// ParseTime reads a HAR's time, or returns the zero time.
func ParseTime(s string) time.Time {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.000-07:00"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

func headers(list []nv) http.Header {
	h := http.Header{}
	for _, x := range list {
		h.Add(x.Name, x.Value)
	}
	return h
}

// MaxString is how many characters of a body Message needs to make maxBody
// bytes: base64 takes four for three.
func MaxString(maxBody int) int { return (maxBody/3 + 1) * 4 }

// Message converts an entry. Request and response bodies longer than maxBody
// are cut (the detectors look at the start of a body only).
func (e *Entry) Message(maxBody int) (*detect.Message, error) {
	u, err := url.Parse(e.Request.URL)
	if err != nil {
		return nil, fmt.Errorf("url: %w", err)
	}
	m := &detect.Message{
		Time:       e.Time(),
		Method:     e.Request.Method,
		URL:        u,
		ReqHeader:  headers(e.Request.Headers),
		Status:     e.Response.Status,
		RespHeader: headers(e.Response.Headers),
	}
	m.ID, _ = e.ZAP()
	if pd := e.Request.PostData; pd != nil {
		m.ReqBody = []byte(pd.Text[:min(len(pd.Text), maxBody)])
	}
	c := e.Response.Content
	text := c.Text
	if strings.EqualFold(c.Encoding, "base64") {
		// Decode no more than needed.
		if limit := MaxString(maxBody); len(text) > limit {
			text = text[:limit]
		}
		b, err := base64.StdEncoding.DecodeString(text)
		if err != nil {
			// A cut in the middle of padding is fine; anything else isn't.
			if ce, ok := err.(base64.CorruptInputError); ok && int(ce) > 0 {
				b, _ = base64.StdEncoding.DecodeString(text[:int(ce)/4*4])
			} else {
				return nil, fmt.Errorf("body: %w", err)
			}
		}
		m.RespBody = b
	} else {
		m.RespBody = []byte(text[:min(len(text), maxBody)])
	}
	if len(m.RespBody) > maxBody {
		m.RespBody = m.RespBody[:maxBody]
	}
	mt := c.MimeType
	if mt == "" {
		mt = m.RespHeader.Get("Content-Type")
	}
	if parsed, _, err := mime.ParseMediaType(mt); err == nil {
		m.MIME = strings.ToLower(parsed)
	} else {
		m.MIME = strings.ToLower(strings.TrimSpace(strings.Split(mt, ";")[0]))
	}
	return m, nil
}
