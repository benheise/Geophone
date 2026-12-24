package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/benheise/geophone/sidecar/internal/detect"
	"github.com/benheise/geophone/sidecar/internal/enrich"
	"github.com/benheise/geophone/sidecar/internal/zapapi"
)

// How the sidecar follows ZAP. ZAP's API has no way to ask for what is new:
// its lists read and compare every record of the session on each call, which
// takes seconds of ZAP's time after some days of browsing. So messages are
// asked for one at a time by ID, which is a single indexed lookup, and the
// lists only now and then (pacer).

// ---------------------------------------------------------------- state --

// position is how far one ZAP session has been read.
type position struct {
	Session string `json:"session"`
	LastID  int    `json:"last_message_id"`
	// NextAlert is the lowest alert ID not read yet, and AlertOffset how many
	// alerts ZAP's list has before it.
	NextAlert   int `json:"next_alert_id"`
	AlertOffset int `json:"alert_offset"`
	// Feeds says which KEV and EPSS data the alerts were compared with.
	Feeds string `json:"feeds,omitempty"`
	// Marks are the first message and the last few, to recognise the history
	// by (checkHistory).
	Marks []mark `json:"marks,omitempty"`
	// Begun is how often the message after LastID was begun, and AlertBegun
	// how often the alert NextAlert was, without an end (begin).
	Begun      int `json:"begun,omitempty"`
	AlertBegun int `json:"alert_begun,omitempty"`
	// Later says that an alert had to be left for later (inspectAlert).
	Later bool `json:"alerts_later,omitempty"`
}

// mark is a message's ID and time (Unix milliseconds).
type mark struct {
	ID int   `json:"id"`
	At int64 `json:"at"`
}

const marksKept = 9

func (p *position) mark(id int, at time.Time) {
	if len(p.Marks) >= marksKept {
		p.Marks = slices.Delete(p.Marks, 1, 2)
	}
	p.Marks = append(p.Marks, mark{id, at.UnixMilli()})
}

// past moves the position to after a message.
func (p *position) past(id int) { p.LastID, p.Begun = id, 0 }

// rewind has the alerts read from the first one again.
func (p *position) rewind() { p.NextAlert, p.AlertOffset, p.AlertBegun, p.Later = 0, 0, 0, false }

// state is what state.json holds.
type state struct {
	position
	OriginsInode uint64 `json:"origins_inode,omitempty"`
	OriginsOff   int64  `json:"origins_offset"`
	// Earlier are the positions in other sessions, the last one used first.
	Earlier []position `json:"earlier,omitempty"`
}

func (r *Runner) loadState() {
	b, err := os.ReadFile(filepath.Join(r.c.DataDir, "state.json"))
	if err == nil {
		err = json.Unmarshal(b, &r.st)
	}
	if err != nil && !os.IsNotExist(err) {
		log.Printf("state.json: %v; starting over", err)
		r.st = state{}
	}
}

// saveState writes state.json if the state has changed since this process
// last wrote it: a poll that found nothing new writes nothing.
func (r *Runner) saveState() {
	b, _ := json.Marshal(r.st)
	if string(b) == r.saved {
		return
	}
	p := filepath.Join(r.c.DataDir, "state.json")
	err := os.WriteFile(p+".tmp", b, 0o600)
	if err == nil {
		err = os.Rename(p+".tmp", p)
	}
	if err != nil {
		r.stateTrouble.log("WARNING: the position in ZAP's history can't be saved, and would be lost in a restart: %v", err)
		return
	}
	r.saved = string(b)
}

// ------------------------------------------------------------- sessions --

// openSession goes to ZAP's current session: to where it was left, when it
// was read before.
func (r *Runner) openSession(loc string) {
	if loc != r.st.Session {
		if r.st.LastID > 0 {
			r.st.Earlier = slices.Insert(r.st.Earlier, 0, r.st.position)
		}
		was := r.st.Session
		r.st.position = position{Session: loc}
		for i, p := range r.st.Earlier {
			if p.Session == loc {
				r.st.position = p
				r.st.Earlier = slices.Delete(r.st.Earlier, i, i+1)
				break
			}
		}
		r.st.Earlier = r.st.Earlier[:min(len(r.st.Earlier), sessionsKept-1)]
		switch {
		case r.st.LastID > 0:
			log.Printf("ZAP session changed to %s; going on after message %d", loc, r.st.LastID)
		case was != "":
			log.Printf("ZAP session changed to %s; starting over in it", loc)
		}
	}
	r.opened, r.checked = true, false
	r.newHistory()
	if err := r.sink.SetSession(loc); err != nil {
		log.Printf("WARNING: what was found in this session can't be kept in %s: %s", r.c.DataDir, oneLine(err))
	}
}

// newHistory forgets what refers to messages of another history, and that
// versions were looked up in it.
func (r *Runner) newHistory() {
	r.hosts = map[string]hostMsg{}
	r.unreadable, r.readable = 0, 0
	r.careful = r.st.LastID + perPoll
	r.gate.reset()
}

// checkHistory makes sure that the position is one in the history ZAP has.
// It need not be, although the session's location is the same: that of a
// temporary session (ZAP_SESSION=none) is always empty, and a session can be
// made anew under its old name. Message IDs then start at 1 again, and the
// one after the last would not come for a long time. ZAP can also lose its
// last writes when it is killed.
func (r *Runner) checkHistory(ctx context.Context) error {
	p := &r.st.position
	if p.LastID == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if len(p.Marks) == 0 {
		// Written by an earlier version, or nothing but placeholders so far.
		ok, err := r.api.Exists(ctx, p.LastID)
		if err != nil && !zapapi.Answered(err) {
			return err
		}
		if !ok && err == nil {
			// Perhaps the same history without that message: what was found
			// in it stays known.
			log.Printf("message %d is not in ZAP's history; reading it from the start", p.LastID)
			*p = position{Session: p.Session}
		}
		return nil
	}
	for i := len(p.Marks) - 1; i >= 0; i-- {
		e, err := r.api.MessageHAR(ctx, p.Marks[i].ID)
		switch {
		case errors.Is(err, zapapi.ErrNotExist):
			continue
		case err != nil && !zapapi.Answered(err):
			return err
		case err != nil:
			return nil // ZAP has the message, and can't show it now
		case e.Time().UnixMilli() != p.Marks[i].At:
			continue
		}
		if i < len(p.Marks)-1 {
			log.Printf("message %d is not in ZAP's history; reading it from message %d", p.LastID, p.Marks[i].ID)
			p.past(p.Marks[i].ID)
			p.Marks = p.Marks[:i+1]
		}
		return nil
	}
	log.Printf("ZAP has a new history in the same session; starting over in it")
	*p = position{Session: p.Session}
	r.newHistory()
	if err := r.sink.Forget(); err != nil {
		log.Printf("WARNING: what was found in this session can't be kept in %s: %s", r.c.DataDir, oneLine(err))
	}
	return nil
}

// ------------------------------------------------------------- messages --

// listTimeout is how long ZAP may take to go through its messages or alerts.
const listTimeout = 5 * time.Minute

// ahead are the distances at which laterMessage looks for a message.
var ahead = []int{1, 2, 3, 4, 5, 6, 7, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536}

// laterMessage returns the ID of a message after id, which is the first one
// missing, or 0 when there seems to be none.
//
// Live, ZAP uses every ID. But when it closes a session it deletes the
// placeholders its site tree has among the messages, and when it opens the
// session again it adds as many new ones at the end: a gap can be as long as
// the site tree, and what follows it is as long again. So it is enough to
// look at the next few IDs and then at ever greater distances. Should that
// miss something, the list of messages has it.
func (r *Runner) laterMessage(ctx context.Context, id int) (int, error) {
	if r.look.due() {
		start := time.Now()
		for _, d := range ahead {
			ok, err := r.api.Exists(ctx, id+d)
			if err != nil && !zapapi.Answered(err) {
				return 0, err
			}
			if ok {
				r.look.asked(time.Since(start), true)
				return id + d, nil
			}
		}
		r.look.asked(time.Since(start), false)
	}
	if r.list.due() {
		ctx, cancel := context.WithTimeout(ctx, listTimeout)
		defer cancel()
		start := time.Now()
		last, err := r.api.LastVisibleID(ctx)
		r.list.asked(time.Since(start), last > id)
		if err != nil {
			return 0, fmt.Errorf("list of messages: %w", err)
		}
		if last > id {
			return last, nil
		}
	}
	return 0, nil
}

// skippable reports whether it is only this message that ZAP can't give:
// after five tries, and if ZAP can give a later one. Then those after it must
// not wait for ever. Where there are many such messages in a row, each is
// tried once.
func (r *Runner) skippable(ctx context.Context, id int) bool {
	r.unreadable++
	if r.unreadable < 5 && r.readable <= id {
		return false
	}
	can := func(id int) bool {
		ok, err := r.api.Exists(ctx, id)
		return ok && err == nil
	}
	if r.readable > id && can(r.readable) {
		return true
	}
	r.readable = 0
	if !r.look.due() {
		return false
	}
	start := time.Now()
	for _, d := range ahead {
		if can(id + d) {
			r.readable = id + d
			break
		}
	}
	r.look.asked(time.Since(start), r.readable > 0)
	if r.readable == 0 && r.list.due() {
		start := time.Now()
		last, err := r.api.LastVisibleID(ctx)
		if err == nil && last > id && can(last) {
			r.readable = last
		}
		r.list.asked(time.Since(start), r.readable > 0)
	}
	return r.readable > 0
}

// perPoll is how many messages are read in one poll.
const perPoll = 1000

// begin records in state.json that the detectors are about to read something,
// and reports whether they should. *begun is where the position counts that.
//
// What exhausts the memory in them does so each time it is read, and would
// end the sidecar at every start. But a power cut ends it, too, or a want of
// memory elsewhere. So what the sidecar was reading when it ended is read once
// more after the restart, and left out if that ends it again.
func (r *Runner) begin(begun *int, what string) bool {
	if *begun >= 2 {
		log.Printf("WARNING: the sidecar ended twice while it read %s; the detectors leave it out", what)
		return false
	}
	*begun++
	r.saveState()
	return true
}

// pollMessages walks message IDs upward and inspects each one. ZAP's list of
// messages leaves out some types, and IDs can have gaps, so a missing ID is
// skipped only when a later one is known to exist.
func (r *Runner) pollMessages(ctx context.Context) error {
	later := 0 // a message known to exist
	for n := 0; n < perPoll && ctx.Err() == nil; n++ {
		id := r.st.LastID + 1
		cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		e, err := r.api.MessageHAR(cctx, id)
		cancel()
		if err == nil || errors.Is(err, zapapi.ErrNotExist) || errors.Is(err, zapapi.ErrTooLarge) {
			r.unreadable = 0
		}
		switch {
		case errors.Is(err, zapapi.ErrNotExist):
			if id >= later {
				if later, err = r.laterMessage(ctx, id); err != nil || later == 0 {
					return err
				}
				continue // ZAP may have stored both just now: ask for it again
			}
			r.st.past(id) // a gap
			continue
		case errors.Is(err, zapapi.ErrTooLarge):
			log.Printf("message %d is larger than SIDECAR_MAX_HAR_MB; skipped", id)
			r.st.past(id)
			continue
		case err != nil:
			if !r.skippable(ctx, id) {
				return fmt.Errorf("message %d: %w", id, err)
			}
			log.Printf("message %d can't be read and is skipped: %v", id, err)
			r.unreadable = 0
			r.st.past(id)
			continue
		}
		r.alive()
		zid, typ := e.ZAP()
		if typ == 0 || e.Response.Status == 0 {
			r.st.past(id) // a placeholder in ZAP's site tree
			continue
		}
		m, err := e.Message(r.c.MaxBody)
		if err != nil {
			log.Printf("message %d: %v", zid, err)
			r.st.past(id)
			continue
		}
		m.ID = zid
		r.messages++
		r.look.soon()
		r.list.soon()
		r.alerts.soon()
		// If the sidecar ended while it read a message, that is one of the
		// first perPoll after the position that it goes on from.
		if id > r.careful || r.begin(&r.st.Begun, fmt.Sprintf("message %d", id)) {
			r.set.Inspect(ctx, m, r.emit)
			// After the detectors: the URL is kept without what they redact.
			if len(r.hosts) >= 20000 {
				clear(r.hosts)
			}
			r.hosts[m.Host()] = hostMsg{id: zid, at: m.Time, url: detect.Truncate(m.SafeURL(), 1000), mask: m.HostMask()}
		}
		r.st.past(id)
		r.st.mark(id, e.Time())
	}
	return nil
}

// --------------------------------------------------------------- alerts --

// pollAlerts adds KEV and EPSS context to ZAP's own alerts that name CVEs.
func (r *Runner) pollAlerts(ctx context.Context) error {
	if r.set.Enrich == nil || !r.set.Enrich.Ready() || !r.feedsSettled() {
		return nil // ZAP's alerts wait for the feeds
	}
	p := &r.st.position
	// Alerts from before can be about a CVE that is listed only now, or have
	// been left for later.
	if feeds := r.set.Enrich.Status(); feeds != p.Feeds || p.Later && r.later.due() {
		p.Feeds = feeds
		p.rewind()
		r.alerts.now()
	}
	if !r.alerts.due() {
		return nil
	}
	start := time.Now()
	found := false
	const most = 1000
	for size, shifts := most, 0; ctx.Err() == nil; {
		// ZAP counts from 1: the page starts with the last alert read. A page
		// of one is the next alert alone.
		from := p.AlertOffset
		if size == 1 {
			from++
		}
		cctx, cancel := context.WithTimeout(ctx, listTimeout)
		alerts, err := r.api.Alerts(cctx, from, size)
		cancel()
		if errors.Is(err, zapapi.ErrTooLarge) {
			if size > 1 {
				size = max(size/4, 1)
				continue
			}
			log.Printf("ZAP's alert number %d is larger than SIDECAR_MAX_HAR_MB; skipped", from)
			p.AlertOffset++
			continue
		}
		if err != nil {
			r.alerts.asked(time.Since(start), false)
			return fmt.Errorf("alerts: %w", err)
		}
		r.alive()
		more := len(alerts) == size
		if size > 1 && p.AlertOffset > 0 {
			// If it doesn't, alerts before it were deleted: go through the
			// list, which is ordered by ID, again.
			if len(alerts) == 0 || alertID(alerts[0]) >= p.NextAlert {
				if shifts++; shifts > 3 {
					break
				}
				p.AlertOffset = 0
				continue
			}
			alerts = alerts[1:]
		}
		for _, a := range alerts {
			if id := alertID(a); id >= p.NextAlert { // not read before
				if id > p.NextAlert {
					p.NextAlert, p.AlertBegun = id, 0
				}
				found = true
				if err := r.inspectAlert(ctx, a); err != nil {
					r.alerts.asked(time.Since(start), true)
					return fmt.Errorf("alert %d: %w", id, err)
				}
				p.NextAlert, p.AlertBegun = id+1, 0
			}
			p.AlertOffset++
		}
		if !more {
			break
		}
		size = min(2*size, most)
	}
	r.alerts.asked(time.Since(start), found)
	if !p.Later {
		r.later.wait = 0
	}
	return nil
}

func alertID(a zapapi.Alert) int {
	id, err := strconv.Atoi(a.ID)
	if err != nil {
		return -1
	}
	return id
}

// inspectAlert adds KEV and EPSS context to an alert. An error says that ZAP
// didn't answer, and that the alert should be looked at again.
func (r *Runner) inspectAlert(ctx context.Context, a zapapi.Alert) error {
	if a.PluginID == "-1" {
		return nil // added through the API, ours included
	}
	text := a.Description + "\n" + a.OtherInfo + "\n" + a.Reference
	for k := range a.Tags {
		text += "\n" + k
	}
	if len(enrich.CVEsIn(text)) == 0 {
		return nil
	}
	mid, _ := strconv.Atoi(a.MessageID)
	host := ""
	u, err := url.Parse(a.URL)
	if err == nil {
		host = (&detect.Message{URL: u}).Host()
	}
	finding := func(a enrich.ZAPAlert) (f detect.Finding, ok bool) {
		r.set.Enrich.Alert(a, func(g detect.Finding) { f, ok = g, true })
		f.Host = host
		return f, ok
	}
	za := enrich.ZAPAlert{ID: a.ID, PluginID: a.PluginID, Name: a.Name, URL: a.URL, Param: a.Param, Evidence: a.Evidence, MessageID: mid, Text: text}
	f, ok := finding(za)
	if !ok || r.sink.Seen(f) {
		return nil
	}
	// The alert quotes the message's URL as it is, and the finding the alert.
	mask, at, err := r.maskOf(ctx, mid)
	if err != nil && !zapapi.Answered(err) {
		if r.maskTries++; r.maskTries < 5 || ctx.Err() != nil {
			return err
		}
		// Those after it must not wait for ever.
		if r.later.wait < r.later.most {
			log.Printf("message %d, which ZAP has an alert about, can't be read: %s; trying again later", mid, oneLine(err))
			r.maskTries, r.st.Later = 0, true
			r.later.asked(0, false)
			return nil
		}
	}
	r.maskTries = 0
	if mask == nil {
		// Without the message, no part of them is known to be harmless.
		za.Param, za.Evidence, za.URL = "", "", ""
		if u != nil {
			za.URL = (&url.URL{Scheme: u.Scheme, Host: u.Host}).String() + "/"
		}
		key := f.Key
		f, _ = finding(za)
		f.Key = key
	}
	if f.MessageTime = at; err != nil {
		f.MessageID = 0
	}
	f.Scrub(mask)
	if err != nil {
		log.Printf("message %d can't be read: %s; what ZAP's alert about it led to is in findings.jsonl only: %s", mid, oneLine(err), f.Name)
	}
	r.sink.Emit(f)
	return nil
}

// maskOf returns the mask for the secrets of an alert's message, and when that
// was sent. The mask is nil if ZAP has the message and can't give it: it can
// be larger than SIDECAR_MAX_HAR_MB. So it is if the sidecar can't read it
// (begin).
func (r *Runner) maskOf(ctx context.Context, id int) (*detect.Mask, time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	e, err := r.api.MessageHAR(ctx, id)
	if err == nil {
		m, err := e.Message(r.c.MaxBody)
		if err == nil && r.begin(&r.st.AlertBegun, fmt.Sprintf("message %d for an alert about it", id)) {
			return r.set.Mask(ctx, m), e.Time(), nil
		}
		return nil, e.Time(), nil
	}
	if !zapapi.Answered(err) {
		return nil, time.Time{}, err
	}
	at, err := r.api.MessageTime(ctx, id)
	return nil, at, err
}
