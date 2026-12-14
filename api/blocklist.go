package api

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"siemlite/pkg/audit"
	"siemlite/pkg/auth"
	"siemlite/pkg/blocklist"
	"siemlite/pkg/storage"
)

// Block lists on the Intel page (pkg/blocklist): admin routes under /api/v1/intel/blocklists, the
// status of one address for the address menu and IP Report, and the feed a firewall polls.

// handleBlockFeed serves a list to a firewall: GET /api/v1/blocklist/<token>.txt, plain text, one
// address or range per line. The token is the only credential: no session, no CSRF check (it is a
// GET that changes nothing but the list's last-fetch fields), and it reaches nothing else. A token
// that names no list gets the same 404 as any unknown path. Fetches are not audited (firewalls poll
// every few minutes); the list keeps when it was last fetched and from where.
func (s *Server) handleBlockFeed(w http.ResponseWriter, r *http.Request) {
	token, ok := strings.CutSuffix(r.PathValue("file"), ".txt")
	if !ok || s.deps.Blocklist == nil {
		http.NotFound(w, r)
		return
	}
	// The whole list is read before anything is sent, so a failure part way answers 500 rather than
	// a short list a firewall would take for the whole one.
	var body bytes.Buffer
	err := s.deps.Blocklist.Feed(r.Context(), token, s.clientIP(r), &body)
	switch {
	case errors.Is(err, storage.ErrBlockListNotFound):
		http.NotFound(w, r)
		return
	case err != nil:
		s.internal(w, "serve a block list", err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(body.Len()))
	h.Set("Cache-Control", "no-store")
	h.Set("X-Robots-Tag", "noindex")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body.Bytes())
	}
}

func (s *Server) blocklistReady(w http.ResponseWriter) bool {
	if s.deps.Blocklist == nil {
		writeError(w, http.StatusNotImplemented, "this server has no block lists")
		return false
	}
	return true
}

// blockErr answers a blocklist.Error with its status, anything else as an internal error.
func (s *Server) blockErr(w http.ResponseWriter, what string, err error) {
	var e *blocklist.Error
	if errors.As(err, &e) {
		writeError(w, e.Status, e.Msg)
		return
	}
	s.internal(w, what, err)
}

// blockListSpec is a list as an admin sends it; ladder is in seconds.
type blockListSpec struct {
	Name        *string  `json:"name"`
	Kind        string   `json:"kind"`
	MinSeverity *int     `json:"min_severity"`
	Ladder      *[]int64 `json:"ladder"`
	MaxEntries  *int     `json:"max_entries"`
}

func (b blockListSpec) spec() (blocklist.ListSpec, error) {
	sp := blocklist.ListSpec{Name: b.Name, Kind: b.Kind, MinSeverity: b.MinSeverity, MaxEntries: b.MaxEntries}
	if b.Ladder != nil {
		if len(*b.Ladder) != blocklist.MaxLevel {
			return sp, &blocklist.Error{Status: http.StatusBadRequest, Msg: "The ladder needs five durations, one for each level."}
		}
		var l blocklist.Ladder
		for i, v := range *b.Ladder {
			if v < 0 || v > 20*365*24*3600 {
				return sp, &blocklist.Error{Status: http.StatusBadRequest, Msg: fmt.Sprintf("Level %d's duration is out of range.", i+1)}
			}
			l[i] = time.Duration(v) * time.Second
		}
		sp.Ladder = &l
	}
	return sp, nil
}

func (s *Server) handleListBlockLists(w http.ResponseWriter, r *http.Request) {
	if !s.blocklistReady(w) {
		return
	}
	lists, err := s.deps.Blocklist.Lists(r.Context())
	if err != nil {
		s.internal(w, "list the block lists", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"lists": lists, "defaults": map[string]any{
		"ladder": blocklist.DefaultLadder.Seconds(), "min_severity": blocklist.DefaultMinSeverity, "max_entries": blocklist.DefaultMaxEntries}})
}

func (s *Server) handleCreateBlockList(w http.ResponseWriter, r *http.Request) {
	if !s.blocklistReady(w) {
		return
	}
	var req blockListSpec
	if !decodeJSON(w, r, &req, 4<<10) {
		return
	}
	sp, err := req.spec()
	if err != nil {
		s.blockErr(w, "create a block list", err)
		return
	}
	l, token, err := s.deps.Blocklist.CreateList(r.Context(), sp)
	if err != nil {
		s.blockErr(w, "create a block list", err)
		return
	}
	s.audit(r, audit.Entry{Action: "blocklist.create", Severity: 3, Fields: map[string]string{"target": l.Name, "kind": l.Kind},
		Message: fmt.Sprintf("%s created the %s block list %s", auth.FromContext(r.Context()).Name, l.Kind, l.Name)})
	writeJSON(w, http.StatusCreated, map[string]any{"list": l, "url_path": blocklist.FeedPath(token)})
}

func (s *Server) handleUpdateBlockList(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok || !s.blocklistReady(w) {
		return
	}
	var req blockListSpec
	if !decodeJSON(w, r, &req, 4<<10) {
		return
	}
	sp, err := req.spec()
	if err != nil {
		s.blockErr(w, "change a block list", err)
		return
	}
	before, after, err := s.deps.Blocklist.UpdateList(r.Context(), id, sp)
	if err != nil {
		s.blockErr(w, "change a block list", err)
		return
	}
	var what []string
	if before.Name != after.Name {
		what = append(what, "renamed it from "+before.Name)
	}
	if before.MinSeverity != after.MinSeverity {
		what = append(what, "set its minimum severity to "+blocklist.SeverityName(after.MinSeverity))
	}
	if fmt.Sprint(before.Ladder) != fmt.Sprint(after.Ladder) {
		what = append(what, "changed its ladder to "+ladderWords(after.Ladder))
	}
	if before.MaxEntries != after.MaxEntries {
		what = append(what, fmt.Sprintf("set its cap to %d", after.MaxEntries))
	}
	if len(what) == 0 {
		what = append(what, "saved it unchanged")
	}
	s.audit(r, audit.Entry{Action: "blocklist.update", Severity: 3, Fields: map[string]string{"target": after.Name},
		Message: fmt.Sprintf("%s changed the block list %s: %s", auth.FromContext(r.Context()).Name, after.Name, strings.Join(what, ", "))})
	writeJSON(w, http.StatusOK, after)
}

// ladderWords writes a ladder for people: 1h, 1d, 7d, 30d, 365d.
func ladderWords(secs []int64) string {
	out := make([]string, len(secs))
	for i, v := range secs {
		switch {
		case v%86400 == 0:
			out[i] = strconv.FormatInt(v/86400, 10) + "d"
		case v%3600 == 0:
			out[i] = strconv.FormatInt(v/3600, 10) + "h"
		default:
			out[i] = strconv.FormatInt(v/60, 10) + "m"
		}
	}
	return strings.Join(out, ", ")
}

func (s *Server) handleDeleteBlockList(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok || !s.blocklistReady(w) {
		return
	}
	name, err := s.deps.Blocklist.DeleteList(r.Context(), id)
	if err != nil {
		s.blockErr(w, "delete a block list", err)
		return
	}
	s.audit(r, audit.Entry{Action: "blocklist.delete", Severity: 4, Fields: map[string]string{"target": name},
		Message: fmt.Sprintf("%s deleted the block list %s; firewalls polling it get nothing more from it", auth.FromContext(r.Context()).Name, name)})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleBlockToken(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok || !s.blocklistReady(w) {
		return
	}
	l, token, err := s.deps.Blocklist.RegenerateToken(r.Context(), id)
	if err != nil {
		s.blockErr(w, "make a new block list URL", err)
		return
	}
	s.audit(r, audit.Entry{Action: "blocklist.token", Severity: 4, Fields: map[string]string{"target": l.Name},
		Message: fmt.Sprintf("%s made a new feed URL for the block list %s; the old URL stopped working", auth.FromContext(r.Context()).Name, l.Name)})
	writeJSON(w, http.StatusOK, map[string]string{"url_path": blocklist.FeedPath(token)})
}

func (s *Server) handleListBlockEntries(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok || !s.blocklistReady(w) {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	f := storage.BlockEntryFilter{Query: strings.TrimSpace(q.Get("q")), Active: q.Get("active") == "1", Limit: limit, Offset: offset}
	if len(f.Query) > 100 {
		writeError(w, http.StatusBadRequest, "The search is too long.")
		return
	}
	l, list, total, err := s.deps.Blocklist.Entries(r.Context(), id, f)
	if err != nil {
		s.blockErr(w, "list a block list's entries", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"list": l, "entries": list, "total": total})
}

// handleAddBlockEntries adds to a list. On a dynamic list it strikes one address (ip), as an alert
// would but with the admin's note; on a manual list it adds addresses and ranges written as text
// (values), all or nothing.
func (s *Server) handleAddBlockEntries(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok || !s.blocklistReady(w) {
		return
	}
	var req struct {
		IP     string `json:"ip"`
		Values string `json:"values"`
		Note   string `json:"note"`
	}
	if !decodeJSON(w, r, &req, 256<<10) {
		return
	}
	note := strings.TrimSpace(req.Note)
	if len([]rune(note)) > 200 || strings.IndexFunc(note, func(r rune) bool { return r < 0x20 }) >= 0 {
		writeError(w, http.StatusBadRequest, "Keep the note to one line of up to 200 characters.")
		return
	}
	who := auth.FromContext(r.Context()).Name
	l, err := s.deps.Blocklist.GetList(r.Context(), id)
	if err != nil {
		s.blockErr(w, "add to a block list", err)
		return
	}
	if l.Kind == storage.BlockDynamic {
		ipText := strings.TrimSpace(req.IP)
		if ipText == "" {
			ipText = strings.TrimSpace(req.Values)
		}
		ip, ok := blocklist.ParseAddr(ipText)
		if !ok {
			writeError(w, http.StatusBadRequest, "Enter one IP address, such as 203.0.113.7. A dynamic list holds single addresses.")
			return
		}
		res, err := s.deps.Blocklist.Strike(r.Context(), id, ip, blocklist.Strike{By: who, Note: note})
		if err != nil {
			s.blockErr(w, "add to a block list", err)
			return
		}
		if !res.Blocked {
			writeError(w, http.StatusConflict, res.Sentence()+".")
			return
		}
		msg := fmt.Sprintf("%s struck %s on the block list %s by hand: level %d, blocked until %s", who, res.IP, res.List, res.Level, blocklist.When(res.Until))
		if note != "" {
			msg += " (" + note + ")"
		}
		s.audit(r, audit.Entry{Action: "blocklist.strike", Severity: 3, Message: msg,
			Fields: map[string]string{"target": res.IP, "list": res.List, "level": strconv.Itoa(res.Level)}})
		writeJSON(w, http.StatusOK, map[string]any{"ip": res.IP, "level": res.Level, "blocked_until": res.Until.UnixMilli(), "message": res.Sentence()})
		return
	}
	values, badOnes := blocklist.ParseValues(req.Values + "\n" + req.IP)
	switch {
	case len(badOnes) > 0:
		if len(badOnes) > 5 {
			badOnes = append(badOnes[:5], "…")
		}
		writeError(w, http.StatusBadRequest, "These aren't IP addresses or ranges: "+strings.Join(badOnes, ", ")+". Nothing was added.")
		return
	case len(values) == 0:
		writeError(w, http.StatusBadRequest, "Enter at least one IP address or range, such as 203.0.113.7 or 198.51.100.0/24.")
		return
	case len(values) > blocklist.MaxAdd:
		writeError(w, http.StatusBadRequest, fmt.Sprintf("Add up to %d at a time.", blocklist.MaxAdd))
		return
	}
	l, added, err := s.deps.Blocklist.AddManual(r.Context(), id, values, note, who)
	if err != nil {
		s.blockErr(w, "add to a block list", err)
		return
	}
	sample := strings.Join(values[:min(len(values), 5)], ", ")
	if len(values) > 5 {
		sample += ", …"
	}
	s.audit(r, audit.Entry{Action: "blocklist.add", Severity: 3, Fields: map[string]string{"target": l.Name},
		Message: fmt.Sprintf("%s added %d %s to the block list %s: %s", who, added, plural(added, "entry", "entries"), l.Name, sample)})
	writeJSON(w, http.StatusOK, map[string]int{"added": added, "already_there": len(values) - added})
}

func (s *Server) handleRemoveBlockEntry(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok || !s.blocklistReady(w) {
		return
	}
	l, v, err := s.deps.Blocklist.Remove(r.Context(), id, r.URL.Query().Get("value"))
	if err != nil {
		s.blockErr(w, "remove from a block list", err)
		return
	}
	s.audit(r, audit.Entry{Action: "blocklist.remove", Severity: 3, Fields: map[string]string{"target": v, "list": l.Name},
		Message: fmt.Sprintf("%s removed %s from the block list %s", auth.FromContext(r.Context()).Name, v, l.Name)})
	w.WriteHeader(http.StatusNoContent)
}

// blockIPRequest is the body of unblock, forget and pin.
type blockIPRequest struct {
	IP string `json:"ip"`
	To int64  `json:"to"` // pin: the manual list
}

func (s *Server) handleUnblock(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	var req blockIPRequest
	if !ok || !s.blocklistReady(w) || !decodeJSON(w, r, &req, 1<<10) {
		return
	}
	l, e, err := s.deps.Blocklist.Unblock(r.Context(), id, req.IP)
	if err != nil {
		s.blockErr(w, "unblock", err)
		return
	}
	s.audit(r, audit.Entry{Action: "blocklist.unblock", Severity: 3, Fields: map[string]string{"target": e.Value, "list": l.Name, "level": strconv.Itoa(e.Level)},
		Message: fmt.Sprintf("%s unblocked %s on the block list %s (it keeps level %d)", auth.FromContext(r.Context()).Name, e.Value, l.Name, e.Level)})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleForget(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	var req blockIPRequest
	if !ok || !s.blocklistReady(w) || !decodeJSON(w, r, &req, 1<<10) {
		return
	}
	l, e, err := s.deps.Blocklist.Forget(r.Context(), id, req.IP)
	if err != nil {
		s.blockErr(w, "forget", err)
		return
	}
	s.audit(r, audit.Entry{Action: "blocklist.forget", Severity: 3, Fields: map[string]string{"target": e.Value, "list": l.Name},
		Message: fmt.Sprintf("%s made the block list %s forget %s (it was at level %d)", auth.FromContext(r.Context()).Name, l.Name, e.Value, e.Level)})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handlePin(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	var req blockIPRequest
	if !ok || !s.blocklistReady(w) || !decodeJSON(w, r, &req, 1<<10) {
		return
	}
	who := auth.FromContext(r.Context()).Name
	from, to, v, err := s.deps.Blocklist.Pin(r.Context(), id, req.IP, req.To, who)
	if err != nil {
		s.blockErr(w, "pin", err)
		return
	}
	s.audit(r, audit.Entry{Action: "blocklist.pin", Severity: 3, Fields: map[string]string{"target": v, "list": to.Name, "from": from.Name},
		Message: fmt.Sprintf("%s pinned %s from the block list %s to the manual list %s", who, v, from.Name, to.Name)})
	w.WriteHeader(http.StatusNoContent)
}

// handleBlockStatus says where an address stands on each block list: GET /api/v1/blocklist-status?ip=.
// Anyone who can search may read it (alerts already say what was blocked); only admins can change it.
func (s *Server) handleBlockStatus(w http.ResponseWriter, r *http.Request) {
	if s.deps.Blocklist == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ip": r.URL.Query().Get("ip"), "lists": []any{}})
		return
	}
	ip, err := netip.ParseAddr(r.URL.Query().Get("ip"))
	if err != nil || ip.Zone() != "" {
		writeError(w, http.StatusBadRequest, "ip must be an IP address")
		return
	}
	p := auth.FromContext(r.Context())
	if p != nil && p.Restricted() {
		// A user limited to some sources isn't told what is blocked across all of them.
		writeJSON(w, http.StatusOK, map[string]any{"ip": ip.Unmap().String(), "lists": []any{}})
		return
	}
	st, err := s.deps.Blocklist.Status(r.Context(), ip)
	if err != nil {
		s.internal(w, "read the block lists", err)
		return
	}
	if p == nil || p.Kind != auth.KindUser || p.Role != auth.RoleAdmin {
		// Analysts see where the address stands, not who added it, why, or the alerts behind it.
		for i := range st {
			st[i].Note, st[i].AddedBy, st[i].Strikes = "", "", nil
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ip": ip.Unmap().String(), "lists": st})
}

// noteClient remembers the address of a signed-in admin, so it is never blocked. Require calls
// it on every request it lets through. Callers with a source's access token are not remembered:
// a key can end up in a web page's code, and whoever reads it there mustn't be able to exempt
// their own address. Put a sender that must never be blocked on a friendly list.
func (s *Server) noteClient(r *http.Request, p *auth.Principal) {
	if s.deps.Blocklist == nil || p == nil || p.Kind != auth.KindUser || p.Role != auth.RoleAdmin {
		return
	}
	if a, err := netip.ParseAddr(s.clientIP(r)); err == nil {
		s.deps.Blocklist.Peers().NoteAdmin(a)
	}
}
