package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"siemlite/pkg/ai"
	"siemlite/pkg/audit"
	"siemlite/pkg/auth"
	"siemlite/pkg/parser"
	"siemlite/pkg/search"
	"siemlite/pkg/storage"
)

// searchProbe is a one-row search used to check that a rule's query runs.
func searchProbe(q string) search.Query { return search.Query{Text: q, Limit: 1} }

// decodeJSON reads a small JSON body into v, writing a 400 on failure.
func decodeJSON(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit)).Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "body must be valid JSON: "+err.Error())
		return false
	}
	return true
}

func pathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "id must be a positive number")
		return 0, false
	}
	return id, true
}

// ingestSource is the source an ingest request belongs to: the access
// token's source, or "Added in the UI" for a signed-in admin.
func (s *Server) ingestSource(r *http.Request) (int64, error) {
	p := auth.FromContext(r.Context())
	id := p.SourceID
	if p.Kind != auth.KindKey {
		var err error
		if id, err = s.deps.Router.Builtin(r.Context(), storage.SourceUpload); err != nil {
			return 0, err
		}
	}
	s.deps.Auth.TouchSource(r.Context(), id)
	return id, nil
}

func (s *Server) internal(w http.ResponseWriter, what string, err error) {
	s.deps.Logger.Error(what+" failed", "err", err)
	writeError(w, http.StatusInternalServerError, what+" failed")
}

// --- Dashboard ---

// handleStats summarizes the last `hours` (default 24) for the dashboard.
func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	hours := 24
	if v := r.URL.Query().Get("hours"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 24*90 {
			writeError(w, http.StatusBadRequest, "hours must be 1-2160")
			return
		}
		hours = n
	}
	// About 24-30 bars whatever the range, aligned so the last bar is now.
	bucket := time.Hour
	switch {
	case hours > 24*7:
		bucket = 24 * time.Hour
	case hours > 48:
		bucket = 6 * time.Hour
	}
	n := int64((time.Duration(hours)*time.Hour + bucket - 1) / bucket)
	end := time.Now().Truncate(bucket).Add(bucket)
	start := end.Add(-time.Duration(n) * bucket)

	f := storage.Filter{}
	if p := auth.FromContext(r.Context()); p.Restricted() {
		f.Restrict, f.AllowedSources = true, p.Sources
	}
	ov, err := s.deps.Repo.Overview(r.Context(), start.UnixMilli(), end.UnixMilli(), bucket.Milliseconds(), f)
	if err != nil {
		s.internal(w, "stats", err)
		return
	}
	out := map[string]any{
		"hours": hours, "start": start.UnixMilli(), "end": end.UnixMilli(), "bucket_ms": bucket.Milliseconds(), "overview": ov,
	}
	// Open alerts span every source, so limited users don't get the count.
	if p := auth.FromContext(r.Context()); !p.Restricted() {
		if n, err := s.deps.Repo.CountOpenAlerts(r.Context()); err == nil {
			out["open_alerts"] = n
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// --- Sources ---

type sourceView struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"`
}

// handleListSources lists every source for admins, and the sources a user
// may see (names only) for everyone else, for the Database filter.
func (s *Server) handleListSources(w http.ResponseWriter, r *http.Request) {
	list, err := s.deps.Repo.ListSources(r.Context())
	if err != nil {
		s.internal(w, "list sources", err)
		return
	}
	if list == nil {
		list = []storage.Source{}
	}
	p := auth.FromContext(r.Context())
	if p.Can(auth.PermAdmin) {
		writeJSON(w, http.StatusOK, list)
		return
	}
	allowed := map[int64]bool{}
	for _, id := range p.Sources {
		allowed[id] = true
	}
	out := []sourceView{}
	for _, src := range list {
		if !p.Restricted() || allowed[src.ID] {
			out = append(out, sourceView{src.ID, src.Name, src.Kind})
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// ingestLookback is how far back the Ingest overview looks for a source's newest event.
const ingestLookback = 30 * 24 * time.Hour

// handleIngestOverview gives the Ingest page's Overview tab each source's events in
// the last 24 hours and its newest event (within 30 days), read from the events
// themselves; the source list comes from /api/v1/sources.
func (s *Server) handleIngestOverview(w http.ResponseWriter, r *http.Request) {
	list, err := s.deps.Repo.ListSources(r.Context())
	if err != nil {
		s.internal(w, "ingest overview", err)
		return
	}
	ids := make([]int64, len(list))
	for i, src := range list {
		ids[i] = src.ID
	}
	now := time.Now()
	act, err := s.deps.Repo.SourceActivity(r.Context(), ids, now.Add(-24*time.Hour).UnixMilli(), now.UnixMilli()+1, ingestLookback)
	if err != nil {
		s.internal(w, "ingest overview", err)
		return
	}
	type entry struct {
		Count int64  `json:"count"`
		Last  *int64 `json:"last_event_at"`
	}
	out := make(map[string]entry, len(ids))
	for _, id := range ids {
		a := act[id]
		e := entry{Count: a.Count}
		if a.Last > 0 {
			e.Last = &a.Last
		}
		out[strconv.FormatInt(id, 10)] = e
	}
	writeJSON(w, http.StatusOK, map[string]any{"hours": 24, "lookback_days": 30, "sources": out})
}

func (s *Server) checkParser(ctx context.Context, w http.ResponseWriter, id *int64) bool {
	if id == nil {
		return true
	}
	if _, err := s.deps.Repo.GetParser(ctx, *id); err != nil {
		if errors.Is(err, storage.ErrParserNotFound) {
			writeError(w, http.StatusBadRequest, "that parser doesn't exist")
		} else {
			s.internal(w, "get parser", err)
		}
		return false
	}
	return true
}

func (s *Server) handleCreateSource(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name       string `json:"name"`
		ParserID   *int64 `json:"parser_id"`
		ParserNone bool   `json:"parser_none"`
	}
	if !decodeJSON(w, r, &req, 4<<10) {
		return
	}
	if req.ParserNone && req.ParserID != nil {
		writeError(w, http.StatusBadRequest, "choose a parser or parser_none, not both")
		return
	}
	if !s.checkParser(r.Context(), w, req.ParserID) {
		return
	}
	id, token, err := auth.CreateKey(r.Context(), s.deps.Repo, req.Name, req.ParserID, req.ParserNone)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	src, err := s.deps.Repo.GetSource(r.Context(), id)
	if err != nil {
		s.internal(w, "get source", err)
		return
	}
	s.deps.Logger.Info("source created", "source", src.Name, "by", auth.FromContext(r.Context()).Name)
	s.audit(r, audit.Entry{Action: "source.create", Message: auth.FromContext(r.Context()).Name + " created the access token " + src.Name,
		Fields: map[string]string{"target": src.Name}})
	writeJSON(w, http.StatusCreated, map[string]any{"source": src, "token": token})
}

// handleUpdateSource renames a source or sets its parser ("parser_id": null
// returns it to automatic parsing; "parser_none": true keeps its lines as
// they arrive, with no detection).
func (s *Server) handleUpdateSource(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var raw map[string]json.RawMessage
	if !decodeJSON(w, r, &raw, 4<<10) {
		return
	}
	var name *string
	if v, ok := raw["name"]; ok {
		var n string
		if json.Unmarshal(v, &n) != nil || strings.TrimSpace(n) == "" || len(n) > 80 {
			writeError(w, http.StatusBadRequest, "name must be 1-80 characters")
			return
		}
		n = strings.TrimSpace(n)
		name = &n
	}
	var parserID *int64
	clear := false
	if v, ok := raw["parser_id"]; ok {
		if string(v) == "null" {
			clear = true
		} else {
			var pid int64
			if json.Unmarshal(v, &pid) != nil {
				writeError(w, http.StatusBadRequest, "parser_id must be a number or null")
				return
			}
			parserID = &pid
		}
	}
	var parserNone *bool
	if v, ok := raw["parser_none"]; ok {
		var b bool
		if json.Unmarshal(v, &b) != nil {
			writeError(w, http.StatusBadRequest, "parser_none must be true or false")
			return
		}
		parserNone = &b
	}
	var enabled *bool
	if v, ok := raw["enabled"]; ok {
		var b bool
		if json.Unmarshal(v, &b) != nil {
			writeError(w, http.StatusBadRequest, "enabled must be true or false")
			return
		}
		enabled = &b
	}
	if parserNone != nil && *parserNone && parserID != nil {
		writeError(w, http.StatusBadRequest, "choose a parser or parser_none, not both")
		return
	}
	if !s.checkParser(r.Context(), w, parserID) {
		return
	}
	var err error
	if enabled != nil {
		// Checked first so a built-in source is refused before anything else changes.
		err = s.deps.Repo.SetSourceEnabled(r.Context(), id, *enabled, time.Now().UnixMilli())
	}
	if err == nil && (name != nil || parserID != nil || clear || parserNone != nil) {
		err = s.deps.Repo.UpdateSource(r.Context(), id, name, parserID, clear, parserNone)
	}
	switch {
	case errors.Is(err, storage.ErrBuiltinSource):
		writeError(w, http.StatusBadRequest, err.Error())
		return
	case errors.Is(err, storage.ErrSourceNotFound):
		writeError(w, http.StatusNotFound, err.Error())
		return
	case err != nil && strings.Contains(err.Error(), "built-in"):
		writeError(w, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		s.internal(w, "update source", err)
		return
	}
	s.deps.Router.Invalidate()
	src, _ := s.deps.Repo.GetSource(r.Context(), id)
	if src != nil && enabled != nil {
		action, sev, what := "source.enable", 0, "enabled"
		if !*enabled {
			action, sev, what = "source.disable", 3, "disabled"
		}
		s.audit(r, audit.Entry{Action: action, Severity: sev, Message: auth.FromContext(r.Context()).Name + " " + what + " the access token " + src.Name,
			Fields: map[string]string{"target": src.Name}})
	}
	if src != nil && (name != nil || parserID != nil || clear || parserNone != nil) {
		what := "changed the source " + src.Name
		if parserNone != nil && *parserNone {
			what = "set " + src.Name + " to keep lines as they are (no parser)"
		} else if parserID != nil {
			what = "set the parser for " + src.Name + " to " + src.ParserName
		} else if clear {
			what = "set " + src.Name + " to automatic parsing"
		} else if name != nil {
			what = "renamed a source to " + src.Name
		}
		s.audit(r, audit.Entry{Action: "source.update", Message: auth.FromContext(r.Context()).Name + " " + what, Fields: map[string]string{"target": src.Name}})
	}
	writeJSON(w, http.StatusOK, src)
}

// handleRotateSourceKey gives an access token source a new token, shown once.
// The old token stops working at once; the source, its settings and its logs stay.
func (s *Server) handleRotateSourceKey(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	token, err := auth.RotateKey(r.Context(), s.deps.Repo, id)
	switch {
	case errors.Is(err, storage.ErrBuiltinSource):
		writeError(w, http.StatusBadRequest, err.Error())
		return
	case errors.Is(err, storage.ErrSourceNotFound):
		writeError(w, http.StatusNotFound, err.Error())
		return
	case err != nil:
		s.internal(w, "give the source a new token", err)
		return
	}
	src, err := s.deps.Repo.GetSource(r.Context(), id)
	if err != nil {
		s.internal(w, "get source", err)
		return
	}
	who := auth.FromContext(r.Context()).Name
	s.deps.Logger.Info("source token replaced", "source", src.Name, "by", who)
	s.audit(r, audit.Entry{Action: "source.rotate_key", Severity: 3, Message: who + " gave the access token " + src.Name + " a new token; the old one no longer works",
		Fields: map[string]string{"target": src.Name}})
	writeJSON(w, http.StatusOK, map[string]any{"source": src, "token": token})
}

// handleDeleteSource removes an access token source and its token for good.
// To switch a token off and keep it, PATCH enabled false instead.
func (s *Server) handleDeleteSource(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	src, err := s.deps.Repo.GetSource(r.Context(), id)
	if errors.Is(err, storage.ErrSourceNotFound) {
		writeError(w, http.StatusNotFound, err.Error())
		return
	} else if err != nil {
		s.internal(w, "get source", err)
		return
	}
	if src.Kind != storage.SourceToken {
		writeError(w, http.StatusBadRequest, "built-in sources can't be deleted")
		return
	}
	var inUse *storage.SourceInUseError
	err = s.deps.Repo.DeleteSource(r.Context(), id)
	switch {
	case errors.As(err, &inUse):
		writeError(w, http.StatusConflict, err.Error())
		return
	case errors.Is(err, storage.ErrSourceNotFound):
		writeError(w, http.StatusNotFound, err.Error())
		return
	case err != nil:
		s.internal(w, "delete source", err)
		return
	}
	s.deps.Router.Invalidate()
	s.deps.Logger.Info("source deleted", "source", src.Name, "by", auth.FromContext(r.Context()).Name)
	s.audit(r, audit.Entry{Action: "source.delete", Severity: 3, Message: auth.FromContext(r.Context()).Name + " deleted the access token " + src.Name,
		Fields: map[string]string{"target": src.Name}})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// --- Users ---

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.deps.Repo.ListUsers(r.Context())
	if err != nil {
		s.internal(w, "list users", err)
		return
	}
	if users == nil {
		users = []storage.User{}
	}
	writeJSON(w, http.StatusOK, users)
}

// validSources checks every id names an existing source.
func (s *Server) validSources(ctx context.Context, w http.ResponseWriter, ids []int64) bool {
	if len(ids) == 0 {
		return true
	}
	list, err := s.deps.Repo.ListSources(ctx)
	if err != nil {
		s.internal(w, "list sources", err)
		return false
	}
	known := map[int64]bool{}
	for _, src := range list {
		known[src.ID] = true
	}
	for _, id := range ids {
		if !known[id] {
			writeError(w, http.StatusBadRequest, "source "+strconv.FormatInt(id, 10)+" doesn't exist")
			return false
		}
	}
	return true
}

// errNoSources refuses a limit that would let a user see nothing by mistake.
const errNoSources = "choose at least one source, or let them see every source"

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string  `json:"username"`
		Password string  `json:"password"`
		Role     string  `json:"role"`
		Limited  *bool   `json:"limited"`
		Sources  []int64 `json:"sources"`
	}
	if !decodeJSON(w, r, &req, 8<<10) || !s.validSources(r.Context(), w, req.Sources) {
		return
	}
	role, err := auth.ParseUserRole(req.Role)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Sources without an explicit "limited" mean the user is limited to them.
	limited := len(req.Sources) > 0
	if req.Limited != nil {
		limited = *req.Limited
	}
	// An admin's limit is kept for if they are made Standard, as in handleUpdateUser.
	if role != auth.RoleAdmin && limited && len(req.Sources) == 0 {
		writeError(w, http.StatusBadRequest, errNoSources)
		return
	}
	id, err := auth.CreateUser(r.Context(), s.deps.Repo, req.Username, req.Password, role)
	switch {
	case errors.Is(err, storage.ErrUserExists):
		writeError(w, http.StatusConflict, "that username is taken")
		return
	case err != nil:
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.deps.Repo.UpdateUserAccess(r.Context(), id, role, limited, req.Sources); err != nil {
		// Don't leave an account that was meant to be limited with access to everything.
		_ = s.deps.Repo.DeleteUserByID(r.Context(), id, auth.FromContext(r.Context()).Name)
		s.internal(w, "set user sources", err)
		return
	}
	sees := limited && role != auth.RoleAdmin // what they can see now
	s.deps.Logger.Info("user created", "user", req.Username, "role", role, "limited", sees, "by", auth.FromContext(r.Context()).Name)
	entry := audit.Entry{Action: "user.create", Class: audit.AccountChange,
		Message: fmt.Sprintf("%s added the %s user %s", auth.FromContext(r.Context()).Name, role, req.Username),
		Fields:  map[string]string{"target": req.Username, "role": role, "limited": strconv.FormatBool(sees)}}
	u, err := s.deps.Repo.GetUser(r.Context(), id)
	if err == nil {
		auditKeptLimit(&entry, &storage.User{}, u)
	}
	s.audit(r, entry)
	if err != nil {
		writeError(w, http.StatusNotFound, "the user was created and has since been removed")
		return
	}
	writeJSON(w, http.StatusCreated, u)
}

// auditKeptLimit adds to e the limit stored for an admin, if this change set or
// cleared it: it has no effect while they are an admin, but decides what they
// see if they are made Standard again.
func auditKeptLimit(e *audit.Entry, before, after *storage.User) {
	if after.Role != auth.RoleAdmin || before.Limited == after.Limited && (!after.Limited || slices.Equal(before.Sources, after.Sources)) {
		return
	}
	kept, ids := "every source", []string{}
	if after.Limited {
		for _, id := range after.Sources {
			ids = append(ids, strconv.FormatInt(id, 10))
		}
		kept = fmt.Sprintf("limited to %d sources", len(ids))
	}
	e.Message += " (if made standard: " + kept + ")"
	e.Fields["kept_limited"] = strconv.FormatBool(after.Limited)
	e.Fields["kept_sources"] = strings.Join(ids, ",")
}

// handleUpdateUser changes a user's role, limit or sources. Fields left out
// keep their current values, so a partial update never widens access. An
// admin's limit and sources are kept too (an admin sees everything whatever
// they are), so making them Standard again brings back the limit they had.
func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		Role    *string  `json:"role"`
		Limited *bool    `json:"limited"`
		Sources *[]int64 `json:"sources"`
	}
	if !decodeJSON(w, r, &req, 8<<10) {
		return
	}
	cur, err := s.deps.Repo.GetUser(r.Context(), id)
	if errors.Is(err, storage.ErrUserNotFound) {
		writeError(w, http.StatusNotFound, err.Error())
		return
	} else if err != nil {
		s.internal(w, "get user", err)
		return
	}
	role, limited, sources := cur.Role, cur.Limited, cur.Sources
	if req.Role != nil {
		if role, err = auth.ParseUserRole(*req.Role); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if req.Sources != nil {
		sources = *req.Sources
		if req.Limited == nil && len(sources) > 0 {
			limited = true
		}
	}
	if req.Limited != nil {
		limited = *req.Limited
	}
	if !s.validSources(r.Context(), w, sources) {
		return
	}
	// An admin's kept limit may have lost its sources (they were deleted); it
	// narrows to nothing if they are made Standard, so it doesn't block a save.
	if role != auth.RoleAdmin && limited && len(sources) == 0 {
		writeError(w, http.StatusBadRequest, errNoSources)
		return
	}
	switch err := s.deps.Repo.UpdateUserAccess(r.Context(), id, role, limited, sources); {
	case errors.Is(err, storage.ErrLastAdmin):
		writeError(w, http.StatusConflict, err.Error())
		return
	case err != nil:
		s.internal(w, "update user", err)
		return
	}
	u, err := s.deps.Repo.GetUser(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "that user was removed meanwhile")
		return
	}
	sees := limited && role != auth.RoleAdmin // what they can see now
	entry := audit.Entry{Action: "user.update", Class: audit.AccountChange, Severity: 2,
		Message: fmt.Sprintf("%s changed %s's access: %s, %s", auth.FromContext(r.Context()).Name, u.Username, role,
			map[bool]string{true: fmt.Sprintf("limited to %d sources", len(sources)), false: "every source"}[sees]),
		Fields: map[string]string{"target": u.Username, "role": role, "limited": strconv.FormatBool(sees)}}
	auditKeptLimit(&entry, cur, u)
	s.audit(r, entry)
	s.deps.Logger.Info("user access changed", "user", u.Username, "role", role, "limited", sees,
		"sources", len(sources), "by", auth.FromContext(r.Context()).Name)
	writeJSON(w, http.StatusOK, u)
}

func (s *Server) handleSetPassword(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &req, 4<<10) {
		return
	}
	u, err := s.deps.Repo.GetUser(r.Context(), id)
	if errors.Is(err, storage.ErrUserNotFound) {
		writeError(w, http.StatusNotFound, err.Error())
		return
	} else if err != nil {
		s.internal(w, "get user", err)
		return
	}
	if err := auth.SetPassword(r.Context(), s.deps.Repo, u.Username, req.Password); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.deps.Logger.Info("password changed", "user", u.Username, "by", auth.FromContext(r.Context()).Name)
	s.audit(r, audit.Entry{Action: "user.password", Class: audit.AccountChange, Severity: 2,
		Message: auth.FromContext(r.Context()).Name + " changed the password for " + u.Username, Fields: map[string]string{"target": u.Username}})
	writeJSON(w, http.StatusOK, map[string]string{"status": "password changed; the user was signed out"})
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if p := auth.FromContext(r.Context()); p.UserID == id {
		writeError(w, http.StatusBadRequest, "you can't delete your own account")
		return
	}
	u, err := s.deps.Repo.GetUser(r.Context(), id)
	if errors.Is(err, storage.ErrUserNotFound) {
		writeError(w, http.StatusNotFound, err.Error())
		return
	} else if err != nil {
		s.internal(w, "get user", err)
		return
	}
	who := auth.FromContext(r.Context()).Name
	// Sessions end with the account (they cascade). An account that signs in
	// with Microsoft is also remembered as removed, so the person can't come
	// back as a new account while they are still in the Entra access group.
	switch err := s.deps.Repo.DeleteUserByID(r.Context(), id, who); {
	case errors.Is(err, storage.ErrLastAdmin):
		writeError(w, http.StatusConflict, err.Error())
		return
	case err != nil:
		s.internal(w, "delete user", err)
		return
	}
	msg := who + " deleted the user " + u.Username
	if u.AuthProvider != storage.ProviderLocal {
		msg += "; they can't sign in with Microsoft again until an admin allows it"
	}
	s.deps.Logger.Info("user deleted", "user", u.Username, "by", who)
	s.audit(r, audit.Entry{Action: "user.delete", Class: audit.AccountChange, Severity: 3,
		Message: msg, Fields: map[string]string{"target": u.Username}})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// handleListRemoved lists the deleted accounts that signed in with Microsoft,
// who can't sign in again until an admin allows them.
func (s *Server) handleListRemoved(w http.ResponseWriter, r *http.Request) {
	list, err := s.deps.Repo.ListRemovedAccounts(r.Context())
	if err != nil {
		s.internal(w, "list removed accounts", err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

// handleAllowRemoved lets a removed person sign in again: their next sign-in
// with Microsoft makes them a new account.
func (s *Server) handleAllowRemoved(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	a, err := s.deps.Repo.AllowRemovedAccount(r.Context(), id)
	if errors.Is(err, storage.ErrNotRemoved) {
		writeError(w, http.StatusNotFound, err.Error())
		return
	} else if err != nil {
		s.internal(w, "allow a removed account", err)
		return
	}
	who := auth.FromContext(r.Context()).Name
	s.deps.Logger.Info("removed account allowed again", "user", a.Username, "by", who)
	s.audit(r, audit.Entry{Action: "user.allow", Class: audit.AccountChange, Severity: 3,
		Message: who + " allowed " + a.Username + " to sign in with Microsoft again", Fields: map[string]string{"target": a.Username}})
	writeJSON(w, http.StatusOK, map[string]string{"status": "allowed"})
}

// --- Parsers ---

type parserSummary struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Format      string `json:"format"`
	UsedBy      int    `json:"used_by"`
	UpdatedAt   int64  `json:"updated_at"`
}

func (s *Server) handleListParsers(w http.ResponseWriter, r *http.Request) {
	list, err := s.deps.Repo.ListParsers(r.Context())
	if err != nil {
		s.internal(w, "list parsers", err)
		return
	}
	out := []parserSummary{}
	for _, p := range list {
		var def parser.Definition
		_ = json.Unmarshal([]byte(p.Definition), &def)
		out = append(out, parserSummary{p.ID, p.Name, def.Description, def.Format, p.UsedBy, p.UpdatedAt})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleParserTemplates(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, parser.Templates)
}

// handleParserSeverityDefaults gives the rules a new parser rates events by, for the editor's Reset button.
func (s *Server) handleParserSeverityDefaults(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, parser.DefaultSeverityRules())
}

func (s *Server) handleGetParser(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	p, err := s.deps.Repo.GetParser(r.Context(), id)
	if errors.Is(err, storage.ErrParserNotFound) {
		writeError(w, http.StatusNotFound, err.Error())
		return
	} else if err != nil {
		s.internal(w, "get parser", err)
		return
	}
	var def parser.Definition
	_ = json.Unmarshal([]byte(p.Definition), &def)
	def.Name = p.Name
	writeJSON(w, http.StatusOK, map[string]any{"id": p.ID, "used_by": p.UsedBy, "updated_at": p.UpdatedAt, "definition": def})
}

const maxParserBody = 256 << 10

// handleSaveParser creates (POST) or replaces (PUT /{id}) a parser.
func (s *Server) handleSaveParser(w http.ResponseWriter, r *http.Request) {
	var def parser.Definition
	if !decodeJSON(w, r, &def, maxParserBody) {
		return
	}
	compiled, err := parser.Compile(def)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	def = compiled.Definition()
	if len(def.Samples) > 50 {
		def.Samples = def.Samples[:50]
	}
	b, _ := json.Marshal(def)
	now := time.Now().UnixMilli()
	var id int64
	if r.Method == http.MethodPut {
		var ok bool
		if id, ok = pathID(w, r); !ok {
			return
		}
		err = s.deps.Repo.UpdateParser(r.Context(), id, def.Name, string(b), now)
	} else {
		id, err = s.deps.Repo.CreateParser(r.Context(), def.Name, string(b), now)
	}
	switch {
	case errors.Is(err, storage.ErrParserExists):
		writeError(w, http.StatusConflict, err.Error())
		return
	case errors.Is(err, storage.ErrParserNotFound):
		writeError(w, http.StatusNotFound, err.Error())
		return
	case err != nil:
		s.internal(w, "save parser", err)
		return
	}
	s.deps.Router.Invalidate()
	s.deps.Logger.Info("parser saved", "parser", def.Name, "by", auth.FromContext(r.Context()).Name)
	s.audit(r, audit.Entry{Action: "parser.save", Message: auth.FromContext(r.Context()).Name + " saved the parser " + def.Name,
		Fields: map[string]string{"target": def.Name}})
	status := http.StatusOK
	if r.Method == http.MethodPost {
		status = http.StatusCreated
	}
	writeJSON(w, status, map[string]any{"id": id, "definition": def})
}

func (s *Server) handleDeleteParser(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	switch err := s.deps.Repo.DeleteParser(r.Context(), id); {
	case errors.Is(err, storage.ErrParserNotFound):
		writeError(w, http.StatusNotFound, err.Error())
		return
	case err != nil:
		s.internal(w, "delete parser", err)
		return
	}
	s.deps.Router.Invalidate()
	s.audit(r, audit.Entry{Action: "parser.delete", Message: fmt.Sprintf("%s deleted parser %d", auth.FromContext(r.Context()).Name, id)})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

type testedLine struct {
	Line    string            `json:"line"`
	Matched bool              `json:"matched"`
	Error   string            `json:"error,omitempty"`
	Event   map[string]any    `json:"event,omitempty"`
	Extra   map[string]string `json:"extra,omitempty"`
	Fields  map[string]string `json:"fields,omitempty"` // every extracted value
}

// handleTestParser runs a (possibly unsaved) parser over sample lines, for
// the live preview in the parser editor.
func (s *Server) handleTestParser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Definition parser.Definition `json:"definition"`
		Lines      []string          `json:"lines"`
	}
	if !decodeJSON(w, r, &req, maxParserBody) {
		return
	}
	if req.Definition.Name == "" {
		req.Definition.Name = "preview"
	}
	p, err := parser.Compile(req.Definition)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	now := time.Now()
	out := []testedLine{}
	for _, line := range req.Lines {
		if len(out) == 200 {
			break
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		if len(line) > 8<<10 {
			line = line[:8<<10]
		}
		t := testedLine{Line: line}
		res, err := p.Parse(line, parser.Defaults{Now: now})
		if err != nil {
			t.Error = err.Error()
		} else {
			t.Matched = true
			ev := res.Event
			t.Event = map[string]any{"time": ev.Time, "severity_id": ev.SeverityID, "category_uid": ev.CategoryUID,
				"class_uid": ev.ClassUID, "message": ev.Message}
			for k, v := range map[string]string{"src_ip": ev.SrcIP(), "dst_ip": ev.DstIP(), "user": ev.UserName(),
				"host": ev.DeviceName(), "app": ev.ProductName()} {
				if v != "" {
					t.Event[k] = v
				}
			}
			if ev.SrcEndpoint != nil && ev.SrcEndpoint.Port != 0 {
				t.Event["src_port"] = ev.SrcEndpoint.Port
			}
			if ev.DstEndpoint != nil && ev.DstEndpoint.Port != 0 {
				t.Event["dst_port"] = ev.DstEndpoint.Port
			}
			t.Extra, t.Fields = res.Extra, res.Fields
		}
		out = append(out, t)
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": out})
}

// handleDraftParser writes a parser for sample lines with no AI model: the
// format, and which fields hold the time, addresses, user, message and
// severity. "text" is pasted text (pretty-printed JSON is split into
// objects); "lines" are lines as they are. The samples used come back too.
func (s *Server) handleDraftParser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Text  string   `json:"text"`
		Lines []string `json:"lines"`
	}
	if !decodeJSON(w, r, &req, maxParserBody) {
		return
	}
	lines := req.Lines
	if req.Text != "" {
		lines = parser.SplitSamples(req.Text)
	}
	if len(lines) > 50 {
		lines = lines[:50]
	}
	if len(lines) == 0 {
		writeError(w, http.StatusBadRequest, "Paste a few sample lines first.")
		return
	}
	def := parser.Draft(lines)
	matched := 0
	if p, err := parser.Compile(def); err == nil {
		for _, l := range lines {
			if _, err := p.Parse(l, parser.Defaults{}); err == nil {
				matched++
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"definition": def, "matched": matched, "total": len(lines), "lines": lines})
}

func (s *Server) handleSuggestParser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Lines []string `json:"lines"`
	}
	if !decodeJSON(w, r, &req, maxParserBody) {
		return
	}
	// Pretty-printed JSON pasted as samples becomes one object per line.
	req.Lines = parser.SplitSamples(strings.Join(req.Lines, "\n"))
	// A CPU-only model can take minutes; outlast the server's write timeout.
	// The context timeout is the hard limit, so the write deadline matches it.
	suggestParserTimeout := 4 * time.Minute
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(suggestParserTimeout))
	ctx, cancel := context.WithTimeout(r.Context(), suggestParserTimeout)
	defer cancel()
	sug, err := s.deps.AI.SuggestBy(ctx, auth.FromContext(r.Context()).Name, req.Lines)
	var bad ai.InputError
	switch {
	case errors.Is(err, ai.ErrOff):
		writeError(w, http.StatusNotFound, "Parser drafting is off. An admin can give it a worker and turn it on on the Agents page.")
		return
	case ai.IsPaused(err):
		writeError(w, http.StatusConflict, err.Error())
		return
	case errors.As(err, &bad):
		writeError(w, http.StatusBadRequest, err.Error())
		return
	case errors.Is(err, ai.ErrNotReady):
		writeError(w, http.StatusServiceUnavailable, "The AI model is still downloading or Ollama isn't reachable. Try again in a few minutes.")
		return
	case err != nil:
		s.deps.Logger.Warn("parser suggestion failed", "err", err)
		writeError(w, http.StatusBadGateway, "The AI model couldn't suggest a parser: "+err.Error())
		return
	}
	if p := auth.FromContext(r.Context()); p != nil {
		st := s.deps.AI.Status()
		where := map[string]string{ai.ProviderCloud: "OpenRouter"}[st.Provider]
		if where == "" {
			where = "this server"
		}
		failed := ""
		if sug.ModelError != "" {
			failed = "; the model didn't answer, so SIEMLite's own draft was returned"
		}
		s.audit(r, audit.Entry{Action: "parser.suggest", Message: fmt.Sprintf("%s asked for a parser suggestion from %d sample lines (model %s, %s%s)", p.Name, len(req.Lines), st.Model, where, failed)})
	}
	writeJSON(w, http.StatusOK, sug)
}
