package api

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"siemlite/pkg/audit"
	"siemlite/pkg/auth"
	"siemlite/pkg/cve"
	"siemlite/pkg/storage"
)

// The CVE List on the Intel page: CISA's known exploited vulnerabilities, ranked
// by EPSS, with the ones attempted here first (pkg/cve).

func (s *Server) handleListCVEs(w http.ResponseWriter, r *http.Request) {
	if s.deps.CVE == nil {
		writeError(w, http.StatusNotImplemented, "this server has no CVE list")
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	f := storage.CVEFilter{Query: strings.TrimSpace(q.Get("q")), Seen: q.Get("seen") == "1", Limit: limit, Offset: offset}
	if len(f.Query) > 200 {
		writeError(w, http.StatusBadRequest, "The search is too long.")
		return
	}
	items, total, err := s.deps.Repo.ListCVEs(r.Context(), f)
	if err != nil {
		s.internal(w, "list CVEs", err)
		return
	}
	if items == nil {
		items = []storage.CVEItem{}
	}
	st, err := s.deps.CVE.State(r.Context())
	if err != nil {
		s.internal(w, "read the CVE catalog state", err)
		return
	}
	catalog, seen, err := s.deps.Repo.CVEStats(r.Context())
	if err != nil {
		s.internal(w, "count CVEs", err)
		return
	}
	st.Count = catalog
	writeJSON(w, http.StatusOK, map[string]any{"state": st, "seen": seen, "items": items, "total": total})
}

func (s *Server) handleSaveCVESettings(w http.ResponseWriter, r *http.Request) {
	if s.deps.CVE == nil {
		writeError(w, http.StatusNotImplemented, "this server has no CVE list")
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if !decodeJSON(w, r, &req, 1<<10) {
		return
	}
	if req.Enabled == nil {
		writeError(w, http.StatusBadRequest, "Say whether to download the catalog (enabled).")
		return
	}
	if err := s.deps.CVE.SetEnabled(r.Context(), *req.Enabled); err != nil {
		s.internal(w, "save the CVE settings", err)
		return
	}
	verb := "stopped downloading"
	if *req.Enabled {
		verb = "turned on downloading"
	}
	s.audit(r, audit.Entry{Action: "intel.cve.settings", Severity: 2,
		Message: fmt.Sprintf("%s %s CISA's catalog of known exploited vulnerabilities", auth.FromContext(r.Context()).Name, verb)})
	st, err := s.deps.CVE.State(r.Context())
	if err != nil {
		s.internal(w, "read the CVE catalog state", err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleRefreshCVEs(w http.ResponseWriter, r *http.Request) {
	if s.deps.CVE == nil {
		writeError(w, http.StatusNotImplemented, "this server has no CVE list")
		return
	}
	if on, err := s.deps.CVE.Enabled(r.Context()); err != nil {
		s.internal(w, "read the CVE settings", err)
		return
	} else if !on {
		writeError(w, http.StatusConflict, "Downloading the catalog is off. Turn it on first.")
		return
	}
	s.deps.CVE.RefreshAsync()
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "started"})
}

func (s *Server) handleLookupCVE(w http.ResponseWriter, r *http.Request) {
	if s.deps.CVE == nil {
		writeError(w, http.StatusNotImplemented, "this server has no CVE list")
		return
	}
	id, source := r.PathValue("id"), r.PathValue("source")
	res, err := s.deps.CVE.Lookup(r.Context(), id, source)
	var le *cve.LookupError
	if errors.As(err, &le) {
		writeError(w, le.Status, le.Msg)
		return
	}
	if err != nil {
		s.internal(w, "look up a CVE", err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}
