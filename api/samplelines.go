package api

import (
	"errors"
	"net/http"
	"strconv"

	"siemlite/pkg/parser"
	"siemlite/pkg/storage"
)

const (
	// sampleScan is how many of a source's newest lines are read to pick samples from.
	sampleScan = 2000
	// samplePick is how many sample lines are returned.
	samplePick = 20
	// sampleCountCap is where a source's line count stops ("10,000 or more").
	sampleCountCap = 10000
)

type sampleSource struct {
	ID    int64  `json:"id"`
	Name  string `json:"name"`
	Kind  string `json:"kind"`
	Lines int    `json:"lines"` // stored lines, up to sampleCountCap
	More  bool   `json:"more"`  // more than sampleCountCap
}

// handleSampleSources lists the sources with stored lines to pull parser
// samples from. SIEMLite's own audit log is left out: it has its own parser.
func (s *Server) handleSampleSources(w http.ResponseWriter, r *http.Request) {
	list, err := s.deps.Repo.ListSources(r.Context())
	if err != nil {
		s.internal(w, "list sources", err)
		return
	}
	out := []sampleSource{}
	for _, src := range list {
		if src.Kind == storage.SourceInternal {
			continue
		}
		n, err := s.deps.Repo.CountSourceLines(r.Context(), src.ID, sampleCountCap+1)
		if err != nil {
			s.internal(w, "count source lines", err)
			return
		}
		if n == 0 {
			continue
		}
		out = append(out, sampleSource{ID: src.ID, Name: src.Name, Kind: src.Kind, Lines: min(n, sampleCountCap), More: n > sampleCountCap})
	}
	writeJSON(w, http.StatusOK, out)
}

// handleSampleLines returns up to samplePick of a source's recent lines, one
// of each kind of message where it can, for the parser editor.
func (s *Server) handleSampleLines(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.URL.Query().Get("source"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "Choose a source.")
		return
	}
	src, err := s.deps.Repo.GetSource(r.Context(), id)
	if errors.Is(err, storage.ErrSourceNotFound) || (err == nil && src.Kind == storage.SourceInternal) {
		writeError(w, http.StatusNotFound, "That source no longer exists.")
		return
	}
	if err != nil {
		s.internal(w, "get source", err)
		return
	}
	recent, err := s.deps.Repo.RecentSourceLines(r.Context(), id, sampleScan)
	if err != nil {
		s.internal(w, "recent source lines", err)
		return
	}
	lines := parser.VariedSamples(recent, samplePick)
	if lines == nil {
		lines = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"source": src.Name, "lines": lines})
}
