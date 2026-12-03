package api

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"siemlite/pkg/auth"
	"siemlite/pkg/storage"
)

// suggestMax is how many values one request gives back.
const suggestMax = 5

// handleSuggest lists values for the search box to complete: field=source&prefix=fw gives the
// sources whose names start with "fw". A user limited to some sources is given only values
// found in those sources (source names included), exactly as a search would show them.
func (s *Server) handleSuggest(w http.ResponseWriter, r *http.Request) {
	field := strings.ToLower(r.URL.Query().Get("field"))
	prefix := strings.TrimSpace(r.URL.Query().Get("prefix"))
	if len(prefix) > 100 {
		writeError(w, http.StatusBadRequest, "prefix: too long")
		return
	}
	p := auth.FromContext(r.Context())
	out := []string{}
	switch {
	case field == "source":
		list, err := s.deps.Repo.ListSources(r.Context())
		if err != nil {
			s.internal(w, "suggest sources", err)
			return
		}
		allowed := map[int64]bool{}
		for _, id := range p.Sources {
			allowed[id] = true
		}
		for _, src := range list {
			if p.Restricted() && !allowed[src.ID] {
				continue
			}
			if strings.HasPrefix(strings.ToLower(src.Name), strings.ToLower(prefix)) && len(out) < suggestMax {
				out = append(out, src.Name)
			}
		}
	case storage.SuggestableField(field):
		f := storage.Filter{}
		if p.Restricted() {
			f.Restrict, f.AllowedSources = true, p.Sources
		}
		ctx, cancel := context.WithTimeout(r.Context(), 1500*time.Millisecond)
		defer cancel()
		vals, err := s.deps.Repo.SuggestValues(ctx, field, prefix, suggestMax, f)
		if err != nil {
			s.internal(w, "suggest "+strconv.Quote(field), err)
			return
		}
		out = vals
	default:
		writeError(w, http.StatusBadRequest, "field: no suggestions for that field")
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, http.StatusOK, map[string]any{"values": out})
}
