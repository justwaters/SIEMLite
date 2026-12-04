package api

import (
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"siemlite/pkg/auth"
	"siemlite/pkg/storage"
)

// ipReportMaxWindow is the longest window an IP report covers, the same 90 days the dashboard allows.
const ipReportMaxWindow = 90 * 24 * time.Hour

// ipReportBuckets are the bar widths the report chooses from, narrowest first.
var ipReportBuckets = []time.Duration{
	time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute, time.Hour, 3 * time.Hour,
	6 * time.Hour, 12 * time.Hour, 24 * time.Hour,
}

// handleIPReport gives the IP Report page its numbers: GET /api/v1/ip-report?ip=1.2.3.4&amount=24&unit=hours.
// The window is the last amount minutes, hours or days. The points are as many as fit about 48 to a
// chart. Only events from the caller's sources are counted, so a limited user sees only their share.
func (s *Server) handleIPReport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	addr, err := netip.ParseAddr(q.Get("ip"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "ip must be an IP address")
		return
	}
	addr = addr.Unmap()
	amount := 24
	if v := q.Get("amount"); v != "" {
		if amount, err = strconv.Atoi(v); err != nil || amount < 1 {
			writeError(w, http.StatusBadRequest, "amount must be a whole number, 1 or more")
			return
		}
	}
	unit := time.Hour
	switch q.Get("unit") {
	case "minutes":
		unit = time.Minute
	case "", "hours":
	case "days":
		unit = 24 * time.Hour
	default:
		writeError(w, http.StatusBadRequest, "unit must be minutes, hours or days")
		return
	}
	if amount > int(ipReportMaxWindow/unit) {
		writeError(w, http.StatusBadRequest, "the window is at most 90 days")
		return
	}
	window := time.Duration(amount) * unit

	bucket := ipReportBuckets[len(ipReportBuckets)-1]
	for _, b := range ipReportBuckets {
		if window/b <= 48 {
			bucket = b
			break
		}
	}
	// Whole buckets, aligned so the last one is the one that holds now.
	n := int64((window + bucket - 1) / bucket)
	end := time.Now().Truncate(bucket).Add(bucket)
	start := end.Add(-time.Duration(n) * bucket)

	f := storage.Filter{}
	if p := auth.FromContext(r.Context()); p.Restricted() {
		f.Restrict, f.AllowedSources = true, p.Sources
	}
	rep, err := s.deps.Repo.IPReport(r.Context(), addr.String(), start.UnixMilli(), end.UnixMilli(), bucket.Milliseconds(), f)
	if err != nil {
		s.internal(w, "ip report", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ip": addr.String(), "amount": amount, "unit": q.Get("unit"), "start": start.UnixMilli(), "end": end.UnixMilli(),
		"bucket_ms": bucket.Milliseconds(), "report": rep,
	})
}
