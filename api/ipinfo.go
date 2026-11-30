package api

import (
	"net/http"
	"net/netip"

	"siemlite/pkg/enrich"
	"siemlite/pkg/ocsf"
)

// handleIPInfo says what SIEMLite knows about one address: where it is, which network it belongs to, and the threat lists it is on.
// It is what the page's address tooltip shows for an address that is only text (in a message or a raw log, say), where there is no stored
// event enrichment to read. It answers for any signed-in user who can search; it reads no events.
func (s *Server) handleIPInfo(w http.ResponseWriter, r *http.Request) {
	addr, err := netip.ParseAddr(r.PathValue("ip"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "that isn't an IP address")
		return
	}
	addr = addr.Unmap()
	out := struct {
		IP               string                   `json:"ip"`
		Private          bool                     `json:"private"`
		Location         *enrich.Location         `json:"location,omitempty"`
		AutonomousSystem *enrich.AutonomousSystem `json:"autonomous_system,omitempty"`
		ThreatIntel      []enrich.IntelMatch      `json:"threat_intel,omitempty"`
		GeoIP            string                   `json:"geoip"`
	}{IP: addr.String(), Private: !addr.IsGlobalUnicast() || addr.IsPrivate(), GeoIP: s.geoipSource()}
	if s.deps.Enricher != nil {
		ev := &ocsf.Event{SrcEndpoint: &ocsf.Endpoint{IP: addr.String()}}
		var d enrich.Data
		s.deps.Enricher.Enrich(ev, &d)
		if d.Src != nil {
			out.Location, out.AutonomousSystem = d.Src.Location, d.Src.AutonomousSystem
		}
		out.ThreatIntel = d.ThreatIntel
	}
	w.Header().Set("Cache-Control", "private, max-age=60")
	writeJSON(w, http.StatusOK, out)
}
