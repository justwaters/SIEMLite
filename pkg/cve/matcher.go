// Package cve keeps CISA's catalog of known exploited vulnerabilities (KEV) with
// EPSS scores, finds attempts on them in incoming events, and fetches a CVE's
// details from NVD and OSV.
package cve

import (
	"context"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"siemlite/pkg/enrich"
	"siemlite/pkg/ocsf"
	"siemlite/pkg/storage"
)

const (
	maxScan    = 64 << 10 // bytes of a line that are looked at
	maxMatches = 10       // attempts recorded for one event
	maxNamed   = 20       // CVE ids read from one line
)

var cveRe = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,7}\b`)

// Matcher is the enricher that finds attempts on known exploited vulnerabilities:
// a CVE in the catalog named in the line (intrusion detection and web firewall logs
// name what they caught), or a line matching one of the Signatures. It counts them
// for the CVE List until Flush stores the counts.
type Matcher struct {
	names atomic.Pointer[map[string]string] // catalog id -> name; nil until loaded

	mu   sync.Mutex
	hits map[string]*storage.CVEHit
}

// NewMatcher returns a matcher with no catalog: until one is loaded, only the
// Signatures (all for catalog CVEs) are matched.
func NewMatcher() *Matcher { return &Matcher{hits: map[string]*storage.CVEHit{}} }

// SetCatalog swaps in the catalog's CVE ids and names.
func (m *Matcher) SetCatalog(names map[string]string) { m.names.Store(&names) }

// self reports whether ev is SIEMLite's own audit event, which can name a CVE (a
// lookup, a rule) without anything being attacked. It goes by ev.Audit, which only
// pkg/audit sets, never by fields a log sender controls such as the product name.
func self(ev *ocsf.Event) bool { return ev.Audit }

// Enrich implements enrich.Enricher.
func (m *Matcher) Enrich(ev *ocsf.Event, d *enrich.Data) {
	raw := ev.RawData
	if raw == "" || self(ev) {
		return
	}
	if len(raw) > maxScan {
		raw = raw[:maxScan]
	}
	var catalog map[string]string
	if p := m.names.Load(); p != nil {
		catalog = *p
	}
	var found []enrich.ExploitMatch
	seen := map[string]bool{}
	add := func(id, how, sig string) {
		if seen[id] || len(found) >= maxMatches {
			return
		}
		seen[id] = true
		found = append(found, enrich.ExploitMatch{CVE: id, Name: catalog[id], How: how, Signature: sig})
	}
	if len(catalog) > 0 && (strings.Contains(raw, "CVE-") || strings.Contains(raw, "cve-") || strings.Contains(raw, "Cve-")) {
		for _, s := range cveRe.FindAllString(raw, maxNamed) {
			if id := strings.ToUpper(s); catalog[id] != "" {
				add(id, "named", "")
			}
		}
	}
	lower := strings.ToLower(raw)
	for i := range Signatures {
		sig := &Signatures[i]
		if !strings.Contains(lower, sig.Literal) || !sig.Re.MatchString(raw) {
			continue
		}
		for _, id := range sig.CVEs {
			// Signatures are for catalog CVEs; one that has left the catalog is dropped.
			if catalog == nil || catalog[id] != "" {
				name := catalog[id]
				if name == "" {
					name = sig.Name
				}
				if !seen[id] && len(found) < maxMatches {
					seen[id] = true
					found = append(found, enrich.ExploitMatch{CVE: id, Name: name, How: "signature", Signature: sig.Name})
				}
			}
		}
	}
	if len(found) == 0 {
		return
	}
	d.Exploits = append(d.Exploits, found...)
	m.count(found, ev)
}

func (m *Matcher) count(found []enrich.ExploitMatch, ev *ocsf.Event) {
	at := ev.Time
	if at <= 0 {
		at = time.Now().UnixMilli()
	}
	src := ev.SrcIP()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, f := range found {
		h := m.hits[f.CVE]
		if h == nil {
			h = &storage.CVEHit{CVE: f.CVE, FirstMs: at, LastMs: at}
			m.hits[f.CVE] = h
		}
		h.Count++
		h.FirstMs = min(h.FirstMs, at)
		if at >= h.LastMs {
			h.LastMs = at
			if src != "" {
				h.LastSrcIP = src
			}
		}
	}
}

// HitStore is where Flush puts the counts.
type HitStore interface {
	AddCVEHits(ctx context.Context, hits []storage.CVEHit) error
}

// Flush stores the counts gathered since the last Flush. On failure they are kept
// for the next one.
func (m *Matcher) Flush(ctx context.Context, store HitStore) error {
	m.mu.Lock()
	if len(m.hits) == 0 {
		m.mu.Unlock()
		return nil
	}
	pending := m.hits
	m.hits = map[string]*storage.CVEHit{}
	m.mu.Unlock()
	list := make([]storage.CVEHit, 0, len(pending))
	for _, h := range pending {
		list = append(list, *h)
	}
	if err := store.AddCVEHits(ctx, list); err != nil {
		m.mu.Lock()
		for id, h := range pending { // put them back, merged with any new ones
			if cur := m.hits[id]; cur != nil {
				cur.Count += h.Count
				cur.FirstMs = min(cur.FirstMs, h.FirstMs)
				if h.LastMs > cur.LastMs {
					cur.LastMs, cur.LastSrcIP = h.LastMs, h.LastSrcIP
				}
			} else {
				m.hits[id] = h
			}
		}
		m.mu.Unlock()
		return err
	}
	return nil
}
