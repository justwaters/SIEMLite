package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
)

// KEV is one entry of CISA's catalog of known exploited vulnerabilities, with its
// EPSS score (the chance it is exploited in the next 30 days) when known.
type KEV struct {
	CVE            string   `json:"cve"`
	Vendor         string   `json:"vendor"`
	Product        string   `json:"product"`
	Name           string   `json:"name"`
	Description    string   `json:"description"`
	RequiredAction string   `json:"required_action"`
	DateAdded      string   `json:"date_added"`
	DueDate        string   `json:"due_date"`
	Ransomware     bool     `json:"ransomware"`
	CWEs           []string `json:"cwes"`
	EPSS           *float64 `json:"epss"`
	EPSSPct        *float64 `json:"epss_percentile"`
}

// CVEHit is a count of attempts on one CVE, to add to what is stored.
type CVEHit struct {
	CVE       string
	Count     int64
	FirstMs   int64
	LastMs    int64
	LastSrcIP string
}

// CVELookup is a CVE's details as fetched from NVD or OSV.
type CVELookup struct {
	Body      json.RawMessage `json:"data"`
	FetchedAt int64           `json:"fetched_at"`
}

// CVEItem is a CVE for the CVE List: its catalog entry, attempts seen here, and any
// details fetched for it. Catalog fields are empty for a CVE that left the catalog.
type CVEItem struct {
	KEV
	InCatalog bool                 `json:"in_catalog"`
	Hits      int64                `json:"hits"`
	FirstSeen int64                `json:"first_seen,omitempty"`
	LastSeen  int64                `json:"last_seen,omitempty"`
	LastSrcIP string               `json:"last_src_ip,omitempty"`
	Lookups   map[string]CVELookup `json:"lookups"`
}

// CVEFilter selects CVEs for ListCVEs.
type CVEFilter struct {
	Query  string // words matched against the id, vendor, product and name
	Seen   bool   // only CVEs attempted here
	Limit  int
	Offset int
}

// ReplaceKEV replaces the catalog. An entry with no EPSS score keeps the score it had,
// so a failed EPSS download doesn't blank the ranking.
func (r *Repository) ReplaceKEV(ctx context.Context, list []KEV) error {
	tx, err := r.db.Write.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	type score struct{ epss, pct sql.NullFloat64 }
	old := map[string]score{}
	rows, err := tx.QueryContext(ctx, `SELECT cve_id, epss, epss_pct FROM cve_kev WHERE epss IS NOT NULL`)
	if err != nil {
		return fmt.Errorf("read EPSS scores: %w", err)
	}
	for rows.Next() {
		var id string
		var s score
		if err := rows.Scan(&id, &s.epss, &s.pct); err != nil {
			rows.Close()
			return err
		}
		old[id] = s
	}
	rows.Close()
	if _, err := tx.ExecContext(ctx, `DELETE FROM cve_kev`); err != nil {
		return err
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT OR REPLACE INTO cve_kev (cve_id, vendor, product, name, description,
		required_action, date_added, due_date, ransomware, cwes, epss, epss_pct) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, k := range list {
		s := old[k.CVE]
		if k.EPSS != nil {
			s = score{sql.NullFloat64{Float64: *k.EPSS, Valid: true}, sql.NullFloat64{}}
			if k.EPSSPct != nil {
				s.pct = sql.NullFloat64{Float64: *k.EPSSPct, Valid: true}
			}
		}
		if _, err := stmt.ExecContext(ctx, k.CVE, k.Vendor, k.Product, k.Name, k.Description, k.RequiredAction,
			k.DateAdded, k.DueDate, k.Ransomware, strings.Join(k.CWEs, ","), s.epss, s.pct); err != nil {
			return fmt.Errorf("store %s: %w", k.CVE, err)
		}
	}
	return tx.Commit()
}

// KEVNames returns every catalog CVE id with its name.
func (r *Repository) KEVNames(ctx context.Context) (map[string]string, error) {
	rows, err := r.db.Read.QueryContext(ctx, `SELECT cve_id, name FROM cve_kev`)
	if err != nil {
		return nil, fmt.Errorf("read the CVE catalog: %w", err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		out[id] = name
	}
	return out, rows.Err()
}

// AddCVEHits adds counts of attempts.
func (r *Repository) AddCVEHits(ctx context.Context, hits []CVEHit) error {
	if len(hits) == 0 {
		return nil
	}
	tx, err := r.db.Write.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, h := range hits {
		if _, err := tx.ExecContext(ctx, `INSERT INTO cve_hits (cve_id, hits, first_seen, last_seen, last_src_ip)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (cve_id) DO UPDATE SET hits = hits + excluded.hits,
				first_seen = MIN(first_seen, excluded.first_seen),
				last_src_ip = CASE WHEN excluded.last_seen >= last_seen AND excluded.last_src_ip <> '' THEN excluded.last_src_ip ELSE last_src_ip END,
				last_seen = MAX(last_seen, excluded.last_seen)`,
			h.CVE, h.Count, h.FirstMs, h.LastMs, h.LastSrcIP); err != nil {
			return fmt.Errorf("count attempts on %s: %w", h.CVE, err)
		}
	}
	return tx.Commit()
}

// ListCVEs returns a page of CVEs, highest EPSS score first, and how many match.
func (r *Repository) ListCVEs(ctx context.Context, f CVEFilter) ([]CVEItem, int, error) {
	from := `cve_kev k LEFT JOIN cve_hits h ON h.cve_id = k.cve_id`
	id := "k.cve_id"
	if f.Seen {
		// Attempts on a CVE that has since left the catalog still show.
		from = `cve_hits h LEFT JOIN cve_kev k ON k.cve_id = h.cve_id`
		id = "h.cve_id"
	}
	var where []string
	var args []any
	for _, w := range strings.Fields(f.Query) {
		like := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(w) + "%"
		where = append(where, `(`+id+` LIKE ? ESCAPE '\' OR k.vendor LIKE ? ESCAPE '\' OR k.product LIKE ? ESCAPE '\' OR k.name LIKE ? ESCAPE '\')`)
		args = append(args, like, like, like, like)
	}
	cond := ""
	if len(where) > 0 {
		cond = " WHERE " + strings.Join(where, " AND ")
	}
	var total int
	if err := r.db.Read.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+from+cond, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count CVEs: %w", err)
	}
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := r.db.Read.QueryContext(ctx, `SELECT `+id+`, k.cve_id IS NOT NULL, COALESCE(k.vendor, ''), COALESCE(k.product, ''),
		COALESCE(k.name, ''), COALESCE(k.description, ''), COALESCE(k.required_action, ''), COALESCE(k.date_added, ''),
		COALESCE(k.due_date, ''), COALESCE(k.ransomware, 0), COALESCE(k.cwes, ''), k.epss, k.epss_pct,
		COALESCE(h.hits, 0), COALESCE(h.first_seen, 0), COALESCE(h.last_seen, 0), COALESCE(h.last_src_ip, '')
		FROM `+from+cond+` ORDER BY k.epss IS NULL, k.epss DESC, `+id+` DESC LIMIT ? OFFSET ?`,
		append(args, limit, max(f.Offset, 0))...)
	if err != nil {
		return nil, 0, fmt.Errorf("list CVEs: %w", err)
	}
	defer rows.Close()
	var out []CVEItem
	index := map[string]int{}
	for rows.Next() {
		var it CVEItem
		var cwes string
		var epss, pct sql.NullFloat64
		if err := rows.Scan(&it.CVE, &it.InCatalog, &it.Vendor, &it.Product, &it.Name, &it.Description, &it.RequiredAction,
			&it.DateAdded, &it.DueDate, &it.Ransomware, &cwes, &epss, &pct, &it.Hits, &it.FirstSeen, &it.LastSeen, &it.LastSrcIP); err != nil {
			return nil, 0, err
		}
		it.CWEs = []string{}
		if cwes != "" {
			it.CWEs = strings.Split(cwes, ",")
		}
		if epss.Valid {
			it.EPSS = &epss.Float64
		}
		if pct.Valid {
			it.EPSSPct = &pct.Float64
		}
		it.Lookups = map[string]CVELookup{}
		index[it.CVE] = len(out)
		out = append(out, it)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if len(out) > 0 {
		ids := make([]any, 0, len(out))
		for _, it := range out {
			ids = append(ids, it.CVE)
		}
		lr, err := r.db.Read.QueryContext(ctx, `SELECT cve_id, source, body, fetched_at FROM cve_lookups WHERE cve_id IN (?`+
			strings.Repeat(", ?", len(ids)-1)+`)`, ids...)
		if err != nil {
			return nil, 0, fmt.Errorf("read CVE details: %w", err)
		}
		defer lr.Close()
		for lr.Next() {
			var cid, src, body string
			var at int64
			if err := lr.Scan(&cid, &src, &body, &at); err != nil {
				return nil, 0, err
			}
			out[index[cid]].Lookups[src] = CVELookup{Body: json.RawMessage(body), FetchedAt: at}
		}
		if err := lr.Err(); err != nil {
			return nil, 0, err
		}
	}
	return out, total, nil
}

// CVEStats is how big the catalog is and how many of its CVEs were attempted here.
func (r *Repository) CVEStats(ctx context.Context) (catalog, seen int, err error) {
	err = r.db.Read.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM cve_kev), (SELECT COUNT(*) FROM cve_hits)`).Scan(&catalog, &seen)
	return catalog, seen, err
}

// SaveCVELookup keeps details fetched for a CVE, replacing earlier ones from that source.
func (r *Repository) SaveCVELookup(ctx context.Context, cve, source string, body []byte, atMs int64) error {
	_, err := r.db.Write.ExecContext(ctx, `INSERT OR REPLACE INTO cve_lookups (cve_id, source, body, fetched_at) VALUES (?, ?, ?, ?)`,
		cve, source, string(body), atMs)
	if err != nil {
		return fmt.Errorf("save %s details for %s: %w", source, cve, err)
	}
	return nil
}

// ExploitRuleName is the built-in alert rule for attempts on known exploited vulnerabilities.
const ExploitRuleName = "Exploit attempt on a known exploited vulnerability"

// EnsureExploitRule adds the built-in exploit-attempt rule when it isn't there yet,
// switched on. Like EnsureTravelRule it never changes an existing rule.
func (r *Repository) EnsureExploitRule(ctx context.Context, nowMs int64) error {
	_, err := r.db.Write.ExecContext(ctx, `INSERT OR IGNORE INTO alert_rules (name, description, enabled, severity, query,
		threat_only, group_by, threshold, window_minutes, builtin, created_at, updated_at, kind)
		VALUES (?, ?, 1, 4, 'cve=true', 0, 'src_ip', 1, 60, 1, ?, ?, 'match')`,
		ExploitRuleName,
		"An event shows an attempt on a vulnerability in CISA's catalog of known exploited vulnerabilities: the log names "+
			"the CVE (as intrusion detection and web firewall logs do) or the request matches a known exploit. See Intel, CVE List.",
		nowMs, nowMs)
	if err != nil {
		return fmt.Errorf("add the %s rule: %w", ExploitRuleName, err)
	}
	return nil
}
