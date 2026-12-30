package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

var (
	ErrRuleNotFound  = errors.New("rule not found")
	ErrRuleExists    = errors.New("a rule with that name already exists")
	ErrAlertNotFound = errors.New("alert not found")
)

// Alert statuses.
const (
	AlertOpen         = "open"
	AlertAcknowledged = "acknowledged"
	AlertClosed       = "closed"
)

// Rule kinds. A "match" rule raises an alert when at least Threshold matching
// events, grouped by GroupBy, arrive within WindowMinutes. A volume rule
// watches one source (SourceID) and raises an alert when it has sent more
// than (volume_over) or fewer than (volume_under) Threshold events in the
// last WindowMinutes.
const (
	RuleMatch       = "match"
	RuleVolumeOver  = "volume_over"
	RuleVolumeUnder = "volume_under"
	// The repeat kinds raise one alert per user when the user is involved in at least Threshold events
	// within WindowMinutes that share a severity level (repeat_severity), a keyword (repeat_keyword)
	// or both (repeat_both). The keywords are the comma-separated list in Query (see RepeatKeywords);
	// for repeat_severity Query is an ordinary search filter, usually empty.
	RuleRepeatSeverity = "repeat_severity"
	RuleRepeatKeyword  = "repeat_keyword"
	RuleRepeatBoth     = "repeat_both"
)

// IsRepeat reports whether the rule counts repeated events of one user.
func (r Rule) IsRepeat() bool {
	return r.Kind == RuleRepeatSeverity || r.Kind == RuleRepeatKeyword || r.Kind == RuleRepeatBoth
}

// The alert_rules.kind column only accepts match, volume_over and volume_under (a CHECK made when the
// column was added), and changing that takes a schema migration. A repeat rule is therefore stored as a
// match rule whose query starts with repeatMark, its kind and repeatMark again; SaveRule writes it that
// way and scanRule reads it back, so nothing else sees the difference. A version that doesn't know
// repeat rules reads the query as a search it can't run, and the rule does nothing.
const repeatMark = "\x1e"

// HasRepeatMark reports whether a search text would be taken for a stored repeat rule: no rule's own
// query may contain the mark.
func HasRepeatMark(query string) bool { return strings.Contains(query, repeatMark) }

func encodeRepeat(kind, query string) string { return repeatMark + kind + repeatMark + query }

func decodeRepeat(query string) (kind, rest string, ok bool) {
	after, found := strings.CutPrefix(query, repeatMark)
	if !found {
		return "", query, false
	}
	kind, rest, found = strings.Cut(after, repeatMark)
	if !found || !(Rule{Kind: kind}).IsRepeat() {
		return "", query, false
	}
	return kind, rest, true
}

// RepeatKeywords reads the keyword list of a repeat rule: items separated by commas, each a word or a
// phrase, trimmed, with inner runs of white space made one space, double quotes dropped (they would
// only be punctuation to the search index), empty items left out and repeats (in any case) kept once.
func RepeatKeywords(list string) []string {
	var out []string
	seen := map[string]bool{}
	for _, item := range strings.Split(list, ",") {
		item = strings.Join(strings.Fields(strings.ReplaceAll(item, `"`, " ")), " ")
		if k := strings.ToLower(item); item != "" && !seen[k] {
			seen[k] = true
			out = append(out, item)
		}
	}
	return out
}

// KeywordPhrase is a keyword as a full-text phrase that matches the words in it, in order, and can
// never be read as search syntax (RepeatKeywords has taken the quotes out).
func KeywordPhrase(keyword string) string { return `"` + strings.ReplaceAll(keyword, `"`, "") + `"` }

// RepeatSearch is the search that finds the events with any of the keywords (for the events behind an
// alert), or "" when the rule has none.
func RepeatSearch(list string) string {
	var ph []string
	for _, k := range RepeatKeywords(list) {
		ph = append(ph, KeywordPhrase(k))
	}
	return strings.Join(ph, " OR ")
}

// IsVolume reports whether the rule watches a source's volume.
func (r Rule) IsVolume() bool { return r.Kind == RuleVolumeOver || r.Kind == RuleVolumeUnder }

// Rule is an alert rule; see the kinds above.
type Rule struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Kind        string `json:"kind"` // match, volume_over or volume_under
	Enabled     bool   `json:"enabled"`
	Severity    int    `json:"severity"` // the alert's severity
	Query       string `json:"query"`    // FTS5 expression; empty matches everything
	MinSeverity *int   `json:"min_severity,omitempty"`
	ThreatOnly  bool   `json:"threat_only"`
	SourceID    *int64 `json:"source_id,omitempty"`
	GroupBy     string `json:"group_by"` // "", src_ip, dst_ip, user, host or source
	// BlockListID is the dynamic block list whose address (the src_ip or dst_ip the rule groups by)
	// each alert of the rule strikes; nil for none.
	BlockListID   *int64 `json:"block_list_id,omitempty"`
	Threshold     int    `json:"threshold"`
	WindowMinutes int    `json:"window_minutes"`
	Builtin       bool   `json:"builtin"`
	CreatedAt     int64  `json:"created_at"`
	UpdatedAt     int64  `json:"updated_at"`

	// Conds are field terms read out of Query (action=ingest.late), set by the alert
	// engine before it asks for a rule's events; they are never stored.
	Conds []Cond `json:"-"`

	// BySeverity and NeedGroup are set by the alert engine for a repeat rule's counts, never stored.
	// BySeverity splits each group by the event's exact severity (the group value is the group, a
	// unit separator, then the severity). NeedGroup leaves out events that have no value to group by.
	BySeverity bool `json:"-"`
	NeedGroup  bool `json:"-"`
}

// GroupSep separates the group from the severity in a BySeverity group value.
const GroupSep = "\x1f"

// Alert is a rule that fired, for one group value.
type Alert struct {
	ID         int64  `json:"id"`
	RuleID     *int64 `json:"rule_id,omitempty"`
	RuleName   string `json:"rule_name"`
	Severity   int    `json:"severity"`
	GroupBy    string `json:"group_by"`
	GroupValue string `json:"group_value"`
	// GroupLabel is what to show for GroupValue when that is not readable as it is: the
	// name of the source whose id a "source" group holds. Empty when GroupValue reads fine.
	GroupLabel string `json:"group_label,omitempty"`
	Status     string `json:"status"`
	Count      int64  `json:"count"`
	FirstSeen  int64  `json:"first_seen"`
	LastSeen   int64  `json:"last_seen"`
	CreatedAt  int64  `json:"created_at"`
	UpdatedAt  int64  `json:"updated_at"`
	UpdatedBy  string `json:"updated_by,omitempty"`
	// Note says why a hand-raised alert (one with no rule) was raised.
	Note string `json:"note,omitempty"`
	// CloseNote is why a closed alert was closed (by whom: UpdatedBy). Empty unless the alert is closed.
	CloseNote string `json:"close_note,omitempty"`
	// BlockOutcome says what striking the alert's address on its rule's block list did (blocked, or
	// why not); empty when the rule has no block list.
	BlockOutcome string `json:"block_outcome,omitempty"`
}

const ruleCols = `id, name, description, enabled, severity, query, min_severity, threat_only, source_id, group_by,
	threshold, window_minutes, builtin, created_at, updated_at, kind, block_list_id`

func scanRule(row interface{ Scan(...any) error }) (*Rule, error) {
	var r Rule
	var minSev, src, block sql.NullInt64
	if err := row.Scan(&r.ID, &r.Name, &r.Description, &r.Enabled, &r.Severity, &r.Query, &minSev, &r.ThreatOnly, &src,
		&r.GroupBy, &r.Threshold, &r.WindowMinutes, &r.Builtin, &r.CreatedAt, &r.UpdatedAt, &r.Kind, &block); err != nil {
		return nil, err
	}
	if block.Valid {
		r.BlockListID = &block.Int64
	}
	if kind, rest, ok := decodeRepeat(r.Query); ok && r.Kind == RuleMatch {
		r.Kind, r.Query = kind, rest
	}
	if minSev.Valid {
		v := int(minSev.Int64)
		r.MinSeverity = &v
	}
	if src.Valid {
		r.SourceID = &src.Int64
	}
	return &r, nil
}

// ListRules returns every rule by name.
func (r *Repository) ListRules(ctx context.Context) ([]Rule, error) {
	rows, err := r.db.Read.QueryContext(ctx, `SELECT `+ruleCols+` FROM alert_rules ORDER BY name COLLATE NOCASE`)
	if err != nil {
		return nil, fmt.Errorf("list rules: %w", err)
	}
	defer rows.Close()
	out := []Rule{}
	for rows.Next() {
		ru, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *ru)
	}
	return out, rows.Err()
}

// GetRule returns one rule.
func (r *Repository) GetRule(ctx context.Context, id int64) (*Rule, error) {
	ru, err := scanRule(r.db.Read.QueryRowContext(ctx, `SELECT `+ruleCols+` FROM alert_rules WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRuleNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get rule: %w", err)
	}
	return ru, nil
}

// SaveRule creates (ID 0) or updates a rule and returns its id. Pointing a rule at another source,
// or changing its kind, makes it watch something else: the alerts closed until then no longer hold
// it back (see closeCounts). Any other edit leaves them settled.
func (r *Repository) SaveRule(ctx context.Context, ru Rule, nowMs int64) (int64, error) {
	var res sql.Result
	if ru.Kind == "" {
		ru.Kind = RuleMatch
	}
	if ru.IsVolume() { // a volume rule counts all of one source's events: no search or grouping, whoever calls
		ru.Query, ru.MinSeverity, ru.ThreatOnly, ru.GroupBy = "", nil, false, ""
	}
	if (ru.GroupBy != "src_ip" && ru.GroupBy != "dst_ip") || ru.IsRepeat() || ru.IsVolume() { // only an address can be blocked
		ru.BlockListID = nil
	}
	kind := ru.Kind
	if ru.IsRepeat() { // a repeat rule is always about one user; see repeatMark for how it is stored
		ru.GroupBy = "user"
		ru.Query, ru.Kind = encodeRepeat(ru.Kind, ru.Query), RuleMatch
	}
	tx, err := r.db.Write.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("save rule: %w", err)
	}
	defer tx.Rollback()
	if ru.ID == 0 {
		res, err = tx.ExecContext(ctx, `INSERT INTO alert_rules (name, description, enabled, severity, query, min_severity,
			threat_only, source_id, group_by, threshold, window_minutes, builtin, created_at, updated_at, kind, block_list_id)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)`,
			ru.Name, ru.Description, ru.Enabled, ru.Severity, ru.Query, ru.MinSeverity, ru.ThreatOnly, ru.SourceID, ru.GroupBy,
			ru.Threshold, ru.WindowMinutes, nowMs, nowMs, ru.Kind, ru.BlockListID)
	} else {
		old, oerr := scanRule(tx.QueryRowContext(ctx, `SELECT `+ruleCols+` FROM alert_rules WHERE id = ?`, ru.ID))
		if errors.Is(oerr, sql.ErrNoRows) {
			return 0, ErrRuleNotFound
		}
		if oerr != nil {
			return 0, fmt.Errorf("save rule: %w", oerr)
		}
		// Going from every source to one, or back, is not another source: the events already covered
		// are still among those the rule matches.
		if old.Kind != kind || (old.SourceID != nil && ru.SourceID != nil && *old.SourceID != *ru.SourceID) {
			if _, err := tx.ExecContext(ctx, `INSERT INTO settings (key, value) SELECT ?, COALESCE(MAX(id), 0) FROM alert_actions WHERE true
				ON CONFLICT (key) DO UPDATE SET value = excluded.value`, ruleRetargetedKey+strconv.FormatInt(ru.ID, 10)); err != nil {
				return 0, fmt.Errorf("save rule: %w", err)
			}
		}
		res, err = tx.ExecContext(ctx, `UPDATE alert_rules SET name = ?, description = ?, enabled = ?, severity = ?,
			query = ?, min_severity = ?, threat_only = ?, source_id = ?, group_by = ?, threshold = ?, window_minutes = ?,
			kind = ?, block_list_id = ?, updated_at = ? WHERE id = ?`,
			ru.Name, ru.Description, ru.Enabled, ru.Severity, ru.Query, ru.MinSeverity, ru.ThreatOnly, ru.SourceID, ru.GroupBy,
			ru.Threshold, ru.WindowMinutes, ru.Kind, ru.BlockListID, nowMs, ru.ID)
	}
	if uniqueErr(err) {
		return 0, ErrRuleExists
	}
	if err != nil {
		return 0, fmt.Errorf("save rule: %w", err)
	}
	if ru.ID == 0 {
		if ru.ID, err = res.LastInsertId(); err != nil {
			return 0, fmt.Errorf("save rule: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("save rule: %w", err)
	}
	return ru.ID, nil
}

// DeleteRule removes a rule; its alerts are kept.
func (r *Repository) DeleteRule(ctx context.Context, id int64) error {
	res, err := r.db.Write.ExecContext(ctx, `DELETE FROM alert_rules WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete rule: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrRuleNotFound
	}
	return nil
}

// groupExpr is the SQL for a rule's grouping column.
func groupExpr(groupBy string) string {
	switch groupBy {
	case "src_ip":
		return "COALESCE(e.src_ip, '')"
	case "dst_ip":
		return "COALESCE(e.dst_ip, '')"
	case "user":
		return "COALESCE(e.user_name, '')"
	case "host":
		return "COALESCE(e.host, '')"
	case "source":
		// The source's id: events carry the id, and the sources' names live in another
		// database. GroupDisplay and labelAlerts turn it back into a name for people.
		return "COALESCE(CAST(e.source_id AS TEXT), '')"
	}
	return "''"
}

// sourceGroupLabel is the name to show for a "source" group's value (a source id). names is nil when the
// names could not be read: the label is then "source <id>", the same for every alert, rather than
// claiming the source was deleted.
func sourceGroupLabel(names map[int64]string, value string) string {
	if names == nil {
		return "source " + value
	}
	id, _ := strconv.ParseInt(value, 10, 64)
	return SourceLabel(names, id)
}

// GroupDisplay is how to show a group's value to people: the source's name for a
// "source" group (whose value is the source's id), and the value itself otherwise.
func (r *Repository) GroupDisplay(ctx context.Context, groupBy, value string) string {
	if groupBy != "source" || value == "" {
		return value
	}
	names, err := r.sourceNames(ctx)
	if err != nil {
		names = nil
	}
	return sourceGroupLabel(names, value)
}

// labelAlerts fills in GroupLabel for the alerts grouped by source. The names are read once, and
// only if some alert needs them.
func (r *Repository) labelAlerts(ctx context.Context, list []Alert) {
	var names map[int64]string
	read := false
	for i := range list {
		if list[i].GroupBy != "source" || list[i].GroupValue == "" {
			continue
		}
		if !read {
			read = true
			var err error
			if names, err = r.sourceNames(ctx); err != nil {
				names = nil
			}
		}
		list[i].GroupLabel = sourceGroupLabel(names, list[i].GroupValue)
	}
}

// selfAlertAction is the start of the action of the audit events SIEMLite writes
// when an alert is opened, acknowledged, closed or reopened (alert.open, alert.closed,
// and any future alert lifecycle action).
const selfAlertAction = "alert."

// internalSourceID is the id of the INTERNAL source (SIEMLite's audit log). It returns:
//   - (id, nil): the source.
//   - (0, nil): there is no INTERNAL source, so there is nothing to guard.
//   - (0, err): the lookup failed. The caller stops, so a rule can't count the audit of managing alerts
//     just because a read failed once.
func (r *Repository) internalSourceID(ctx context.Context) (int64, error) {
	if id := r.internalID.Load(); id != 0 {
		return id, nil
	}
	var id int64
	err := r.db.Read.QueryRowContext(ctx, `SELECT id FROM sources WHERE kind = ? LIMIT 1`, SourceInternal).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("find the INTERNAL source: %w", err)
	}
	r.internalID.Store(id)
	return id, nil
}

// ruleGroupExpr is the SQL for the group a rule counts events in.
func ruleGroupExpr(ru Rule) string {
	g := groupExpr(ru.GroupBy)
	if ru.BySeverity {
		return g + " || '" + GroupSep + "' || COALESCE(e.severity_id, 0)"
	}
	return g
}

// ruleConds are the conditions on events (e) that a rule puts besides its search: severity, threat
// intel, source, field terms, and the guard below. ruleFrom and ruleWhere both start from these, so a
// rule's events are the same whichever way they are read.
//
// No rule ever counts the audit events SIEMLite writes about alerts themselves:
// managing an alert (acknowledging it, closing it) names the alert in its message, so
// a rule that matched that name would raise a new alert each time one was managed. The
// guard is here, in the engine's one way of selecting events, so no rule, built in or
// custom, can fall into that loop. Only SIEMLite's own audit events are skipped: an
// outside log that happens to have an action starting with "alert." still counts.
func (r *Repository) ruleConds(ctx context.Context, ru Rule) ([]string, []any, error) {
	var where []string
	var args []any
	if ru.MinSeverity != nil {
		where = append(where, "e.severity_id >= ? AND e.severity_id <= 6")
		args = append(args, *ru.MinSeverity)
	}
	if ru.ThreatOnly {
		where = append(where, "e.threat = 1")
	}
	if ru.SourceID != nil {
		where = append(where, "e.source_id = ?")
		args = append(args, *ru.SourceID)
	}
	if ru.NeedGroup && ru.GroupBy != "" {
		where = append(where, groupExpr(ru.GroupBy)+" <> ''")
	}
	for _, c := range ru.Conds {
		cond, a := condSQL(c)
		where, args = append(where, cond), append(args, a...)
	}
	cond, a, err := r.selfAlertGuard(ctx)
	if err != nil {
		return nil, nil, err
	}
	if cond != "" {
		where, args = append(where, cond), append(args, a...)
	}
	return where, args, nil
}

// ruleFrom builds the FROM clause and conditions selecting a rule's events, with the search as the
// first condition when it has one.
func (r *Repository) ruleFrom(ctx context.Context, ru Rule) (string, []string, []any, error) {
	from := "events e"
	var where []string
	var args []any
	if q := strings.TrimSpace(ru.Query); q != "" {
		from = "events_fts JOIN events e ON e.id = events_fts.rowid"
		where = append(where, "events_fts MATCH ?")
		args = append(args, q)
	}
	conds, a, err := r.ruleConds(ctx, ru)
	if err != nil {
		return "", nil, nil, err
	}
	return from, append(where, conds...), append(args, a...), nil
}

// selfAlertGuard is the condition that leaves out SIEMLite's own alert audit events (see ruleConds),
// or "" when there is no INTERNAL source. Every way a rule counts events uses it.
func (r *Repository) selfAlertGuard(ctx context.Context) (string, []any, error) {
	id, err := r.internalSourceID(ctx)
	if err != nil || id == 0 {
		return "", nil, err
	}
	return "NOT COALESCE(e.source_id = ? AND COALESCE(json_valid(e.fields), 0) AND COALESCE(json_extract(e.fields, '$.action'), '') LIKE ?, 0)",
		[]any{id, selfAlertAction + "%"}, nil
}

// RuleGroup is a group with new events matching a rule.
type RuleGroup struct {
	Value  string
	NewMin int64 // oldest new event time
	NewMax int64 // newest new event time
	New    int64 // new matching events
}

// NewMatches returns the groups with events that arrived after afterSeq (up
// to maxSeq) and match the rule. Late events land in older days' files, so
// every day is checked; the arrival index makes that cheap for days with
// nothing new.
func (r *Repository) NewMatches(ctx context.Context, ru Rule, afterSeq, maxSeq int64) ([]RuleGroup, error) {
	d := r.db.days
	d.move.RLock()
	defer d.move.RUnlock()
	merged := map[string]*RuleGroup{}
	for _, s := range d.span(0, 0) {
		db, err := s.reader()
		if err != nil {
			return nil, err
		}
		// With few new rows, walk them and test each against the search rather
		// than reading every match of the search in every day; with many (a
		// backlog), let the search drive.
		from, where, args, err := r.ruleFrom(ctx, ru)
		if err != nil {
			return nil, err
		}
		if s.day != 0 {
			var fresh int
			if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM (SELECT 1 FROM events INDEXED BY idx_events_seq
				WHERE seq > ? AND seq <= ? LIMIT ?)`, afterSeq, maxSeq, fewNew).Scan(&fresh); err != nil {
				return nil, fmt.Errorf("rule %q: %w", ru.Name, err)
			}
			if fresh == 0 {
				continue
			}
			if fresh < fewNew {
				from = "events e INDEXED BY idx_events_seq"
				if where, args, err = r.ruleWhere(ctx, ru); err != nil {
					return nil, err
				}
			}
		}
		where = append(where, s.seqCol()+" > ?", s.seqCol()+" <= ?")
		args = append(args, afterSeq, maxSeq)
		if lw, la := d.legacyWhere(s); lw != "" {
			where, args = append(where, lw), append(args, la...)
		}
		rows, err := db.QueryContext(ctx, `SELECT `+ruleGroupExpr(ru)+`, MIN(e.timestamp), MAX(e.timestamp), COUNT(*) FROM `+from+
			whereSQL(where)+` GROUP BY 1`, args...)
		if err != nil {
			return nil, fmt.Errorf("rule %q: %w", ru.Name, err)
		}
		for rows.Next() {
			var rg RuleGroup
			if err := rows.Scan(&rg.Value, &rg.NewMin, &rg.NewMax, &rg.New); err != nil {
				rows.Close()
				return nil, err
			}
			if cur, ok := merged[rg.Value]; ok {
				cur.New += rg.New
				cur.NewMin = min(cur.NewMin, rg.NewMin)
				cur.NewMax = max(cur.NewMax, rg.NewMax)
			} else {
				merged[rg.Value] = &rg
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	out := make([]RuleGroup, 0, len(merged))
	for _, g := range merged {
		out = append(out, *g)
	}
	slices.SortFunc(out, func(a, b RuleGroup) int { return strings.Compare(a.Value, b.Value) })
	return out, nil
}

// fewNew is how many new rows in a day are tested one by one against a
// rule's search; beyond it the search index finds the matches.
const fewNew = 2000

// ruleWhere is a rule's conditions, with its search as a test of each row.
func (r *Repository) ruleWhere(ctx context.Context, ru Rule) ([]string, []any, error) {
	var where []string
	var args []any
	if q := strings.TrimSpace(ru.Query); q != "" {
		where = append(where, "EXISTS (SELECT 1 FROM events_fts WHERE events_fts MATCH ? AND events_fts.rowid = e.id)")
		args = append(args, q)
	}
	conds, a, err := r.ruleConds(ctx, ru)
	if err != nil {
		return nil, nil, err
	}
	return append(where, conds...), append(args, a...), nil
}

// WindowStat is a group's matching events within a rule's window.
type WindowStat struct {
	Count, First, Last int64
	// Floor is the arrival number the count started after: the group's events up to it were
	// covered by an alert that has been closed (see closedFloors); 0 when none was. A raise passes
	// it back (AlertRaise.Floor) so an alert closed since can be noticed.
	Floor int64
}

// maxWindowEvents bounds how many event times WindowCounts keeps in memory.
// A bigger backlog is judged by the window ending at each group's newest new
// event only.
const maxWindowEvents = 4_000_000

// WindowCounts finds, for each group with new events (arrived after afterSeq),
// the busiest window of the rule's length that ends at one of them, counting
// all the rule's matching events (arrived up to maxSeq). A catch-up batch
// holding an old burst and a later single event therefore still raises the
// burst. It reads each day in the range once for all groups: a query per group
// would rescan the search index for each address.
func (r *Repository) WindowCounts(ctx context.Context, ru Rule, groups []RuleGroup, afterSeq, window, maxSeq int64) (map[string]WindowStat, error) {
	out := make(map[string]WindowStat, len(groups))
	if len(groups) == 0 {
		return out, nil
	}
	floors, err := r.closedFloors(ctx, ru.ID)
	if err != nil {
		return nil, err
	}
	newMax := make(map[string]int64, len(groups))
	// floor is each group's closed floor. A rule split by severity counts in groups of a user and a
	// level, but its alerts, and so their closes, are the user's: the floor is the user's.
	floor := make(map[string]int64, len(groups))
	lo, hi := groups[0].NewMin, groups[0].NewMax
	for _, g := range groups {
		newMax[g.Value] = g.NewMax
		alertGroup := g.Value
		if ru.BySeverity {
			if i := strings.LastIndex(alertGroup, GroupSep); i >= 0 {
				alertGroup = alertGroup[:i]
			}
		}
		floor[g.Value] = floors[alertGroup]
		lo, hi = min(lo, g.NewMin), max(hi, g.NewMax)
	}
	// Event times per group, as time*2 plus 1 for an event that is new.
	times := make(map[string][]int64, len(groups))
	stored, over := 0, false
	d := r.db.days
	d.move.RLock()
	defer d.move.RUnlock()
	for _, s := range d.span(lo-window, hi) {
		db, err := s.reader()
		if err != nil {
			return nil, err
		}
		from, where, args, err := r.ruleFrom(ctx, ru)
		if err != nil {
			return nil, err
		}
		where = append(where, "e.timestamp >= ?", "e.timestamp <= ?", s.seqCol()+" <= ?")
		args = append(args, lo-window, hi, maxSeq)
		if lw, la := d.legacyWhere(s); lw != "" {
			where, args = append(where, lw), append(args, la...)
		}
		rows, err := db.QueryContext(ctx, `SELECT `+ruleGroupExpr(ru)+`, e.timestamp, COALESCE(`+s.seqCol()+`, 0) FROM `+from+whereSQL(where), args...)
		if err != nil {
			return nil, fmt.Errorf("rule %q window: %w", ru.Name, err)
		}
		for rows.Next() {
			var v string
			var ts, seq int64
			if err := rows.Scan(&v, &ts, &seq); err != nil {
				rows.Close()
				return nil, err
			}
			end, ok := newMax[v]
			if !ok || seq <= floor[v] { // not a group with new events, or counted before its alert was closed
				continue
			}
			if ts <= end && ts >= end-window { // the window ending at the group's newest new event
				st, seen := out[v]
				if !seen {
					st = WindowStat{First: ts, Last: ts}
				}
				st.Count++
				st.First, st.Last = min(st.First, ts), max(st.Last, ts)
				out[v] = st
			}
			if !over {
				packed := ts * 2
				if seq > afterSeq {
					packed++
				}
				times[v] = append(times[v], packed)
				if stored++; stored > maxWindowEvents {
					over, times = true, nil
				}
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	if !over {
		for v, ev := range times {
			if st, ok := busiestWindow(ev, window); ok {
				out[v] = st
			}
		}
	}
	for v, st := range out {
		st.Floor = floor[v]
		out[v] = st
	}
	return out, nil
}

// closedFloors returns, for each group of a rule with a closed alert, the
// arrival number it was closed at: events numbered up to it don't count
// towards a new alert.
func (r *Repository) closedFloors(ctx context.Context, ruleID int64) (map[string]int64, error) {
	rows, err := r.db.Read.QueryContext(ctx, `SELECT group_value, MAX(closed_seq) FROM alerts a
		WHERE rule_id = ? AND status = 'closed' AND closed_seq > 0 AND `+closeCounts+` GROUP BY group_value`, ruleID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var v string
		var n int64
		if err := rows.Scan(&v, &n); err != nil {
			return nil, err
		}
		out[v] = n
	}
	return out, rows.Err()
}

// busiestWindow takes event times (time*2, plus 1 when the event is new) and
// returns the window of the given length with the most events among those
// ending at a new event; of equal ones, the latest.
func busiestWindow(ev []int64, window int64) (WindowStat, bool) {
	slices.Sort(ev)
	var best WindowStat
	found := false
	l, r := 0, 0
	for i, e := range ev {
		if e&1 == 0 {
			continue
		}
		t := e >> 1
		for r < len(ev)-1 && ev[r+1]>>1 <= t {
			r++
		}
		if r < i {
			r = i
		}
		for ev[l]>>1 < t-window {
			l++
		}
		if n := int64(r - l + 1); n >= best.Count {
			best = WindowStat{Count: n, First: ev[l] >> 1, Last: ev[r] >> 1}
			found = true
		}
	}
	return best, found
}

// CountRuleEvents counts the events a rule matches (as it matches them now, with its field
// terms and without SIEMLite's own alert audit events) with event times in [startMs, endMs],
// for one group value when the rule groups (an empty groupValue is the group of events with none of what it groups by).
func (r *Repository) CountRuleEvents(ctx context.Context, ru Rule, groupValue string, startMs, endMs int64) (int64, error) {
	d := r.db.days
	d.move.RLock()
	defer d.move.RUnlock()
	var total int64
	for _, s := range d.span(startMs, endMs) {
		db, err := s.reader()
		if err != nil {
			return 0, err
		}
		from, where, args, err := r.ruleFrom(ctx, ru)
		if err != nil {
			return 0, err
		}
		where = append(where, "e.timestamp >= ?", "e.timestamp <= ?")
		args = append(args, startMs, endMs)
		if ru.GroupBy != "" { // an empty value is a group too: the events that have none of what the rule groups by
			where = append(where, groupExpr(ru.GroupBy)+" = ?")
			args = append(args, groupValue)
		}
		if lw, la := d.legacyWhere(s); lw != "" {
			where, args = append(where, lw), append(args, la...)
		}
		var n int64
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+from+whereSQL(where), args...).Scan(&n); err != nil {
			return 0, fmt.Errorf("rule %q count: %w", ru.Name, err)
		}
		total += n
	}
	return total, nil
}

// AlertsOfRule returns every alert a rule raised, in any state.
func (r *Repository) AlertsOfRule(ctx context.Context, ruleID int64) ([]Alert, error) {
	rows, err := r.db.Read.QueryContext(ctx, `SELECT id, rule_id, rule_name, severity, group_by, group_value, status, count, first_seen, last_seen,
		created_at, updated_at, updated_by FROM alerts WHERE rule_id = ? ORDER BY id`, ruleID)
	if err != nil {
		return nil, fmt.Errorf("alerts of rule: %w", err)
	}
	defer rows.Close()
	out := []Alert{}
	for rows.Next() {
		var a Alert
		var rid sql.NullInt64
		if err := rows.Scan(&a.ID, &rid, &a.RuleName, &a.Severity, &a.GroupBy, &a.GroupValue, &a.Status, &a.Count,
			&a.FirstSeen, &a.LastSeen, &a.CreatedAt, &a.UpdatedAt, &a.UpdatedBy); err != nil {
			return nil, err
		}
		if rid.Valid {
			a.RuleID = &rid.Int64
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// SetAlertCount corrects how many events an alert covers.
func (r *Repository) SetAlertCount(ctx context.Context, id, count, nowMs int64) error {
	res, err := r.db.Write.ExecContext(ctx, `UPDATE alerts SET count = ?, updated_at = ? WHERE id = ?`, count, nowMs, id)
	if err != nil {
		return fmt.Errorf("set alert count: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrAlertNotFound
	}
	return nil
}

// MaxEventSeq is the arrival number up to which every event is stored and
// visible, by any process sharing the files: no event numbered at or below it
// can still appear, so the alert engine may move its checkpoint up to it. It
// stays below a batch that is numbered but not stored yet (see safeSeq).
func (r *Repository) MaxEventSeq(ctx context.Context) (int64, error) {
	safe, _, err := r.db.days.safeSeq(ctx)
	return safe, err
}

// TopEventSeq is the highest arrival number handed out so far, stored or not.
// A checkpoint above it means the database went back in time (a restore).
func (r *Repository) TopEventSeq(ctx context.Context) (int64, error) {
	_, top, err := r.db.days.safeSeq(ctx)
	return top, err
}

// AlertRaise is one group's alert for RaiseAlerts.
type AlertRaise struct {
	Value                 string
	NewCount, WindowCount int64
	First, Last           int64
	// Counted marks a raise whose WindowCount came from WindowCounts, counted after the group's
	// closed floor Floor (WindowStat.Floor). A new alert then opens only if WindowCount reaches the
	// rule's threshold and no alert of the group was closed after Floor: one closed while the check
	// ran covered the events it counted (they had all arrived by then), so nothing opens from them,
	// and the next check counts from the new floor. Improbable travel, whose alerts are not counts,
	// leaves it false and sets Seq.
	Counted bool
	Floor   int64
	// Seq is the arrival number of the one event the raise is about (an improbable travel sign-in),
	// 0 for a count. No alert opens for one that had arrived when an alert of the group was closed.
	Seq int64
}

// RaiseAlerts raises a rule's alerts for several groups in one transaction, so
// a failure leaves none of them done and the check can be repeated without
// counting any group twice. It reports, for each, whether a new alert opened.
func (r *Repository) RaiseAlerts(ctx context.Context, ru Rule, raises []AlertRaise, nowMs int64) ([]bool, error) {
	tx, err := r.db.Write.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	opened := make([]bool, len(raises))
	for i, a := range raises {
		if opened[i], err = raiseAlertTx(ctx, tx, ru, a, nowMs); err != nil {
			return nil, err
		}
	}
	return opened, tx.Commit()
}

// RaiseAlert records that a rule fired for a group: it updates the group's
// open or acknowledged alert, or opens a new one.
func (r *Repository) RaiseAlert(ctx context.Context, ru Rule, value string, newCount, windowCount, first, last int64, nowMs int64) (opened bool, err error) {
	opened_, err := r.RaiseAlerts(ctx, ru, []AlertRaise{{Value: value, NewCount: newCount, WindowCount: windowCount, First: first, Last: last}}, nowMs)
	if err != nil {
		return false, err
	}
	return opened_[0], nil
}

func raiseAlertTx(ctx context.Context, tx *sql.Tx, ru Rule, a AlertRaise, nowMs int64) (opened bool, err error) {
	var id int64
	err = tx.QueryRowContext(ctx, `SELECT id FROM alerts WHERE rule_id = ? AND group_value = ? AND status <> 'closed'
		ORDER BY id DESC LIMIT 1`, ru.ID, a.Value).Scan(&id)
	switch {
	case err == nil:
		_, err = tx.ExecContext(ctx, `UPDATE alerts SET count = count + ?, last_seen = MAX(last_seen, ?), first_seen = MIN(first_seen, ?),
			severity = ?, updated_at = ? WHERE id = ?`, a.NewCount, a.Last, a.First, ru.Severity, nowMs, id)
	case errors.Is(err, sql.ErrNoRows):
		// The check may have counted the group while its alert was open (so below the threshold, only
		// to add to it), or before an alert of the group was closed: see AlertRaise.Counted.
		if a.Counted && a.WindowCount < int64(ru.Threshold) {
			return false, nil
		}
		if a.Counted || a.Seq > 0 {
			after := a.Floor
			if !a.Counted {
				after = a.Seq - 1
			}
			var covered bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM alerts a WHERE rule_id = ? AND group_value = ?
				AND status = 'closed' AND closed_seq > ? AND `+closeCounts+`)`, ru.ID, a.Value, after).Scan(&covered); err != nil {
				return false, fmt.Errorf("raise alert: %w", err)
			}
			if covered {
				return false, nil
			}
		}
		opened = true
		_, err = tx.ExecContext(ctx, `INSERT INTO alerts (rule_id, rule_name, severity, group_by, group_value, status, count,
			first_seen, last_seen, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, ?)`,
			ru.ID, ru.Name, ru.Severity, ru.GroupBy, a.Value, a.WindowCount, a.First, a.Last, nowMs, nowMs)
	}
	if err != nil {
		return false, fmt.Errorf("raise alert: %w", err)
	}
	return opened, nil
}

// CountSourceEvents counts the events a source has in [from, to] (event
// times, in milliseconds). Events stored under their real date count where
// they belong, so a batch of old logs doesn't look like a burst now. Only the
// events that arrived after afterSeq count (0 for all of them).
func (r *Repository) CountSourceEvents(ctx context.Context, sourceID, from, to, afterSeq int64) (int64, error) {
	d := r.db.days
	d.move.RLock()
	defer d.move.RUnlock()
	var total int64
	for _, s := range d.span(from, to) {
		db, err := s.reader()
		if err != nil {
			return 0, err
		}
		where := []string{"e.source_id = ?", "e.timestamp >= ?", "e.timestamp <= ?"}
		args := []any{sourceID, from, to}
		if afterSeq > 0 {
			where, args = append(where, s.seqCol()+" > ?"), append(args, afterSeq)
		}
		cond, a, err := r.selfAlertGuard(ctx)
		if err != nil {
			return 0, err
		}
		if cond != "" { // a volume rule on INTERNAL doesn't count the audit of managing alerts either
			where, args = append(where, cond), append(args, a...)
		}
		if lw, la := d.legacyWhere(s); lw != "" {
			where, args = append(where, lw), append(args, la...)
		}
		var n int64
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM events e`+whereSQL(where), args...).Scan(&n); err != nil {
			return 0, fmt.Errorf("count source events: %w", err)
		}
		total += n
	}
	return total, nil
}

// ruleRetargetedKey, followed by a rule's id, is the setting that holds the last alert action there
// was when the rule was pointed at another source or changed kind (see SaveRule). Closes up to it
// were about something else, so they don't hold back what the rule watches now.
const ruleRetargetedKey = "alert_rule_retargeted:"

// lastCloseID is the SQL for the number of alert a's last "closed" action; 0 for an alert closed
// before actions were kept.
const lastCloseID = `COALESCE((SELECT MAX(x.id) FROM alert_actions x WHERE x.alert_id = a.id AND x.status = 'closed'), 0)`

// closeCounts is the SQL for whether the close of alert a still counts for its rule: it came after
// the rule last changed source or kind, or the rule never did.
const closeCounts = lastCloseID + ` > COALESCE((SELECT CAST(value AS INTEGER) FROM settings WHERE key = '` + ruleRetargetedKey + `' || a.rule_id), -1)`

// VolumeClose is what the closed alerts of a volume rule have settled.
type VolumeClose struct {
	// Seq is the highest arrival number an alert was closed at: a "more than" rule counts only the
	// events that arrived after it. 0 when there is none, or the alert was closed before SIEMLite
	// kept the number (nothing is held back then).
	Seq int64
	// At is when an alert was last closed (ms), 0 for never. A "fewer than" rule waits a window from it.
	At int64
	// Action is the rule's last close, whatever it was about: a later one happened since this was read.
	Action int64
}

// LastVolumeClose returns what the closed alerts of a volume rule have settled. Closes from before
// the rule was pointed at another source (or changed kind) don't count, nor, for At, does one
// stamped after latestMs: the clock was wrong then, and waiting for it could silence the rule for
// as long as it was off.
func (r *Repository) LastVolumeClose(ctx context.Context, ruleID, latestMs int64) (VolumeClose, error) {
	var c VolumeClose
	if err := r.db.Read.QueryRowContext(ctx, `SELECT COALESCE(MAX(CASE WHEN counts THEN closed_seq END), 0),
		COALESCE(MAX(CASE WHEN counts AND at <= ? THEN at END), 0), COALESCE(MAX(action), 0)
		FROM (SELECT c.closed_seq, c.action, c.counts, COALESCE((SELECT x.at FROM alert_actions x WHERE x.id = c.action), c.updated_at) AS at
			FROM (SELECT a.closed_seq, a.updated_at, `+lastCloseID+` AS action, `+closeCounts+` AS counts
				FROM alerts a WHERE a.rule_id = ? AND a.status = 'closed') c)`, latestMs, ruleID).Scan(&c.Seq, &c.At, &c.Action); err != nil {
		return c, fmt.Errorf("last closed alert: %w", err)
	}
	return c, nil
}

// RaiseVolumeAlert records that a volume rule's condition holds, with the
// events counted in the window [first, last]. An open or acknowledged alert
// for the rule is updated (keeping the peak of a "more than" rule and the
// lowest of a "fewer than" rule) instead of opening another.
//
// seen is the rule's last close when the events were counted (VolumeClose.Action).
// If an alert of the rule has been closed since, it covered what was counted: no
// alert opens, and the next check counts from that close. (Its arrival number
// wouldn't tell for a silence, in which no event arrives, nor its time if the
// clock was set back.)
func (r *Repository) RaiseVolumeAlert(ctx context.Context, ru Rule, count, first, last, seen, nowMs int64) (opened bool, err error) {
	tx, err := r.db.Write.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var id int64
	err = tx.QueryRowContext(ctx, `SELECT id FROM alerts WHERE rule_id = ? AND status <> 'closed' ORDER BY id DESC LIMIT 1`, ru.ID).Scan(&id)
	switch {
	case err == nil:
		pick := "MAX"
		if ru.Kind == RuleVolumeUnder {
			pick = "MIN"
		}
		_, err = tx.ExecContext(ctx, `UPDATE alerts SET count = `+pick+`(count, ?), last_seen = MAX(last_seen, ?), severity = ?, updated_at = ?
			WHERE id = ?`, count, last, ru.Severity, nowMs, id)
	case errors.Is(err, sql.ErrNoRows):
		var closedSince bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM alerts a WHERE a.rule_id = ? AND a.status = 'closed'
			AND `+lastCloseID+` > ?)`, ru.ID, seen).Scan(&closedSince); err != nil || closedSince {
			break
		}
		opened = true
		_, err = tx.ExecContext(ctx, `INSERT INTO alerts (rule_id, rule_name, severity, group_by, group_value, status, count,
			first_seen, last_seen, created_at, updated_at) VALUES (?, ?, ?, '', '', 'open', ?, ?, ?, ?, ?)`,
			ru.ID, ru.Name, ru.Severity, count, first, last, nowMs, nowMs)
	}
	if err != nil {
		return false, fmt.Errorf("raise volume alert: %w", err)
	}
	return opened, tx.Commit()
}

// ActiveAlertGroups returns the groups for which a rule has an open or
// acknowledged alert.
func (r *Repository) ActiveAlertGroups(ctx context.Context, ruleID int64) (map[string]bool, error) {
	rows, err := r.db.Read.QueryContext(ctx, `SELECT group_value FROM alerts WHERE rule_id = ? AND status <> 'closed'`, ruleID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out[v] = true
	}
	return out, rows.Err()
}

// ListAlerts returns alerts with a status ("" for all), newest activity
// first, and the number in each status.
func (r *Repository) ListAlerts(ctx context.Context, status string, limit int) ([]Alert, map[string]int64, error) {
	q := `SELECT id, rule_id, rule_name, severity, group_by, group_value, status, count, first_seen, last_seen,
		created_at, updated_at, updated_by, note, close_note, block_outcome FROM alerts`
	var args []any
	if status != "" {
		q += ` WHERE status = ?`
		args = append(args, status)
	}
	q += ` ORDER BY last_seen DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := r.db.Read.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, nil, fmt.Errorf("list alerts: %w", err)
	}
	defer rows.Close()
	out := []Alert{}
	for rows.Next() {
		var a Alert
		var rid sql.NullInt64
		if err := rows.Scan(&a.ID, &rid, &a.RuleName, &a.Severity, &a.GroupBy, &a.GroupValue, &a.Status, &a.Count,
			&a.FirstSeen, &a.LastSeen, &a.CreatedAt, &a.UpdatedAt, &a.UpdatedBy, &a.Note, &a.CloseNote, &a.BlockOutcome); err != nil {
			return nil, nil, err
		}
		if rid.Valid {
			a.RuleID = &rid.Int64
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	rows.Close()
	r.labelAlerts(ctx, out)
	counts := map[string]int64{AlertOpen: 0, AlertAcknowledged: 0, AlertClosed: 0}
	crow, err := r.db.Read.QueryContext(ctx, `SELECT status, COUNT(*) FROM alerts GROUP BY status`)
	if err != nil {
		return nil, nil, err
	}
	defer crow.Close()
	for crow.Next() {
		var s string
		var n int64
		if err := crow.Scan(&s, &n); err != nil {
			return nil, nil, err
		}
		counts[s] = n
	}
	return out, counts, crow.Err()
}

// SetAlertStatus changes an alert's status.
//
// Closing remembers the highest arrival number handed out so far: events
// numbered up to it already counted (or were about to) and can't open a new
// alert for the same rule and group, only events arriving afterwards can.
//
// note is why an alert is closed; it is stored with the alert while it is closed
// and cleared when the alert is acknowledged or reopened (the audit log keeps it).
func (r *Repository) SetAlertStatus(ctx context.Context, id int64, status, by, note string, nowMs int64) (*Alert, error) {
	var closedSeq int64
	if status == AlertClosed {
		var err error
		if closedSeq, err = r.TopEventSeq(ctx); err != nil {
			return nil, err
		}
	}
	tx, err := r.db.Write.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("set alert status: %w", err)
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE alerts SET status = ?, updated_by = ?, updated_at = ?,
		close_note = CASE WHEN ? = 'closed' THEN ? ELSE '' END,
		closed_seq = CASE WHEN ? = 'closed' THEN MAX(closed_seq, ?) ELSE closed_seq END WHERE id = ?`, status, by, nowMs, status, note, status, closedSeq, id)
	if err != nil {
		return nil, fmt.Errorf("set alert status: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrAlertNotFound
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO alert_actions (alert_id, status, actor, note, at) VALUES (?, ?, ?, ?, ?)`,
		id, status, by, note, nowMs); err != nil {
		return nil, fmt.Errorf("record alert action: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("set alert status: %w", err)
	}
	var a Alert
	var rid sql.NullInt64
	err = r.db.Write.QueryRowContext(ctx, `SELECT id, rule_id, rule_name, severity, group_by, group_value, status, count, first_seen,
		last_seen, created_at, updated_at, updated_by, note, close_note, block_outcome FROM alerts WHERE id = ?`, id).Scan(&a.ID, &rid, &a.RuleName,
		&a.Severity, &a.GroupBy, &a.GroupValue, &a.Status, &a.Count, &a.FirstSeen, &a.LastSeen, &a.CreatedAt, &a.UpdatedAt, &a.UpdatedBy, &a.Note, &a.CloseNote, &a.BlockOutcome)
	if rid.Valid {
		a.RuleID = &rid.Int64
	}
	if err == nil {
		one := []Alert{a}
		r.labelAlerts(ctx, one)
		a = one[0]
	}
	return &a, err
}

// AlertAction is one thing done to an alert: it was acknowledged, closed or reopened (Status),
// by whom, when, and the reason they gave (closing needs one; acknowledging may have one).
type AlertAction struct {
	Status string `json:"status"`
	By     string `json:"by"`
	Note   string `json:"note,omitempty"`
	At     int64  `json:"at"`
}

// GetAlert returns one alert and what has been done to it, oldest action first.
func (r *Repository) GetAlert(ctx context.Context, id int64) (*Alert, []AlertAction, error) {
	var a Alert
	var rid sql.NullInt64
	err := r.db.Read.QueryRowContext(ctx, `SELECT id, rule_id, rule_name, severity, group_by, group_value, status, count, first_seen,
		last_seen, created_at, updated_at, updated_by, note, close_note, block_outcome FROM alerts WHERE id = ?`, id).Scan(&a.ID, &rid, &a.RuleName,
		&a.Severity, &a.GroupBy, &a.GroupValue, &a.Status, &a.Count, &a.FirstSeen, &a.LastSeen, &a.CreatedAt, &a.UpdatedAt, &a.UpdatedBy, &a.Note, &a.CloseNote, &a.BlockOutcome)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrAlertNotFound
	} else if err != nil {
		return nil, nil, fmt.Errorf("get alert: %w", err)
	}
	if rid.Valid {
		a.RuleID = &rid.Int64
	}
	one := []Alert{a}
	r.labelAlerts(ctx, one)
	a = one[0]
	rows, err := r.db.Read.QueryContext(ctx, `SELECT status, actor, note, at FROM alert_actions WHERE alert_id = ? ORDER BY id`, id)
	if err != nil {
		return nil, nil, fmt.Errorf("alert actions: %w", err)
	}
	defer rows.Close()
	acts := []AlertAction{}
	for rows.Next() {
		var x AlertAction
		if err := rows.Scan(&x.Status, &x.By, &x.Note, &x.At); err != nil {
			return nil, nil, err
		}
		acts = append(acts, x)
	}
	return &a, acts, rows.Err()
}

// CountOpenAlerts returns the number of open alerts.
func (r *Repository) CountOpenAlerts(ctx context.Context) (int64, error) {
	var n int64
	err := r.db.Read.QueryRowContext(ctx, `SELECT COUNT(*) FROM alerts WHERE status = 'open'`).Scan(&n)
	return n, err
}

// CountOpenAlertsAtLeast returns the number of open alerts whose severity is at least min.
func (r *Repository) CountOpenAlertsAtLeast(ctx context.Context, min int) (int64, error) {
	var n int64
	err := r.db.Read.QueryRowContext(ctx, `SELECT COUNT(*) FROM alerts WHERE status = 'open' AND severity >= ?`, min).Scan(&n)
	return n, err
}

// RaiseManualAlert opens an alert that no rule raised (an AI agent or a person
// found something). One already open or acknowledged with the same title and
// group is updated instead (its count goes up, and its severity and note are
// replaced), so repeating a report doesn't pile up alerts. It reports whether
// a new alert opened.
func (r *Repository) RaiseManualAlert(ctx context.Context, a Alert, nowMs int64) (*Alert, bool, error) {
	tx, err := r.db.Write.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()
	var id int64
	created := false
	err = tx.QueryRowContext(ctx, `SELECT id FROM alerts WHERE rule_id IS NULL AND rule_name = ? AND group_by = ? AND group_value = ?
		AND status <> 'closed' ORDER BY id DESC LIMIT 1`, a.RuleName, a.GroupBy, a.GroupValue).Scan(&id)
	switch {
	case err == nil:
		_, err = tx.ExecContext(ctx, `UPDATE alerts SET count = count + ?, last_seen = ?, severity = ?, note = ?, updated_at = ?, updated_by = ?
			WHERE id = ?`, a.Count, nowMs, a.Severity, a.Note, nowMs, a.UpdatedBy, id)
	case errors.Is(err, sql.ErrNoRows):
		created = true
		var res sql.Result
		res, err = tx.ExecContext(ctx, `INSERT INTO alerts (rule_id, rule_name, severity, group_by, group_value, status, count,
			first_seen, last_seen, note, created_at, updated_at, updated_by) VALUES (NULL, ?, ?, ?, ?, 'open', ?, ?, ?, ?, ?, ?, ?)`,
			a.RuleName, a.Severity, a.GroupBy, a.GroupValue, a.Count, nowMs, nowMs, a.Note, nowMs, nowMs, a.UpdatedBy)
		if err == nil {
			id, err = res.LastInsertId()
		}
	}
	if err != nil {
		return nil, false, fmt.Errorf("raise manual alert: %w", err)
	}
	var out Alert
	var rid sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT id, rule_id, rule_name, severity, group_by, group_value, status, count, first_seen,
		last_seen, created_at, updated_at, updated_by, note, close_note, block_outcome FROM alerts WHERE id = ?`, id).Scan(&out.ID, &rid, &out.RuleName,
		&out.Severity, &out.GroupBy, &out.GroupValue, &out.Status, &out.Count, &out.FirstSeen, &out.LastSeen, &out.CreatedAt,
		&out.UpdatedAt, &out.UpdatedBy, &out.Note, &out.CloseNote, &out.BlockOutcome); err != nil {
		return nil, false, err
	}
	return &out, created, tx.Commit()
}

// AlertsInRange returns the alerts opened between fromMs and toMs: the most serious (then the
// largest) first, at most limit of them, and how many there were in all, by severity and by status.
func (r *Repository) AlertsInRange(ctx context.Context, fromMs, toMs int64, limit int) (list []Alert, total int64, bySeverity map[int]int64, byStatus map[string]int64, err error) {
	rows, err := r.db.Read.QueryContext(ctx, `SELECT id, rule_id, rule_name, severity, group_by, group_value, status, count, first_seen,
		last_seen, created_at, updated_at, updated_by, note, close_note, block_outcome FROM alerts WHERE created_at >= ? AND created_at < ?
		ORDER BY severity DESC, count DESC, id DESC LIMIT ?`, fromMs, toMs, limit)
	if err != nil {
		return nil, 0, nil, nil, fmt.Errorf("alerts in range: %w", err)
	}
	defer rows.Close()
	list = []Alert{}
	for rows.Next() {
		var a Alert
		var rid sql.NullInt64
		if err := rows.Scan(&a.ID, &rid, &a.RuleName, &a.Severity, &a.GroupBy, &a.GroupValue, &a.Status, &a.Count,
			&a.FirstSeen, &a.LastSeen, &a.CreatedAt, &a.UpdatedAt, &a.UpdatedBy, &a.Note, &a.CloseNote, &a.BlockOutcome); err != nil {
			return nil, 0, nil, nil, err
		}
		if rid.Valid {
			a.RuleID = &rid.Int64
		}
		list = append(list, a)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, nil, nil, err
	}
	rows.Close()
	r.labelAlerts(ctx, list)
	bySeverity, byStatus = map[int]int64{}, map[string]int64{}
	crow, err := r.db.Read.QueryContext(ctx, `SELECT severity, status, COUNT(*) FROM alerts WHERE created_at >= ? AND created_at < ? GROUP BY severity, status`, fromMs, toMs)
	if err != nil {
		return nil, 0, nil, nil, err
	}
	defer crow.Close()
	for crow.Next() {
		var sev int
		var st string
		var n int64
		if err := crow.Scan(&sev, &st, &n); err != nil {
			return nil, 0, nil, nil, err
		}
		bySeverity[sev] += n
		byStatus[st] += n
		total += n
	}
	return list, total, bySeverity, byStatus, crow.Err()
}
