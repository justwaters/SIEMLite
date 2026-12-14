package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Block lists are addresses a firewall polls to block (see pkg/blocklist). A dynamic list's
// entries are single addresses with a level and a time their block ends; a manual list's are
// addresses and ranges that stay until an admin removes them. Each list has a secret feed URL;
// only the token's hash is stored.

// Block list kinds.
const (
	BlockDynamic = "dynamic"
	BlockManual  = "manual"
)

var (
	// ErrBlockListNotFound is returned for an unknown list id or token.
	ErrBlockListNotFound = errors.New("there is no such block list")
	// ErrBlockNameTaken is returned when a list name is already used.
	ErrBlockNameTaken = errors.New("a block list with that name already exists")
	// ErrBlockEntryNotFound is returned when an address isn't on a list.
	ErrBlockEntryNotFound = errors.New("that address isn't on the list")
)

// BlockList is a list and, from BlockLists and GetBlockList, how many entries it has.
type BlockList struct {
	ID          int64   `json:"id"`
	Name        string  `json:"name"`
	Kind        string  `json:"kind"`         // dynamic or manual
	MinSeverity int     `json:"min_severity"` // dynamic: alerts below it don't strike
	Ladder      []int64 `json:"ladder"`       // dynamic: seconds blocked at levels 1 to 5
	MaxEntries  int     `json:"max_entries"`  // active entries at most
	LastFetchAt int64   `json:"last_fetch_at,omitempty"`
	LastFetchIP string  `json:"last_fetch_ip,omitempty"`
	CreatedAt   int64   `json:"created_at"`
	UpdatedAt   int64   `json:"updated_at"`
	Active      int     `json:"active"` // entries blocked now (all of a manual list's)
	Total       int     `json:"total"`  // entries, blocked now or remembered for their level
}

// BlockEntry is an address (or, on a manual list, a range) on a list.
type BlockEntry struct {
	ID           int64         `json:"id"`
	ListID       int64         `json:"list_id"`
	Value        string        `json:"value"`
	Level        int           `json:"level"`                   // dynamic: 1 to 5
	BlockedUntil int64         `json:"blocked_until,omitempty"` // dynamic: when the block ends (or ended)
	Note         string        `json:"note,omitempty"`
	AddedBy      string        `json:"added_by,omitempty"`
	AddedAt      int64         `json:"added_at"`
	UpdatedAt    int64         `json:"updated_at"`
	Strikes      []BlockStrike `json:"strikes,omitempty"`
}

// BlockStrike is one strike against a dynamic entry: from an alert, or by hand (By, Note).
type BlockStrike struct {
	At       int64  `json:"at"`
	AlertID  int64  `json:"alert_id,omitempty"`
	RuleName string `json:"rule_name,omitempty"`
	Level    int    `json:"level"`
	By       string `json:"by,omitempty"`
	Note     string `json:"note,omitempty"`
}

// EndedBlock is a dynamic block that has run out.
type EndedBlock struct {
	ListName string
	Value    string
	Level    int
	Until    int64
}

const blockListCols = `id, name, kind, min_severity, ladder, max_entries, last_fetch_at, last_fetch_ip, created_at, updated_at`

func scanBlockList(row interface{ Scan(...any) error }) (*BlockList, error) {
	var l BlockList
	var ladder string
	if err := row.Scan(&l.ID, &l.Name, &l.Kind, &l.MinSeverity, &ladder, &l.MaxEntries, &l.LastFetchAt, &l.LastFetchIP,
		&l.CreatedAt, &l.UpdatedAt); err != nil {
		return nil, err
	}
	l.Ladder = []int64{}
	for _, f := range strings.Split(ladder, ",") {
		if n, err := strconv.ParseInt(strings.TrimSpace(f), 10, 64); err == nil {
			l.Ladder = append(l.Ladder, n)
		}
	}
	return &l, nil
}

func ladderText(l []int64) string {
	s := make([]string, len(l))
	for i, v := range l {
		s[i] = strconv.FormatInt(v, 10)
	}
	return strings.Join(s, ",")
}

// CreateBlockList makes an empty list with the hash of its feed token.
func (r *Repository) CreateBlockList(ctx context.Context, l BlockList, tokenHash string, nowMs int64) (int64, error) {
	res, err := r.db.Write.ExecContext(ctx, `INSERT INTO block_lists (name, kind, token_hash, min_severity, ladder, max_entries,
		created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, l.Name, l.Kind, tokenHash, l.MinSeverity, ladderText(l.Ladder),
		l.MaxEntries, nowMs, nowMs)
	if isUnique(err) && strings.Contains(err.Error(), "name") {
		return 0, ErrBlockNameTaken
	}
	if err != nil {
		return 0, fmt.Errorf("create block list: %w", err)
	}
	return res.LastInsertId()
}

// UpdateBlockList saves a list's name and, for a dynamic list, its minimum severity, ladder and cap.
func (r *Repository) UpdateBlockList(ctx context.Context, l BlockList, nowMs int64) error {
	res, err := r.db.Write.ExecContext(ctx, `UPDATE block_lists SET name = ?, min_severity = ?, ladder = ?, max_entries = ?,
		updated_at = ? WHERE id = ?`, l.Name, l.MinSeverity, ladderText(l.Ladder), l.MaxEntries, nowMs, l.ID)
	if isUnique(err) {
		return ErrBlockNameTaken
	}
	if err != nil {
		return fmt.Errorf("update block list: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrBlockListNotFound
	}
	return nil
}

// DeleteBlockList removes a list and its entries, and takes it off the alert rules that named it.
func (r *Repository) DeleteBlockList(ctx context.Context, id int64) (string, error) {
	tx, err := r.db.Write.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var name string
	if err := tx.QueryRowContext(ctx, `SELECT name FROM block_lists WHERE id = ?`, id).Scan(&name); errors.Is(err, sql.ErrNoRows) {
		return "", ErrBlockListNotFound
	} else if err != nil {
		return "", err
	}
	for _, stmt := range []string{
		`DELETE FROM block_strikes WHERE entry_id IN (SELECT id FROM block_entries WHERE list_id = ?)`,
		`DELETE FROM block_entries WHERE list_id = ?`,
		`UPDATE alert_rules SET block_list_id = NULL WHERE block_list_id = ?`,
		`DELETE FROM block_lists WHERE id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, stmt, id); err != nil {
			return "", fmt.Errorf("delete block list: %w", err)
		}
	}
	return name, tx.Commit()
}

// BlockLists returns every list by name, with how many entries each has and how many are blocked at nowMs.
func (r *Repository) BlockLists(ctx context.Context, nowMs int64) ([]BlockList, error) {
	rows, err := r.db.Read.QueryContext(ctx, `SELECT `+blockListCols+` FROM block_lists ORDER BY name COLLATE NOCASE`)
	if err != nil {
		return nil, fmt.Errorf("list block lists: %w", err)
	}
	out := []BlockList{}
	for rows.Next() {
		l, err := scanBlockList(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, *l)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if err := r.countBlocks(ctx, &out[i], nowMs); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (r *Repository) countBlocks(ctx context.Context, l *BlockList, nowMs int64) error {
	if err := r.db.Read.QueryRowContext(ctx, `SELECT COUNT(*) FROM block_entries WHERE list_id = ?`, l.ID).Scan(&l.Total); err != nil {
		return fmt.Errorf("count block entries: %w", err)
	}
	if l.Kind == BlockManual {
		l.Active = l.Total
		return nil
	}
	n, err := r.CountActiveBlocks(ctx, l.ID, nowMs)
	l.Active = n
	return err
}

// GetBlockList returns one list with its counts at nowMs.
func (r *Repository) GetBlockList(ctx context.Context, id, nowMs int64) (*BlockList, error) {
	l, err := scanBlockList(r.db.Read.QueryRowContext(ctx, `SELECT `+blockListCols+` FROM block_lists WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrBlockListNotFound
	} else if err != nil {
		return nil, fmt.Errorf("get block list: %w", err)
	}
	return l, r.countBlocks(ctx, l, nowMs)
}

// BlockListByToken finds the list whose feed token has this hash, and the hash stored for it.
func (r *Repository) BlockListByToken(ctx context.Context, tokenHash string) (*BlockList, string, error) {
	var stored string
	row := r.db.Read.QueryRowContext(ctx, `SELECT `+blockListCols+`, token_hash FROM block_lists WHERE token_hash = ?`, tokenHash)
	var l BlockList
	var ladder string
	err := row.Scan(&l.ID, &l.Name, &l.Kind, &l.MinSeverity, &ladder, &l.MaxEntries, &l.LastFetchAt, &l.LastFetchIP,
		&l.CreatedAt, &l.UpdatedAt, &stored)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", ErrBlockListNotFound
	} else if err != nil {
		return nil, "", fmt.Errorf("find block list: %w", err)
	}
	return &l, stored, nil
}

// SetBlockToken replaces a list's feed token hash: the old URL stops working at once.
func (r *Repository) SetBlockToken(ctx context.Context, id int64, tokenHash string, nowMs int64) error {
	res, err := r.db.Write.ExecContext(ctx, `UPDATE block_lists SET token_hash = ?, updated_at = ? WHERE id = ?`, tokenHash, nowMs, id)
	if err != nil {
		return fmt.Errorf("replace block list token: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrBlockListNotFound
	}
	return nil
}

// RecordBlockFetch remembers when a list's feed was last fetched, and from where.
func (r *Repository) RecordBlockFetch(ctx context.Context, id, atMs int64, ip string) error {
	_, err := r.db.Write.ExecContext(ctx, `UPDATE block_lists SET last_fetch_at = ?, last_fetch_ip = ? WHERE id = ?`, atMs, ip, id)
	return err
}

// BlockFeed calls fn with each value a firewall should block now: every entry of a manual list, and
// the entries of a dynamic list whose block hasn't ended at nowMs.
func (r *Repository) BlockFeed(ctx context.Context, l *BlockList, nowMs int64, fn func(string) error) error {
	q, args := `SELECT value FROM block_entries WHERE list_id = ? ORDER BY id`, []any{l.ID}
	if l.Kind == BlockDynamic {
		q, args = `SELECT value FROM block_entries WHERE list_id = ? AND blocked_until > ? ORDER BY id`, []any{l.ID, nowMs}
	}
	rows, err := r.db.Read.QueryContext(ctx, q, args...)
	if err != nil {
		return fmt.Errorf("read block list: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return err
		}
		if err := fn(v); err != nil {
			return err
		}
	}
	return rows.Err()
}

// CountActiveBlocks counts a dynamic list's entries blocked at nowMs.
func (r *Repository) CountActiveBlocks(ctx context.Context, listID, nowMs int64) (int, error) {
	var n int
	err := r.db.Read.QueryRowContext(ctx, `SELECT COUNT(*) FROM block_entries WHERE list_id = ? AND blocked_until > ?`, listID, nowMs).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count blocks: %w", err)
	}
	return n, nil
}

const blockEntryCols = `id, list_id, value, level, blocked_until, note, added_by, added_at, updated_at`

func scanBlockEntry(row interface{ Scan(...any) error }) (*BlockEntry, error) {
	var e BlockEntry
	err := row.Scan(&e.ID, &e.ListID, &e.Value, &e.Level, &e.BlockedUntil, &e.Note, &e.AddedBy, &e.AddedAt, &e.UpdatedAt)
	return &e, err
}

// GetBlockEntry returns a list's entry for a value, or nil when it has none.
func (r *Repository) GetBlockEntry(ctx context.Context, listID int64, value string) (*BlockEntry, error) {
	e, err := scanBlockEntry(r.db.Write.QueryRowContext(ctx, `SELECT `+blockEntryCols+` FROM block_entries WHERE list_id = ? AND value = ?`,
		listID, value))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read block entry: %w", err)
	}
	return e, nil
}

// SaveBlockStrike stores a dynamic entry's new level and block end (creating the entry when it is new),
// with the strike that did it. The entry's end is noted again when the new block runs out.
func (r *Repository) SaveBlockStrike(ctx context.Context, listID int64, value string, level int, untilMs int64, st BlockStrike, nowMs int64) error {
	tx, err := r.db.Write.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO block_entries (list_id, value, level, blocked_until, end_noted, note, added_by, added_at, updated_at)
		VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?)
		ON CONFLICT (list_id, value) DO UPDATE SET level = excluded.level, blocked_until = excluded.blocked_until, end_noted = 0,
			updated_at = excluded.updated_at`, listID, value, level, untilMs, st.Note, st.By, nowMs, nowMs); err != nil {
		return fmt.Errorf("save block: %w", err)
	}
	var id int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM block_entries WHERE list_id = ? AND value = ?`, listID, value).Scan(&id); err != nil {
		return err
	}
	var alertID any
	if st.AlertID != 0 {
		alertID = st.AlertID
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO block_strikes (entry_id, at, alert_id, rule_name, level, by, note) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		id, st.At, alertID, st.RuleName, level, st.By, st.Note); err != nil {
		return fmt.Errorf("save strike: %w", err)
	}
	return tx.Commit()
}

// EndBlockNow ends a dynamic entry's block at nowMs, keeping its level. It reports whether it was blocked.
func (r *Repository) EndBlockNow(ctx context.Context, listID int64, value string, nowMs int64) (bool, error) {
	res, err := r.db.Write.ExecContext(ctx, `UPDATE block_entries SET blocked_until = ?, end_noted = 1, updated_at = ?
		WHERE list_id = ? AND value = ? AND blocked_until > ?`, nowMs, nowMs, listID, value, nowMs)
	if err != nil {
		return false, fmt.Errorf("unblock: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// DeleteBlockEntry removes a value from a list (with its strikes). It reports whether it was there.
func (r *Repository) DeleteBlockEntry(ctx context.Context, listID int64, value string) (bool, error) {
	tx, err := r.db.Write.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM block_strikes WHERE entry_id IN (SELECT id FROM block_entries WHERE list_id = ? AND value = ?)`,
		listID, value); err != nil {
		return false, err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM block_entries WHERE list_id = ? AND value = ?`, listID, value)
	if err != nil {
		return false, fmt.Errorf("remove block entry: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, tx.Commit()
}

// AddManualBlocks adds values to a manual list; ones already there are left as they are. It returns how many were added.
func (r *Repository) AddManualBlocks(ctx context.Context, listID int64, values []string, note, by string, nowMs int64) (int, error) {
	tx, err := r.db.Write.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, `INSERT OR IGNORE INTO block_entries (list_id, value, level, blocked_until, end_noted, note, added_by,
		added_at, updated_at) VALUES (?, ?, 0, 0, 1, ?, ?, ?, ?)`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	added := 0
	for _, v := range values {
		res, err := stmt.ExecContext(ctx, listID, v, note, by, nowMs, nowMs)
		if err != nil {
			return 0, fmt.Errorf("add to block list: %w", err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			added++
		}
	}
	return added, tx.Commit()
}

// BlockEntryFilter selects a page of a list's entries.
type BlockEntryFilter struct {
	Query  string // part of the value or note
	Active bool   // only entries blocked now (dynamic lists)
	Limit  int
	Offset int
}

// ListBlockEntries returns a page of a list's entries, most recently changed first, each with its
// strikes (newest first), and how many match.
func (r *Repository) ListBlockEntries(ctx context.Context, listID int64, f BlockEntryFilter, nowMs int64) ([]BlockEntry, int, error) {
	where, args := []string{"list_id = ?"}, []any{listID}
	if q := strings.TrimSpace(f.Query); q != "" {
		like := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(q) + "%"
		where, args = append(where, `(value LIKE ? ESCAPE '\' OR note LIKE ? ESCAPE '\')`), append(args, like, like)
	}
	if f.Active {
		where, args = append(where, "blocked_until > ?"), append(args, nowMs)
	}
	cond := " WHERE " + strings.Join(where, " AND ")
	var total int
	if err := r.db.Read.QueryRowContext(ctx, `SELECT COUNT(*) FROM block_entries`+cond, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count block entries: %w", err)
	}
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := r.db.Read.QueryContext(ctx, `SELECT `+blockEntryCols+` FROM block_entries`+cond+` ORDER BY updated_at DESC, id DESC LIMIT ? OFFSET ?`,
		append(args, limit, max(f.Offset, 0))...)
	if err != nil {
		return nil, 0, fmt.Errorf("list block entries: %w", err)
	}
	out := []BlockEntry{}
	for rows.Next() {
		e, err := scanBlockEntry(rows)
		if err != nil {
			rows.Close()
			return nil, 0, err
		}
		out = append(out, *e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if err := r.attachStrikes(ctx, out); err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

// attachStrikes reads the strikes of the entries, newest first, at most 20 each.
func (r *Repository) attachStrikes(ctx context.Context, list []BlockEntry) error {
	if len(list) == 0 {
		return nil
	}
	ids := make([]any, len(list))
	index := map[int64]int{}
	for i, e := range list {
		ids[i] = e.ID
		index[e.ID] = i
	}
	rows, err := r.db.Read.QueryContext(ctx, `SELECT entry_id, at, COALESCE(alert_id, 0), rule_name, level, by, note FROM block_strikes
		WHERE entry_id IN (?`+strings.Repeat(", ?", len(ids)-1)+`) ORDER BY id DESC`, ids...)
	if err != nil {
		return fmt.Errorf("read strikes: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var s BlockStrike
		if err := rows.Scan(&id, &s.At, &s.AlertID, &s.RuleName, &s.Level, &s.By, &s.Note); err != nil {
			return err
		}
		if e := &list[index[id]]; len(e.Strikes) < 20 {
			e.Strikes = append(e.Strikes, s)
		}
	}
	return rows.Err()
}

// BlockEntriesFor returns the entries that are exactly value, on any list, with their strikes, and
// every range on a manual list (the caller checks which hold the address).
func (r *Repository) BlockEntriesFor(ctx context.Context, value string) (exact, ranges []BlockEntry, err error) {
	read := func(q string, args ...any) ([]BlockEntry, error) {
		rows, err := r.db.Read.QueryContext(ctx, q, args...)
		if err != nil {
			return nil, fmt.Errorf("read block entries: %w", err)
		}
		defer rows.Close()
		var out []BlockEntry
		for rows.Next() {
			e, err := scanBlockEntry(rows)
			if err != nil {
				return nil, err
			}
			out = append(out, *e)
		}
		return out, rows.Err()
	}
	if exact, err = read(`SELECT `+blockEntryCols+` FROM block_entries WHERE value = ?`, value); err != nil {
		return nil, nil, err
	}
	if err := r.attachStrikes(ctx, exact); err != nil {
		return nil, nil, err
	}
	ranges, err = read(`SELECT ` + blockEntryCols + ` FROM block_entries WHERE instr(value, '/') > 0
		AND list_id IN (SELECT id FROM block_lists WHERE kind = 'manual')`)
	return exact, ranges, err
}

// ActiveBlocks is every address and range blocked at nowMs on any list: dynamic entries whose block
// hasn't ended, and everything on a manual list. Single addresses and ranges come back apart.
func (r *Repository) ActiveBlocks(ctx context.Context, nowMs int64) (ips, nets []string, err error) {
	rows, err := r.db.Read.QueryContext(ctx, `SELECT DISTINCT e.value FROM block_entries e JOIN block_lists l ON l.id = e.list_id
		WHERE l.kind = 'manual' OR e.blocked_until > ?`, nowMs)
	if err != nil {
		return nil, nil, fmt.Errorf("read blocked addresses: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, nil, err
		}
		if strings.Contains(v, "/") {
			nets = append(nets, v)
		} else {
			ips = append(ips, v)
		}
	}
	return ips, nets, rows.Err()
}

// NoteEndedBlocks returns the dynamic blocks that ended at or before nowMs and weren't noted yet,
// and marks them noted, so each end is reported once.
func (r *Repository) NoteEndedBlocks(ctx context.Context, nowMs int64, limit int) ([]EndedBlock, error) {
	tx, err := r.db.Write.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT e.id, l.name, e.value, e.level, e.blocked_until FROM block_entries e
		JOIN block_lists l ON l.id = e.list_id
		WHERE l.kind = 'dynamic' AND e.end_noted = 0 AND e.blocked_until <= ? ORDER BY e.blocked_until LIMIT ?`, nowMs, limit)
	if err != nil {
		return nil, fmt.Errorf("find ended blocks: %w", err)
	}
	var out []EndedBlock
	var ids []any
	for rows.Next() {
		var id int64
		var b EndedBlock
		if err := rows.Scan(&id, &b.ListName, &b.Value, &b.Level, &b.Until); err != nil {
			rows.Close()
			return nil, err
		}
		out, ids = append(out, b), append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE block_entries SET end_noted = 1 WHERE id IN (?`+strings.Repeat(", ?", len(ids)-1)+`)`, ids...); err != nil {
		return nil, err
	}
	return out, tx.Commit()
}

// DeleteDecayedBlocks forgets a dynamic list's entries at a level whose block ended at least graceMs
// before nowMs: their level has decayed to nothing. It returns how many were forgotten.
func (r *Repository) DeleteDecayedBlocks(ctx context.Context, listID int64, level int, graceMs, nowMs int64) (int64, error) {
	tx, err := r.db.Write.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	cond := `list_id = ? AND level = ? AND blocked_until <= ?`
	args := []any{listID, level, nowMs - graceMs}
	if _, err := tx.ExecContext(ctx, `DELETE FROM block_strikes WHERE entry_id IN (SELECT id FROM block_entries WHERE `+cond+`)`, args...); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM block_entries WHERE `+cond, args...)
	if err != nil {
		return 0, fmt.Errorf("forget decayed blocks: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, tx.Commit()
}

// SetAlertBlockOutcome keeps with an alert what striking its address did.
func (r *Repository) SetAlertBlockOutcome(ctx context.Context, alertID int64, outcome string) error {
	_, err := r.db.Write.ExecContext(ctx, `UPDATE alerts SET block_outcome = ? WHERE id = ?`, outcome, alertID)
	return err
}

// OpenAlertID is the id of a rule's alert for a group that is open or acknowledged, or 0.
func (r *Repository) OpenAlertID(ctx context.Context, ruleID int64, group string) (int64, error) {
	var id int64
	err := r.db.Write.QueryRowContext(ctx, `SELECT id FROM alerts WHERE rule_id = ? AND group_value = ? AND status <> 'closed'
		ORDER BY id DESC LIMIT 1`, ruleID, group).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return id, err
}
