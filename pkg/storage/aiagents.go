package storage

import (
	"context"
	"database/sql"
	"errors"
)

// --- Model runs (the Agents page's history and the ledger budgets read) ---

// AIRun is one piece of work a model did for a task: what it used and how it went.
type AIRun struct {
	ID           int64   `json:"id"`
	Task         string  `json:"task"`
	WorkerID     int64   `json:"worker_id"`
	WorkerName   string  `json:"worker_name"`
	Model        string  `json:"model"`
	StartedAt    int64   `json:"started_at"`
	EndedAt      int64   `json:"ended_at"`
	Status       string  `json:"status"` // ok, error, refused
	Items        int     `json:"items"`
	InputTokens  int64   `json:"input_tokens"`
	OutputTokens int64   `json:"output_tokens"`
	CostUSD      float64 `json:"cost_usd"`
	CostKnown    bool    `json:"cost_known"`
	Message      string  `json:"message"`
	By           string  `json:"by"`
}

// AddAIRun records a run.
func (r *Repository) AddAIRun(ctx context.Context, x AIRun) (int64, error) {
	res, err := r.db.Write.ExecContext(ctx, `INSERT INTO ai_runs (task, worker_id, worker_name, model, started_at, ended_at, status, items,
		input_tokens, output_tokens, cost_usd, cost_known, message, by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		x.Task, x.WorkerID, x.WorkerName, x.Model, x.StartedAt, x.EndedAt, x.Status, x.Items, x.InputTokens, x.OutputTokens,
		x.CostUSD, x.CostKnown, x.Message, x.By)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListAIRuns returns the newest runs, of one task or of all ("").
func (r *Repository) ListAIRuns(ctx context.Context, task string, limit int) ([]AIRun, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT id, task, worker_id, worker_name, model, started_at, ended_at, status, items, input_tokens, output_tokens,
		cost_usd, cost_known, message, by FROM ai_runs`
	args := []any{}
	if task != "" {
		q += ` WHERE task = ?`
		args = append(args, task)
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := r.db.Read.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AIRun{}
	for rows.Next() {
		var x AIRun
		if err := rows.Scan(&x.ID, &x.Task, &x.WorkerID, &x.WorkerName, &x.Model, &x.StartedAt, &x.EndedAt, &x.Status, &x.Items,
			&x.InputTokens, &x.OutputTokens, &x.CostUSD, &x.CostKnown, &x.Message, &x.By); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// AIUsage adds up runs.
type AIUsage struct {
	Runs         int     `json:"runs"`
	InputTokens  int64   `json:"input_tokens"`
	OutputTokens int64   `json:"output_tokens"`
	CostUSD      float64 `json:"cost_usd"`
	// Unpriced counts runs that used tokens but whose cost isn't known (no price for the model).
	Unpriced int `json:"unpriced"`
}

// Tokens is input and output together.
func (u AIUsage) Tokens() int64 { return u.InputTokens + u.OutputTokens }

// AIUsageSince adds up the runs since sinceMs, by worker and by task.
func (r *Repository) AIUsageSince(ctx context.Context, sinceMs int64) (byWorker map[int64]AIUsage, byTask map[string]AIUsage, err error) {
	rows, err := r.db.Read.QueryContext(ctx, `SELECT worker_id, task, COUNT(*), SUM(input_tokens), SUM(output_tokens), SUM(cost_usd),
		SUM(CASE WHEN cost_known = 0 AND input_tokens + output_tokens > 0 THEN 1 ELSE 0 END)
		FROM ai_runs WHERE started_at >= ? GROUP BY worker_id, task`, sinceMs)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	byWorker, byTask = map[int64]AIUsage{}, map[string]AIUsage{}
	for rows.Next() {
		var w int64
		var t string
		var u AIUsage
		if err := rows.Scan(&w, &t, &u.Runs, &u.InputTokens, &u.OutputTokens, &u.CostUSD, &u.Unpriced); err != nil {
			return nil, nil, err
		}
		add := func(a AIUsage) AIUsage {
			a.Runs += u.Runs
			a.InputTokens += u.InputTokens
			a.OutputTokens += u.OutputTokens
			a.CostUSD += u.CostUSD
			a.Unpriced += u.Unpriced
			return a
		}
		byWorker[w], byTask[t] = add(byWorker[w]), add(byTask[t])
	}
	return byWorker, byTask, rows.Err()
}

// --- The scramble map ---

// ScrambleSeq is the number given to a real value of a kind, if it has one. key is a
// keyed hash of the value, so the value itself is never searched for.
func (r *Repository) ScrambleSeq(ctx context.Context, kind, key string) (int64, bool, error) {
	var seq int64
	err := r.db.Read.QueryRowContext(ctx, `SELECT seq FROM ai_scramble WHERE kind = ? AND real_key = ?`, kind, key).Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return seq, err == nil, err
}

// ScrambleAdd gives a real value of a kind the next number, or returns the one it already has.
func (r *Repository) ScrambleAdd(ctx context.Context, kind, key, sealed string, nowMs int64) (int64, error) {
	tx, err := r.db.Write.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var seq int64
	err = tx.QueryRowContext(ctx, `SELECT seq FROM ai_scramble WHERE kind = ? AND real_key = ?`, kind, key).Scan(&seq)
	if err == nil {
		return seq, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) + 1 FROM ai_scramble WHERE kind = ?`, kind).Scan(&seq); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO ai_scramble (kind, real_key, real_sealed, seq, created_at) VALUES (?, ?, ?, ?, ?)`,
		kind, key, sealed, seq, nowMs); err != nil {
		return 0, err
	}
	return seq, tx.Commit()
}

// ScrambleReal is the sealed real value behind a kind's number.
func (r *Repository) ScrambleReal(ctx context.Context, kind string, seq int64) (string, bool, error) {
	var sealed string
	err := r.db.Read.QueryRowContext(ctx, `SELECT real_sealed FROM ai_scramble WHERE kind = ? AND seq = ?`, kind, seq).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return sealed, err == nil, err
}

// ScrambleCounts counts the values in the map, by kind.
func (r *Repository) ScrambleCounts(ctx context.Context) (map[string]int64, error) {
	rows, err := r.db.Read.QueryContext(ctx, `SELECT kind, COUNT(*) FROM ai_scramble GROUP BY kind`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var k string
		var n int64
		if err := rows.Scan(&k, &n); err != nil {
			return nil, err
		}
		out[k] = n
	}
	return out, rows.Err()
}

// ScrambleReset forgets the whole map.
func (r *Repository) ScrambleReset(ctx context.Context) error {
	_, err := r.db.Write.ExecContext(ctx, `DELETE FROM ai_scramble`)
	return err
}

// --- Alert explanations ---

// AlertExplanation is what a model wrote about an alert.
type AlertExplanation struct {
	Body  string `json:"body"` // JSON: what happened, why it fired, what to check
	Model string `json:"model"`
	By    string `json:"by"`
	At    int64  `json:"at"`
}

// SetAlertExplanation keeps an alert's explanation, replacing an older one.
func (r *Repository) SetAlertExplanation(ctx context.Context, alertID int64, e AlertExplanation) error {
	_, err := r.db.Write.ExecContext(ctx, `INSERT INTO alert_explanations (alert_id, body, model, by, at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(alert_id) DO UPDATE SET body = excluded.body, model = excluded.model, by = excluded.by, at = excluded.at`,
		alertID, e.Body, e.Model, e.By, e.At)
	return err
}

// GetAlertExplanation is an alert's explanation, or nil.
func (r *Repository) GetAlertExplanation(ctx context.Context, alertID int64) (*AlertExplanation, error) {
	var e AlertExplanation
	err := r.db.Read.QueryRowContext(ctx, `SELECT body, model, by, at FROM alert_explanations WHERE alert_id = ?`, alertID).
		Scan(&e.Body, &e.Model, &e.By, &e.At)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}
