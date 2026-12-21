package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// schemaVersion is stored in PRAGMA user_version.
const schemaVersion = 30

// schemaStatements is the idempotent DDL applied on startup.
//
// events_fts is an external-content FTS5 table: it stores only the inverted
// index and reads text back from events, so raw_data is never duplicated. The
// triggers keep the index in sync; the 'delete' command needs the old column
// values, which is why the AFTER DELETE trigger passes old.raw_data.
var schemaStatements = []string{
	`CREATE TABLE IF NOT EXISTS events (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp   INTEGER NOT NULL,
		category_uid INTEGER NOT NULL,
		class_uid   INTEGER NOT NULL,
		severity_id INTEGER NOT NULL,
		src_ip      TEXT,
		dst_ip      TEXT,
		user_name   TEXT,
		raw_data    TEXT NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp DESC)`,
	`CREATE INDEX IF NOT EXISTS idx_events_lookup ON events(timestamp DESC, category_uid, severity_id)`,
	`CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
		raw_data,
		content='events',
		content_rowid='id'
	)`,
	`CREATE TRIGGER IF NOT EXISTS events_ai AFTER INSERT ON events BEGIN
		INSERT INTO events_fts(rowid, raw_data) VALUES (new.id, new.raw_data);
	END`,
	`CREATE TRIGGER IF NOT EXISTS events_ad AFTER DELETE ON events BEGIN
		INSERT INTO events_fts(events_fts, rowid, raw_data) VALUES ('delete', old.id, old.raw_data);
	END`,
	// Users sign in to the web UI. Only a bcrypt hash of the password is stored.
	`CREATE TABLE IF NOT EXISTS users (
		id            INTEGER PRIMARY KEY AUTOINCREMENT,
		username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
		password_hash TEXT NOT NULL,
		role          TEXT NOT NULL CHECK (role IN ('admin', 'analyst')),
		created_at    INTEGER NOT NULL
	)`,
	// Browser sessions; the cookie holds a random token, only its hash is stored.
	`CREATE TABLE IF NOT EXISTS sessions (
		token_hash TEXT PRIMARY KEY,
		user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		created_at INTEGER NOT NULL,
		expires_at INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at)`,
	// Threat intel indicators. version in intel_state is bumped on every
	// change so a running server notices imports made by the CLI.
	`CREATE TABLE IF NOT EXISTS indicators (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		type        TEXT NOT NULL CHECK (type IN ('ip', 'cidr', 'domain', 'hash')),
		value       TEXT NOT NULL,
		source      TEXT NOT NULL,
		description TEXT NOT NULL DEFAULT '',
		added_at    INTEGER NOT NULL,
		UNIQUE (source, type, value)
	)`,
	`CREATE TABLE IF NOT EXISTS intel_state (
		id      INTEGER PRIMARY KEY CHECK (id = 1),
		version INTEGER NOT NULL
	)`,
	`INSERT OR IGNORE INTO intel_state (id, version) VALUES (1, 0)`,
}

// upgrades[v] moves a database from user_version v to v+1. ALTER TABLE is
// not idempotent, so these run once, keyed off PRAGMA user_version.
var upgrades = map[int][]string{
	// v4: reporting source/host, GeoIP/ASN and threat intel enrichment.
	3: {
		`ALTER TABLE events ADD COLUMN source TEXT`,
		`ALTER TABLE events ADD COLUMN host TEXT`,
		`ALTER TABLE events ADD COLUMN src_country TEXT`,
		`ALTER TABLE events ADD COLUMN dst_country TEXT`,
		`ALTER TABLE events ADD COLUMN src_asn INTEGER`,
		`ALTER TABLE events ADD COLUMN dst_asn INTEGER`,
		`ALTER TABLE events ADD COLUMN threat INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE events ADD COLUMN enrichment TEXT`,
		`CREATE INDEX IF NOT EXISTS idx_events_threat ON events(timestamp DESC) WHERE threat = 1`,
	},
	// v5: sample data, which the UI can load and remove without touching real events.
	4: {
		`ALTER TABLE events ADD COLUMN sample INTEGER NOT NULL DEFAULT 0`,
		`CREATE INDEX IF NOT EXISTS idx_events_sample ON events(id) WHERE sample = 1`,
	},
	// v6: sources (access tokens plus built-in syslog, upload and sample
	// sources), parsers, Admin/Standard roles and per-user source limits.
	5: {
		`CREATE TABLE parsers (
			id         INTEGER PRIMARY KEY AUTOINCREMENT,
			name       TEXT NOT NULL UNIQUE COLLATE NOCASE,
			definition TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		// Only a SHA-256 of each token is stored; the plaintext is shown once.
		`CREATE TABLE sources (
			id           INTEGER PRIMARY KEY AUTOINCREMENT,
			name         TEXT NOT NULL,
			kind         TEXT NOT NULL CHECK (kind IN ('token', 'syslog', 'upload', 'sample')),
			key_hash     TEXT UNIQUE,
			parser_id    INTEGER REFERENCES parsers(id) ON DELETE SET NULL,
			created_at   INTEGER NOT NULL,
			revoked_at   INTEGER,
			last_used_at INTEGER
		)`,
		`CREATE UNIQUE INDEX idx_sources_builtin ON sources(kind) WHERE kind <> 'token'`,
		// Earlier versions' API keys become token sources with the same ids.
		// api_keys only exists in databases created before v6; v0.1 read and
		// admin keys are carried over revoked.
		`CREATE TABLE IF NOT EXISTS api_keys (id INTEGER PRIMARY KEY, name TEXT NOT NULL, role TEXT NOT NULL,
			key_hash TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL, revoked_at INTEGER)`,
		`INSERT INTO sources (id, name, kind, key_hash, created_at, revoked_at)
			SELECT id, name, 'token', key_hash, created_at,
				CASE WHEN role <> 'write' AND revoked_at IS NULL THEN CAST(strftime('%s','now') AS INTEGER) * 1000 ELSE revoked_at END
			FROM api_keys`,
		`DROP TABLE api_keys`,
		`INSERT INTO sources (name, kind, created_at) VALUES
			('Syslog', 'syslog', CAST(strftime('%s','now') AS INTEGER) * 1000),
			('Added in the UI', 'upload', CAST(strftime('%s','now') AS INTEGER) * 1000),
			('Sample data', 'sample', CAST(strftime('%s','now') AS INTEGER) * 1000)`,
		// Roles become admin and standard. SQLite cannot change a CHECK
		// constraint in place, so the table is rebuilt (with the same ids, so
		// sessions still point at the right people).
		`CREATE TABLE users_new (
			id            INTEGER PRIMARY KEY AUTOINCREMENT,
			username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
			password_hash TEXT NOT NULL,
			role          TEXT NOT NULL CHECK (role IN ('admin', 'standard')),
			created_at    INTEGER NOT NULL
		)`,
		`INSERT INTO users_new (id, username, password_hash, role, created_at)
			SELECT id, username, password_hash, CASE role WHEN 'analyst' THEN 'standard' ELSE role END, created_at FROM users`,
		`DROP TABLE users`,
		`ALTER TABLE users_new RENAME TO users`,
		// A Standard user with rows here only sees events from those sources.
		`CREATE TABLE user_sources (
			user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			source_id INTEGER NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
			PRIMARY KEY (user_id, source_id)
		)`,
		`ALTER TABLE events ADD COLUMN source_id INTEGER`,
		`ALTER TABLE events ADD COLUMN fields TEXT`,
		`CREATE INDEX idx_events_source ON events(source_id, timestamp DESC)`,
		`UPDATE events SET source_id = (SELECT id FROM sources WHERE kind = 'sample') WHERE sample = 1`,
	},
	// v7: whether a standard user is limited to their sources is stored
	// explicitly, so losing user_sources rows narrows access (to nothing)
	// instead of widening it to every source.
	6: {
		`ALTER TABLE users ADD COLUMN limited INTEGER NOT NULL DEFAULT 0`,
		`UPDATE users SET limited = 1 WHERE role = 'standard' AND id IN (SELECT user_id FROM user_sources)`,
	},
	// v8: small key/value settings changed from the UI (backup schedule).
	7: {
		`CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)`,
	},
	// v9: the INTERNAL source (SIEMLite's own audit log), alert rules and
	// alerts. sources is rebuilt to allow the new kind; migrate runs with
	// foreign keys off so user_sources rows aren't cascaded away.
	8: {
		`CREATE TABLE sources_new (
			id           INTEGER PRIMARY KEY AUTOINCREMENT,
			name         TEXT NOT NULL,
			kind         TEXT NOT NULL CHECK (kind IN ('token', 'syslog', 'upload', 'sample', 'internal')),
			key_hash     TEXT UNIQUE,
			parser_id    INTEGER REFERENCES parsers(id) ON DELETE SET NULL,
			created_at   INTEGER NOT NULL,
			revoked_at   INTEGER,
			last_used_at INTEGER
		)`,
		`INSERT INTO sources_new (id, name, kind, key_hash, parser_id, created_at, revoked_at, last_used_at)
			SELECT id, name, kind, key_hash, parser_id, created_at, revoked_at, last_used_at FROM sources`,
		`DROP TABLE sources`,
		`ALTER TABLE sources_new RENAME TO sources`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_sources_builtin ON sources(kind) WHERE kind <> 'token'`,
		`INSERT INTO sources (name, kind, created_at) SELECT 'INTERNAL', 'internal', CAST(strftime('%s','now') AS INTEGER) * 1000
			WHERE NOT EXISTS (SELECT 1 FROM sources WHERE kind = 'internal')`,
		`CREATE TABLE IF NOT EXISTS alert_rules (
			id             INTEGER PRIMARY KEY AUTOINCREMENT,
			name           TEXT NOT NULL UNIQUE COLLATE NOCASE,
			description    TEXT NOT NULL DEFAULT '',
			enabled        INTEGER NOT NULL DEFAULT 1,
			severity       INTEGER NOT NULL,
			query          TEXT NOT NULL DEFAULT '',
			min_severity   INTEGER,
			threat_only    INTEGER NOT NULL DEFAULT 0,
			source_id      INTEGER REFERENCES sources(id) ON DELETE SET NULL,
			group_by       TEXT NOT NULL DEFAULT '' CHECK (group_by IN ('', 'src_ip', 'dst_ip', 'user', 'host')),
			threshold      INTEGER NOT NULL CHECK (threshold >= 1),
			window_minutes INTEGER NOT NULL CHECK (window_minutes >= 1),
			builtin        INTEGER NOT NULL DEFAULT 0,
			created_at     INTEGER NOT NULL,
			updated_at     INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS alerts (
			id          INTEGER PRIMARY KEY AUTOINCREMENT,
			rule_id     INTEGER REFERENCES alert_rules(id) ON DELETE SET NULL,
			rule_name   TEXT NOT NULL,
			severity    INTEGER NOT NULL,
			group_by    TEXT NOT NULL DEFAULT '',
			group_value TEXT NOT NULL DEFAULT '',
			status      TEXT NOT NULL CHECK (status IN ('open', 'acknowledged', 'closed')),
			count       INTEGER NOT NULL,
			first_seen  INTEGER NOT NULL,
			last_seen   INTEGER NOT NULL,
			sample      INTEGER NOT NULL DEFAULT 0,
			created_at  INTEGER NOT NULL,
			updated_at  INTEGER NOT NULL,
			updated_by  TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_alerts_rule ON alerts(rule_id, group_value, status)`,
		`CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status, last_seen DESC)`,
		`INSERT OR IGNORE INTO alert_rules (name, description, severity, query, group_by, threshold, window_minutes, builtin, created_at, updated_at) VALUES
			('SSH brute force', 'Many failed SSH passwords from one address in a few minutes.', 4, '"failed password"', 'src_ip', 10, 5, 1,
				CAST(strftime('%s','now') AS INTEGER) * 1000, CAST(strftime('%s','now') AS INTEGER) * 1000)`,
		`INSERT OR IGNORE INTO alert_rules (name, description, severity, threat_only, group_by, threshold, window_minutes, builtin, created_at, updated_at) VALUES
			('Threat intel match', 'An event involving an address, domain or file on a threat list.', 4, 1, 'src_ip', 1, 60, 1,
				CAST(strftime('%s','now') AS INTEGER) * 1000, CAST(strftime('%s','now') AS INTEGER) * 1000)`,
		`INSERT OR IGNORE INTO alert_rules (name, description, severity, min_severity, group_by, threshold, window_minutes, builtin, created_at, updated_at) VALUES
			('Critical event', 'Any event rated Critical or Fatal.', 5, 5, 'host', 1, 60, 1,
				CAST(strftime('%s','now') AS INTEGER) * 1000, CAST(strftime('%s','now') AS INTEGER) * 1000)`,
		`INSERT OR IGNORE INTO alert_rules (name, description, severity, query, source_id, group_by, threshold, window_minutes, builtin, created_at, updated_at)
			SELECT 'Failed sign-ins to SIEMLite', 'Repeated failed sign-ins to this SIEMLite from one address.', 4, '"sign-in failed"', id, 'src_ip', 5, 15, 1,
				CAST(strftime('%s','now') AS INTEGER) * 1000, CAST(strftime('%s','now') AS INTEGER) * 1000
			FROM sources WHERE kind = 'internal'`,
	},
	// v10: indexes for looking up an address, user or host, the most common
	// pivots, which otherwise read every event.
	9: {
		`CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(src_ip, timestamp DESC) WHERE src_ip IS NOT NULL`,
		`CREATE INDEX IF NOT EXISTS idx_events_dst_ip ON events(dst_ip, timestamp DESC) WHERE dst_ip IS NOT NULL`,
		`CREATE INDEX IF NOT EXISTS idx_events_user ON events(user_name, timestamp DESC) WHERE user_name IS NOT NULL`,
		`CREATE INDEX IF NOT EXISTS idx_events_host ON events(host, timestamp DESC) WHERE host IS NOT NULL`,
	},
	// v11: events move to one file per day (see days.go). event_seq numbers
	// events as they arrive, continuing from the ids here so the alert
	// engine's checkpoints stay valid; events moved from this database keep
	// their id as their number. legacy_moved_through records how far the move
	// has got, so it resumes after a restart.
	10: {
		`INSERT OR IGNORE INTO settings (key, value) SELECT 'event_seq',
			MAX(COALESCE((SELECT MAX(id) FROM events), 0), COALESCE((SELECT seq FROM sqlite_sequence WHERE name = 'events'), 0))`,
		`INSERT OR IGNORE INTO settings (key, value) VALUES ('legacy_moved_through', '0')`,
		// Sample data is replaced by the log generator (cmd/loggen): its
		// events, alerts and source go, before any events move.
		`DELETE FROM events WHERE sample = 1`,
		`DELETE FROM alerts WHERE sample = 1`,
		`DELETE FROM user_sources WHERE source_id IN (SELECT id FROM sources WHERE kind = 'sample')`,
		`UPDATE alert_rules SET source_id = NULL WHERE source_id IN (SELECT id FROM sources WHERE kind = 'sample')`,
		`UPDATE events SET source_id = NULL WHERE source_id IN (SELECT id FROM sources WHERE kind = 'sample')`,
		`DELETE FROM sources WHERE kind = 'sample'`,
	},
	// v12: a source can be set to keep its lines as they arrive, with no
	// parser and no detection (parser_none). It goes with a NULL parser_id.
	11: {
		`ALTER TABLE sources ADD COLUMN parser_none INTEGER NOT NULL DEFAULT 0`,
	},
	// v13: where an account signs in. 'local' accounts use a password; others
	// (such as 'entra') come from an integration and are identified by
	// external_id, which is stable even when the person's name changes. A
	// disabled account can't sign in and has no sessions.
	12: {
		`ALTER TABLE users ADD COLUMN auth_provider TEXT NOT NULL DEFAULT 'local'`,
		`ALTER TABLE users ADD COLUMN external_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_external ON users(auth_provider, external_id) WHERE external_id != ''`,
	},
	// v14: the name to show for an account, such as a Microsoft account's
	// display name. The username stays the unique name that identifies it.
	13: {
		`ALTER TABLE users ADD COLUMN display_name TEXT NOT NULL DEFAULT ''`,
	},
	// v15: an alert when many events more than 30 days old arrive from one
	// source at once (pkg/ingest records it in the audit log).
	14: {
		`INSERT OR IGNORE INTO alert_rules (name, description, severity, query, source_id, group_by, threshold, window_minutes, builtin, created_at, updated_at)
			SELECT 'Mass ingestion of late logs', '50 or more events more than 30 days old arrived from one source at once: old logs loaded in bulk, a sender replaying them, or its clock set wrong.', 4, '"mass ingestion"', id, '', 1, 60, 1,
				CAST(strftime('%s','now') AS INTEGER) * 1000, CAST(strftime('%s','now') AS INTEGER) * 1000
			FROM sources WHERE kind = 'internal'`,
	},
	// v16: rules that watch how much one source sends (more or fewer events
	// than a number within a time) as well as rules that match events.
	15: {
		`ALTER TABLE alert_rules ADD COLUMN kind TEXT NOT NULL DEFAULT 'match' CHECK (kind IN ('match', 'volume_over', 'volume_under'))`,
	},
	// v17: tokens for AI agents that connect to SIEMLite's MCP endpoint. Only
	// a hash of each token is kept.
	16: {
		`CREATE TABLE IF NOT EXISTS agent_tokens (
			id           INTEGER PRIMARY KEY AUTOINCREMENT,
			name         TEXT NOT NULL UNIQUE COLLATE NOCASE,
			level        TEXT NOT NULL CHECK (level IN ('read', 'analyst', 'admin')),
			key_hash     TEXT NOT NULL UNIQUE,
			created_by   TEXT NOT NULL DEFAULT '',
			created_at   INTEGER NOT NULL,
			last_used_at INTEGER
		)`,
	},
	// v18: the two built-in rules that watch SIEMLite's own audit log match what the event is (its
	// action), not words in its message. A phrase such as "mass ingestion" is also in the message
	// "closed the alert Mass ingestion of late logs", so managing an alert raised a new one. Only a
	// rule still worded as shipped is changed: one an admin edited is left alone.
	17: {
		`UPDATE alert_rules SET query = 'action=ingest.late' WHERE builtin = 1 AND name = 'Mass ingestion of late logs' AND query = '"mass ingestion"'`,
		`UPDATE alert_rules SET query = 'action=signin.failed' WHERE builtin = 1 AND name = 'Failed sign-ins to SIEMLite' AND query = '"sign-in failed"'`,
	},
	// v19: alerts an AI agent or person raises by hand have no rule, and carry a note saying why.
	18: {
		`ALTER TABLE alerts ADD COLUMN note TEXT NOT NULL DEFAULT ''`,
	},
	// v20: alert rules the AI Alerts integration proposes, waiting for a person to accept or dismiss them.
	19: {
		`CREATE TABLE IF NOT EXISTS rule_proposals (
			id             INTEGER PRIMARY KEY AUTOINCREMENT,
			name           TEXT NOT NULL,
			description    TEXT NOT NULL DEFAULT '',
			severity       INTEGER NOT NULL,
			query          TEXT NOT NULL DEFAULT '',
			min_severity   INTEGER,
			group_by       TEXT NOT NULL DEFAULT '',
			threshold      INTEGER NOT NULL,
			window_minutes INTEGER NOT NULL,
			reasoning      TEXT NOT NULL DEFAULT '',
			matched        INTEGER NOT NULL DEFAULT 0,
			model          TEXT NOT NULL DEFAULT '',
			status         TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'accepted', 'dismissed')),
			created_at     INTEGER NOT NULL,
			decided_at     INTEGER,
			decided_by     TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_rule_proposals_status ON rule_proposals(status, id DESC)`,
	},
	// v21: friendly address lists: addresses and ranges the threat intel check never flags.
	20: {
		`CREATE TABLE IF NOT EXISTS friendly_lists (
			id          INTEGER PRIMARY KEY AUTOINCREMENT,
			name        TEXT NOT NULL UNIQUE,
			description TEXT NOT NULL DEFAULT '',
			created_at  INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS friendly_entries (
			list_id    INTEGER NOT NULL REFERENCES friendly_lists(id) ON DELETE CASCADE,
			value      TEXT NOT NULL,
			note       TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			PRIMARY KEY (list_id, value)
		) WITHOUT ROWID`,
	},
	// v23: scheduled security reports, and the reports made (the PDF is kept so it can be downloaded again).
	22: {
		`CREATE TABLE IF NOT EXISTS report_schedules (
			id           INTEGER PRIMARY KEY AUTOINCREMENT,
			name         TEXT NOT NULL,
			frequency    TEXT NOT NULL CHECK (frequency IN ('daily', 'weekly', 'monthly')),
			weekday      INTEGER NOT NULL DEFAULT 1,
			day_of_month INTEGER NOT NULL DEFAULT 1,
			hour         INTEGER NOT NULL DEFAULT 8,
			covers_days  INTEGER NOT NULL DEFAULT 7,
			recipients   TEXT NOT NULL DEFAULT '',
			enabled      INTEGER NOT NULL DEFAULT 1,
			next_run     INTEGER NOT NULL,
			last_run     INTEGER,
			last_status  TEXT NOT NULL DEFAULT '',
			created_at   INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS report_runs (
			id           INTEGER PRIMARY KEY AUTOINCREMENT,
			schedule_id  INTEGER,
			name         TEXT NOT NULL,
			trigger      TEXT NOT NULL,
			created_at   INTEGER NOT NULL,
			period_start INTEGER NOT NULL,
			period_end   INTEGER NOT NULL,
			size         INTEGER NOT NULL,
			emailed      TEXT NOT NULL DEFAULT '',
			note         TEXT NOT NULL DEFAULT '',
			pdf          BLOB NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_report_runs_created ON report_runs(created_at DESC)`,
	},
	// v22: closing an alert remembers the arrival number it was closed at, so the
	// events it already counted can't open the same alert again.
	21: {
		`ALTER TABLE alerts ADD COLUMN closed_seq INTEGER NOT NULL DEFAULT 0`,
	},
	// v24: a rule can be counted for each source (group_by 'source'). The column's CHECK lists the groups,
	// and SQLite can only change a CHECK by rebuilding the table, so alert_rules is rebuilt as it is,
	// with the one more group allowed.
	23: {
		`CREATE TABLE alert_rules_new (
			id             INTEGER PRIMARY KEY AUTOINCREMENT,
			name           TEXT NOT NULL UNIQUE COLLATE NOCASE,
			description    TEXT NOT NULL DEFAULT '',
			enabled        INTEGER NOT NULL DEFAULT 1,
			severity       INTEGER NOT NULL,
			query          TEXT NOT NULL DEFAULT '',
			min_severity   INTEGER,
			threat_only    INTEGER NOT NULL DEFAULT 0,
			source_id      INTEGER REFERENCES sources(id) ON DELETE SET NULL,
			group_by       TEXT NOT NULL DEFAULT '' CHECK (group_by IN ('', 'src_ip', 'dst_ip', 'user', 'host', 'source')),
			threshold      INTEGER NOT NULL CHECK (threshold >= 1),
			window_minutes INTEGER NOT NULL CHECK (window_minutes >= 1),
			builtin        INTEGER NOT NULL DEFAULT 0,
			created_at     INTEGER NOT NULL,
			updated_at     INTEGER NOT NULL,
			kind           TEXT NOT NULL DEFAULT 'match' CHECK (kind IN ('match', 'volume_over', 'volume_under'))
		)`,
		`INSERT INTO alert_rules_new (id, name, description, enabled, severity, query, min_severity, threat_only, source_id, group_by,
				threshold, window_minutes, builtin, created_at, updated_at, kind)
			SELECT id, name, description, enabled, severity, query, min_severity, threat_only, source_id, group_by,
				threshold, window_minutes, builtin, created_at, updated_at, kind FROM alert_rules`,
		// Keep the numbering of rules deleted long ago, so their ids are not given out again.
		`UPDATE sqlite_sequence SET seq = MAX(seq, COALESCE((SELECT seq FROM sqlite_sequence WHERE name = 'alert_rules'), 0)) WHERE name = 'alert_rules_new'`,
		`DROP TABLE alert_rules`,
		`ALTER TABLE alert_rules_new RENAME TO alert_rules`,
	},
	// v25: closing an alert needs a note saying why; it is kept with the alert while it is closed.
	24: {
		`ALTER TABLE alerts ADD COLUMN close_note TEXT NOT NULL DEFAULT ''`,
	},
	// v26: what was done to an alert, by whom, when and why (acknowledged, closed, reopened), kept
	// as a history so the alert's popup can show it. Alerts acknowledged or closed before this
	// get the one action their row still remembers.
	25: {
		`CREATE TABLE IF NOT EXISTS alert_actions (
			id       INTEGER PRIMARY KEY AUTOINCREMENT,
			alert_id INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
			status   TEXT NOT NULL,
			actor    TEXT NOT NULL DEFAULT '',
			note     TEXT NOT NULL DEFAULT '',
			at       INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_alert_actions_alert ON alert_actions(alert_id, id)`,
		`INSERT INTO alert_actions (alert_id, status, actor, note, at)
			SELECT id, status, updated_by, close_note, updated_at FROM alerts
			WHERE status IN ('acknowledged', 'closed') AND updated_by != ''`,
	},
	// The Agents page: every model run with what it used (the ledger budgets read), the
	// install-wide scramble map (real values sealed, looked up by a keyed hash), and alert
	// explanations.
	26: {
		`CREATE TABLE IF NOT EXISTS ai_runs (
			id            INTEGER PRIMARY KEY AUTOINCREMENT,
			task          TEXT NOT NULL,
			worker_id     INTEGER NOT NULL DEFAULT 0,
			worker_name   TEXT NOT NULL DEFAULT '',
			model         TEXT NOT NULL DEFAULT '',
			started_at    INTEGER NOT NULL,
			ended_at      INTEGER NOT NULL,
			status        TEXT NOT NULL,
			items         INTEGER NOT NULL DEFAULT 0,
			input_tokens  INTEGER NOT NULL DEFAULT 0,
			output_tokens INTEGER NOT NULL DEFAULT 0,
			cost_usd      REAL NOT NULL DEFAULT 0,
			cost_known    INTEGER NOT NULL DEFAULT 0,
			message       TEXT NOT NULL DEFAULT '',
			by            TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_runs_started ON ai_runs(started_at)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_runs_task ON ai_runs(task, started_at)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_runs_worker ON ai_runs(worker_id, started_at)`,
		`CREATE TABLE IF NOT EXISTS ai_scramble (
			kind        TEXT NOT NULL,
			real_key    TEXT NOT NULL,
			real_sealed TEXT NOT NULL,
			seq         INTEGER NOT NULL,
			created_at  INTEGER NOT NULL,
			PRIMARY KEY (kind, real_key),
			UNIQUE (kind, seq)
		)`,
		`CREATE TABLE IF NOT EXISTS alert_explanations (
			alert_id INTEGER PRIMARY KEY REFERENCES alerts(id) ON DELETE CASCADE,
			body     TEXT NOT NULL,
			model    TEXT NOT NULL DEFAULT '',
			by       TEXT NOT NULL DEFAULT '',
			at       INTEGER NOT NULL
		)`,
	},
	// The CVE List: CISA's catalog of known exploited vulnerabilities with EPSS scores,
	// how often each was attempted here, and NVD and OSV details fetched for a CVE.
	27: {
		`CREATE TABLE IF NOT EXISTS cve_kev (
			cve_id          TEXT PRIMARY KEY,
			vendor          TEXT NOT NULL DEFAULT '',
			product         TEXT NOT NULL DEFAULT '',
			name            TEXT NOT NULL DEFAULT '',
			description     TEXT NOT NULL DEFAULT '',
			required_action TEXT NOT NULL DEFAULT '',
			date_added      TEXT NOT NULL DEFAULT '',
			due_date        TEXT NOT NULL DEFAULT '',
			ransomware      INTEGER NOT NULL DEFAULT 0,
			cwes            TEXT NOT NULL DEFAULT '',
			epss            REAL,
			epss_pct        REAL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_cve_kev_epss ON cve_kev(epss DESC)`,
		`CREATE TABLE IF NOT EXISTS cve_hits (
			cve_id      TEXT PRIMARY KEY,
			hits        INTEGER NOT NULL DEFAULT 0,
			first_seen  INTEGER NOT NULL,
			last_seen   INTEGER NOT NULL,
			last_src_ip TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS cve_lookups (
			cve_id     TEXT NOT NULL,
			source     TEXT NOT NULL CHECK (source IN ('nvd', 'osv')),
			body       TEXT NOT NULL,
			fetched_at INTEGER NOT NULL,
			PRIMARY KEY (cve_id, source)
		)`,
	},
	// Block lists: addresses a firewall polls to block. A dynamic list is filled by alerts (three
	// strikes: each strike raises the address's level and blocks it for longer) and by hand; a manual
	// list holds addresses and ranges an admin added. Only a hash of each list's feed token is kept.
	// An alert rule can name the dynamic list its alerts strike; an alert keeps what that did.
	28: {
		`CREATE TABLE IF NOT EXISTS block_lists (
			id            INTEGER PRIMARY KEY AUTOINCREMENT,
			name          TEXT NOT NULL UNIQUE COLLATE NOCASE,
			kind          TEXT NOT NULL CHECK (kind IN ('dynamic', 'manual')),
			token_hash    TEXT NOT NULL UNIQUE,
			min_severity  INTEGER NOT NULL DEFAULT 4,
			ladder        TEXT NOT NULL DEFAULT '3600,86400,604800,2592000,31536000',
			max_entries   INTEGER NOT NULL DEFAULT 50000,
			last_fetch_at INTEGER NOT NULL DEFAULT 0,
			last_fetch_ip TEXT NOT NULL DEFAULT '',
			created_at    INTEGER NOT NULL,
			updated_at    INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS block_entries (
			id            INTEGER PRIMARY KEY AUTOINCREMENT,
			list_id       INTEGER NOT NULL REFERENCES block_lists(id) ON DELETE CASCADE,
			value         TEXT NOT NULL,
			level         INTEGER NOT NULL DEFAULT 0,
			blocked_until INTEGER NOT NULL DEFAULT 0,
			end_noted     INTEGER NOT NULL DEFAULT 0,
			note          TEXT NOT NULL DEFAULT '',
			added_by      TEXT NOT NULL DEFAULT '',
			added_at      INTEGER NOT NULL,
			updated_at    INTEGER NOT NULL,
			UNIQUE (list_id, value)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_block_entries_until ON block_entries(list_id, blocked_until)`,
		`CREATE INDEX IF NOT EXISTS idx_block_entries_value ON block_entries(value)`,
		`CREATE TABLE IF NOT EXISTS block_strikes (
			id        INTEGER PRIMARY KEY AUTOINCREMENT,
			entry_id  INTEGER NOT NULL REFERENCES block_entries(id) ON DELETE CASCADE,
			at        INTEGER NOT NULL,
			alert_id  INTEGER,
			rule_name TEXT NOT NULL DEFAULT '',
			level     INTEGER NOT NULL,
			by        TEXT NOT NULL DEFAULT '',
			note      TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_block_strikes_entry ON block_strikes(entry_id, id)`,
		// No REFERENCES: a column with one can't be dropped again, and deleting a list clears it (DeleteBlockList).
		`ALTER TABLE alert_rules ADD COLUMN block_list_id INTEGER`,
		`ALTER TABLE alerts ADD COLUMN block_outcome TEXT NOT NULL DEFAULT ''`,
	},
	// v30: accounts that sign in elsewhere (Microsoft) and that an admin deleted. The person is remembered by the
	// provider's id for them, so signing in again doesn't make a new account while they are still in the access group;
	// an admin can allow them again (the row goes).
	29: {
		`CREATE TABLE IF NOT EXISTS removed_accounts (
			id            INTEGER PRIMARY KEY AUTOINCREMENT,
			auth_provider TEXT NOT NULL,
			external_id   TEXT NOT NULL,
			username      TEXT NOT NULL DEFAULT '',
			display_name  TEXT NOT NULL DEFAULT '',
			removed_by    TEXT NOT NULL DEFAULT '',
			removed_at    INTEGER NOT NULL,
			UNIQUE (auth_provider, external_id)
		)`,
	},
}

// migrate applies the schema inside one transaction. It follows SQLite's
// procedure for rebuilding tables: foreign keys are switched off on a pinned
// connection (it's a no-op inside a transaction), the changes are made, and
// foreign_key_check must pass before committing. Without this, rebuilding a
// table would cascade-delete rows that refer to it.
func migrate(ctx context.Context, db *sql.DB) (err error) {
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("schema connection: %w", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "PRAGMA foreign_keys = OFF"); err != nil {
		return fmt.Errorf("schema: %w", err)
	}
	defer func() {
		if _, ferr := conn.ExecContext(context.Background(), "PRAGMA foreign_keys = ON"); ferr != nil && err == nil {
			err = fmt.Errorf("schema: %w", ferr)
		}
	}()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin schema tx: %w", err)
	}
	defer tx.Rollback()

	var version int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("read user_version: %w", err)
	}
	if version > schemaVersion {
		return fmt.Errorf("this database was made by a newer SIEMLite (schema %d, this version knows %d); run the newer version, or restore a backup made before the upgrade", version, schemaVersion)
	}
	for _, stmt := range schemaStatements {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("apply schema: %w", err)
		}
	}
	// A new database starts at 0 and gets the base tables above, which match
	// version 3, then every upgrade.
	for v := max(version, 3); v < schemaVersion; v++ {
		for _, stmt := range upgrades[v] {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("upgrade schema to v%d: %w", v+1, err)
			}
		}
	}
	rows, err := tx.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return fmt.Errorf("foreign key check: %w", err)
	}
	broken := rows.Next()
	rows.Close()
	if broken {
		return errors.New("schema upgrade would break references between tables; the database was left unchanged")
	}
	// PRAGMA does not accept bound parameters.
	if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", schemaVersion)); err != nil {
		return fmt.Errorf("set user_version: %w", err)
	}
	return tx.Commit()
}
