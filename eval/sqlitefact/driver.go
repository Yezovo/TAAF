package sqlitefact

import (
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

// sqliteFileURI builds a SQLite file URI with the path component percent-encoded
// so spaces, '#', '?' and '%' cannot be misparsed as URI syntax.
func sqliteFileURI(dbPath string) string {
	u := url.URL{Path: filepath.ToSlash(dbPath)}
	return "file:" + u.EscapedPath()
}

// sqliteSchema contains the normalized tables required for full
// memory.PersistentFactStore / memory.MemoryArtifactStore contract equivalence.
var sqliteSchema = []string{
	`CREATE TABLE IF NOT EXISTS scopes (
    scope_key             TEXT PRIMARY KEY,
    principal_id          TEXT NOT NULL,
    canonical_workspace   TEXT NOT NULL,
    state_seq             INTEGER NOT NULL DEFAULT 0,
    mutation_seq          INTEGER NOT NULL DEFAULT 0,
    scope_epoch           INTEGER NOT NULL DEFAULT 0,
    auth_initialized      INTEGER NOT NULL DEFAULT 0,
    authority_seq         INTEGER NOT NULL DEFAULT 0,
    parent_memory_json    TEXT NOT NULL DEFAULT '{}',
    user_memory_json      TEXT NOT NULL DEFAULT '{}',
    system_memory_json    TEXT NOT NULL DEFAULT '{}',
    effective_memory_json TEXT NOT NULL DEFAULT '{}',
    auth_updated_at       TEXT NOT NULL DEFAULT ''
)`,
	`CREATE TABLE IF NOT EXISTS facts (
    scope_key            TEXT NOT NULL,
    key                  TEXT NOT NULL,
    value_json           TEXT NOT NULL,
    version              INTEGER NOT NULL,
    scope_epoch          INTEGER NOT NULL,
    created_mutation_seq INTEGER NOT NULL,
    updated_mutation_seq INTEGER NOT NULL,
    source_task_id       TEXT NOT NULL,
    source_run_id        TEXT NOT NULL,
    source_trace_id      TEXT NOT NULL,
    created_at           TEXT NOT NULL,
    updated_at           TEXT NOT NULL,
    expires_at           TEXT,
    source_taint_json    TEXT NOT NULL,
    content_sha256       TEXT NOT NULL,
    PRIMARY KEY (scope_key, key)
)`,
	`CREATE TABLE IF NOT EXISTS tombstones (
    scope_key  TEXT NOT NULL,
    key        TEXT NOT NULL,
    seq        INTEGER NOT NULL,
    version    INTEGER NOT NULL,
    expires_at TEXT,
    PRIMARY KEY (scope_key, key)
)`,
	`CREATE TABLE IF NOT EXISTS purge_barriers (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    scope_key         TEXT NOT NULL,
    initiated_through INTEGER NOT NULL,
    published_at      INTEGER NOT NULL
)`,
	`CREATE TABLE IF NOT EXISTS revocation_events (
    scope_key              TEXT NOT NULL,
    seq                    INTEGER NOT NULL,
    action                 TEXT NOT NULL DEFAULT '',
    whole_scope            INTEGER NOT NULL,
    unrestricted_narrowed  INTEGER NOT NULL,
    revoked_prefixes_json  TEXT NOT NULL,
    retained_prefixes_json TEXT NOT NULL,
    revoked_at             TEXT NOT NULL,
    reason                 TEXT NOT NULL,
    PRIMARY KEY (scope_key, seq)
)`,
	`CREATE TABLE IF NOT EXISTS pending_mutations (
    scope_key         TEXT NOT NULL,
    operation_id      TEXT NOT NULL,
    binding_digest    TEXT NOT NULL,
    payload_digest    TEXT NOT NULL,
    action            TEXT NOT NULL,
    key               TEXT NOT NULL,
    initiated_at_seq  INTEGER NOT NULL,
    cutoff_seq        INTEGER NOT NULL,
    expires_at        TEXT,
    run_id            TEXT NOT NULL,
    trace_id          TEXT NOT NULL,
    audit_event_id    TEXT NOT NULL,
    fencing_token     INTEGER NOT NULL,
    created_at        TEXT NOT NULL,
    exec_token_sha256 TEXT NOT NULL,
    PRIMARY KEY (scope_key, operation_id)
)`,
	`CREATE TABLE IF NOT EXISTS op_outcomes (
    scope_key         TEXT NOT NULL,
    operation_id      TEXT NOT NULL,
    status            TEXT NOT NULL,
    binding_digest    TEXT NOT NULL,
    payload_digest    TEXT NOT NULL,
    deleted_keys_json TEXT NOT NULL DEFAULT '[]',
    mutation_seq      INTEGER NOT NULL,
    scope_epoch       INTEGER NOT NULL,
    PRIMARY KEY (scope_key, operation_id)
)`,
	`CREATE TABLE IF NOT EXISTS memory_artifacts (
    scope_key          TEXT NOT NULL,
    artifact_id        TEXT NOT NULL,
    logical_subtask_id TEXT NOT NULL,
    run_id             TEXT NOT NULL,
    content_blob       BLOB NOT NULL,
    content_sha256     TEXT NOT NULL,
    size_bytes         INTEGER NOT NULL,
    sources_json       TEXT NOT NULL,
    source_taint_json  TEXT NOT NULL,
    created_at         TEXT NOT NULL,
    PRIMARY KEY (scope_key, artifact_id)
)`,
}

// openSQLiteDB opens the embedded SQLite database with WAL/FULL sync settings and
// initializes all normalized tables. A single connection is enforced for deterministic
// in-process transaction ordering.
func openSQLiteDB(dbPath string) (*sql.DB, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		return nil, fmt.Errorf("create sqlite dir: %w", err)
	}
	dsn := sqliteFileURI(dbPath) +
		"?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %q: %w", dbPath, err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite %q: %w", dbPath, err)
	}
	for _, statement := range sqliteSchema {
		if _, err := db.Exec(statement); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("initialize sqlite schema: %w", err)
		}
	}
	return db, nil
}

// openSQLiteReadOnly opens a brand-new independent read-only connection used to
// inspect the committed snapshot after an uncertain tx.Commit() error.
func openSQLiteReadOnly(dbPath string) (*sql.DB, error) {
	dsn := sqliteFileURI(dbPath) + "?mode=ro&_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite (read-only) %q: %w", dbPath, err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	return db, nil
}

func isNoTransactionError(err error) bool {
	return err == nil || strings.Contains(strings.ToLower(err.Error()), "no transaction is active")
}
