package store

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

const (
	DriverName        = "sqlite"
	BootstrapVersion  = 1
	ProtocolTargetKey = "protocol_target"
	ProtocolTargetVal = "1.0.1"
)

type DB struct {
	sql *sql.DB
}

type HealthStatus struct {
	OK            bool   `json:"ok"`
	Driver        string `json:"driver"`
	JournalMode   string `json:"journalMode"`
	SchemaVersion int    `json:"schemaVersion"`
}

func Open(ctx context.Context, dbPath string) (*DB, error) {
	if dbPath == "" {
		return nil, fmt.Errorf("sqlite db path must not be empty")
	}

	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, fmt.Errorf("resolve db path: %w", err)
	}

	dir := filepath.Dir(absPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create db directory: %w", err)
	}

	if f, err := os.OpenFile(absPath, os.O_CREATE|os.O_RDWR, 0o600); err != nil {
		return nil, fmt.Errorf("ensure db file permissions: %w", err)
	} else if closeErr := f.Close(); closeErr != nil {
		return nil, fmt.Errorf("close db file handle: %w", closeErr)
	}
	if err := os.Chmod(absPath, 0o600); err != nil {
		return nil, fmt.Errorf("chmod db file: %w", err)
	}

	dsn := fmt.Sprintf(
		"file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(ON)",
		absPath,
	)

	sqlDB, err := sql.Open(DriverName, dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}

	// SQLite handles single-writer transactions cleanly and predictably with one connection.
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)

	d := &DB{sql: sqlDB}
	if err := d.pingAndMigrate(ctx); err != nil {
		_ = sqlDB.Close()
		return nil, err
	}

	return d, nil
}

func (d *DB) pingAndMigrate(ctx context.Context) error {
	if err := d.sql.PingContext(ctx); err != nil {
		return fmt.Errorf("sqlite ping: %w", err)
	}

	migrationSQL, err := migrationsFS.ReadFile("migrations/001_m0_bootstrap.sql")
	if err != nil {
		return fmt.Errorf("read bootstrap migration: %w", err)
	}

	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin migration tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if _, err := tx.ExecContext(ctx, string(migrationSQL)); err != nil {
		return fmt.Errorf("apply bootstrap migration: %w", err)
	}

	now := time.Now().UTC().Format(time.RFC3339)
	if _, err := tx.ExecContext(
		ctx,
		`INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)`,
		BootstrapVersion,
		now,
	); err != nil {
		return fmt.Errorf("record schema migration: %w", err)
	}

	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO app_meta (key, value, updated_at) VALUES (?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		ProtocolTargetKey,
		ProtocolTargetVal,
		now,
	); err != nil {
		return fmt.Errorf("update app_meta: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit bootstrap migration: %w", err)
	}

	return nil
}

func (d *DB) HealthCheck(ctx context.Context) (HealthStatus, error) {
	status := HealthStatus{Driver: DriverName}

	if err := d.sql.PingContext(ctx); err != nil {
		return status, fmt.Errorf("sqlite ping: %w", err)
	}

	if err := d.sql.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&status.JournalMode); err != nil {
		return status, fmt.Errorf("query journal_mode: %w", err)
	}

	var version sql.NullInt64
	if err := d.sql.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil {
		return status, fmt.Errorf("query schema_migrations: %w", err)
	}
	if version.Valid {
		status.SchemaVersion = int(version.Int64)
	}

	status.OK = status.SchemaVersion >= BootstrapVersion
	return status, nil
}

func (d *DB) Close() error {
	if d == nil || d.sql == nil {
		return nil
	}
	return d.sql.Close()
}
