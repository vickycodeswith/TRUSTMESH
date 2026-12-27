package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

const (
	DriverName        = "sqlite"
	BootstrapVersion  = 1
	LatestVersion     = 3
	ProtocolTargetKey = "protocol_target"
	ProtocolTargetVal = "1.0.1"
)

var (
	ErrNotFound     = errors.New("record not found")
	ErrConflict     = errors.New("record conflict")
	ErrUnsafeDBPath = errors.New("unsafe sqlite database path")
)

type DB struct {
	sql *sql.DB
}

type HealthStatus struct {
	OK            bool   `json:"ok"`
	Driver        string `json:"driver"`
	JournalMode   string `json:"journalMode"`
	ForeignKeys   bool   `json:"foreignKeys"`
	SchemaVersion int    `json:"schemaVersion"`
}

type migrationFile struct {
	version int
	name    string
	sql     string
}

func Open(ctx context.Context, dbPath string) (*DB, error) {
	resolved, err := prepareSafeDBPath(dbPath)
	if err != nil {
		return nil, err
	}

	dsn := buildSQLiteDSN(resolved)
	sqlDB, err := sql.Open(DriverName, dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}

	// Single connection guarantees deterministic serialized SQLite transactions.
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)

	d := &DB{sql: sqlDB}
	if err := d.verifyAndMigrate(ctx); err != nil {
		_ = sqlDB.Close()
		return nil, err
	}

	return d, nil
}

func prepareSafeDBPath(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", fmt.Errorf("%w: path must not be empty", ErrUnsafeDBPath)
	}
	if strings.ContainsAny(raw, "?#%\x00") {
		return "", fmt.Errorf("%w: path must not contain URI query, fragment, percent, or NUL characters", ErrUnsafeDBPath)
	}
	absPath, err := filepath.Abs(raw)
	if err != nil {
		return "", fmt.Errorf("resolve db path: %w", err)
	}
	if info, err := os.Lstat(absPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return "", fmt.Errorf("%w: database path must be a regular non-symlink file", ErrUnsafeDBPath)
		}
		if sys, ok := info.Sys().(*syscall.Stat_t); ok && sys.Nlink > 1 {
			return "", fmt.Errorf("%w: database file has multiple hard links", ErrUnsafeDBPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("lstat db path: %w", err)
	}

	dir := filepath.Dir(absPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create db directory: %w", err)
	}
	resolvedDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", fmt.Errorf("resolve db directory: %w", err)
	}
	resolved := filepath.Join(resolvedDir, filepath.Base(absPath))

	f, err := os.OpenFile(resolved, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return "", fmt.Errorf("%w: open db file: %v", ErrUnsafeDBPath, err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("chmod db file: %w", err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("close db file handle: %w", err)
	}
	return resolved, nil
}

func buildSQLiteDSN(absPath string) string {
	parts := strings.Split(filepath.ToSlash(absPath), "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	escaped := strings.Join(parts, "/")
	return fmt.Sprintf(
		"file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(ON)&_txlock=immediate",
		escaped,
	)
}

func loadMigrations() ([]migrationFile, error) {
	entries, err := migrationsFS.ReadDir("migrations")
	if err != nil {
		return nil, fmt.Errorf("read migrations dir: %w", err)
	}
	var out []migrationFile
	seen := make(map[int]string)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		prefix, _, ok := strings.Cut(entry.Name(), "_")
		if !ok {
			return nil, fmt.Errorf("invalid migration filename %q", entry.Name())
		}
		ver, err := strconv.Atoi(prefix)
		if err != nil || ver <= 0 {
			return nil, fmt.Errorf("invalid migration version prefix in %q", entry.Name())
		}
		if prev, dup := seen[ver]; dup {
			return nil, fmt.Errorf("duplicate migration version %d (%s, %s)", ver, prev, entry.Name())
		}
		seen[ver] = entry.Name()
		raw, err := migrationsFS.ReadFile("migrations/" + entry.Name())
		if err != nil {
			return nil, fmt.Errorf("read migration %q: %w", entry.Name(), err)
		}
		out = append(out, migrationFile{
			version: ver,
			name:    entry.Name(),
			sql:     string(raw),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].version < out[j].version })
	for i, m := range out {
		expected := i + 1
		if m.version != expected {
			return nil, fmt.Errorf("non-contiguous migration versions: expected %d, got %d (%s)", expected, m.version, m.name)
		}
	}
	return out, nil
}

func (d *DB) verifyAndMigrate(ctx context.Context) error {
	if err := d.sql.PingContext(ctx); err != nil {
		return fmt.Errorf("sqlite ping: %w", err)
	}

	var fkEnabled int
	if err := d.sql.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fkEnabled); err != nil {
		return fmt.Errorf("check foreign_keys pragma: %w", err)
	}
	if fkEnabled != 1 {
		return fmt.Errorf("sqlite foreign_keys pragma is disabled (expected 1, got %d)", fkEnabled)
	}

	migrations, err := loadMigrations()
	if err != nil {
		return err
	}
	if len(migrations) == 0 {
		return errors.New("no embedded migrations found")
	}

	// Ensure schema_migrations exists before querying applied versions.
	if _, err := d.sql.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		return fmt.Errorf("ensure schema_migrations table: %w", err)
	}

	applied, err := d.appliedVersions(ctx)
	if err != nil {
		return err
	}
	// Reject databases ahead of the binary to avoid partial/incompatible state.
	maxEmbedded := migrations[len(migrations)-1].version
	for v := range applied {
		if v > maxEmbedded {
			return fmt.Errorf("database schema version %d is newer than supported version %d", v, maxEmbedded)
		}
	}

	for _, m := range migrations {
		if applied[m.version] {
			continue
		}
		if err := d.applySingleMigration(ctx, m); err != nil {
			return fmt.Errorf("apply migration %s: %w", m.name, err)
		}
	}

	now := time.Now().UTC().Format(time.RFC3339)
	if _, err := d.sql.ExecContext(
		ctx,
		`INSERT INTO app_meta (key, value, updated_at) VALUES (?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		ProtocolTargetKey,
		ProtocolTargetVal,
		now,
	); err != nil {
		return fmt.Errorf("update app_meta: %w", err)
	}
	return nil
}

func (d *DB) appliedVersions(ctx context.Context) (map[int]bool, error) {
	rows, err := d.sql.QueryContext(ctx, `SELECT version FROM schema_migrations ORDER BY version`)
	if err != nil {
		return nil, fmt.Errorf("query schema_migrations: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make(map[int]bool)
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			return nil, fmt.Errorf("scan schema_migrations version: %w", err)
		}
		out[v] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (d *DB) applySingleMigration(ctx context.Context, m migrationFile) error {
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if _, err := tx.ExecContext(ctx, m.sql); err != nil {
		return fmt.Errorf("exec sql: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`, m.version, now); err != nil {
		return fmt.Errorf("record version: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit tx: %w", err)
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
	var fk int
	if err := d.sql.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk); err != nil {
		return status, fmt.Errorf("query foreign_keys: %w", err)
	}
	status.ForeignKeys = fk == 1

	var version sql.NullInt64
	if err := d.sql.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil {
		return status, fmt.Errorf("query schema_migrations: %w", err)
	}
	if version.Valid {
		status.SchemaVersion = int(version.Int64)
	}
	status.OK = status.SchemaVersion >= LatestVersion && status.ForeignKeys
	return status, nil
}

// SQL returns the underlying *sql.DB for package-internal tests.
func (d *DB) ExecRaw(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return d.sql.ExecContext(ctx, query, args...)
}

func (d *DB) Close() error {
	if d == nil || d.sql == nil {
		return nil
	}
	return d.sql.Close()
}

func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "UNIQUE constraint failed") ||
		strings.Contains(msg, "PRIMARY KEY constraint failed")
}
