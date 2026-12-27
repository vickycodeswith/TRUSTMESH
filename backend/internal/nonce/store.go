package nonce

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	_ "modernc.org/sqlite"
)

const (
	DefaultTTL = 120 * time.Second
)

var (
	ErrReplayDetected = errors.New("replay detected: nonce already used")
	ErrUnsafeDBPath   = errors.New("unsafe nonce database path")
	ErrStoreClosed    = errors.New("nonce store is closed")
)

// Store provides durable SQLite-backed replay protection isolated from the main DB.
// All operations fail closed if the database cannot be verified or written.
type Store struct {
	sql    *sql.DB
	path   string
	closed bool
}

// Open verifies path safety (no symlinks, hardlinks, dangling symlinks, URI query chars,
// or aliasing against mainDBPath), initializes the SQLite WAL database with mode 0600,
// and ensures the nonces table exists.
func Open(ctx context.Context, nonceDBPath, mainDBPath string) (*Store, error) {
	resolvedNonce, err := validateSafeFilePath(nonceDBPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsafeDBPath, err)
	}
	if strings.TrimSpace(mainDBPath) != "" {
		if err := ensureNotAliased(resolvedNonce, mainDBPath); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrUnsafeDBPath, err)
		}
	}

	dir := filepath.Dir(resolvedNonce)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create nonce db directory: %w", err)
	}

	f, err := os.OpenFile(resolvedNonce, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("%w: open nonce db file: %v", ErrUnsafeDBPath, err)
	}
	stat, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat nonce db file: %w", err)
	}
	if !stat.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%w: path is not a regular file", ErrUnsafeDBPath)
	}
	if sys, ok := stat.Sys().(*syscall.Stat_t); ok && sys.Nlink > 1 {
		_ = f.Close()
		return nil, fmt.Errorf("%w: file has multiple hard links (nlink=%d)", ErrUnsafeDBPath, sys.Nlink)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("chmod nonce db file: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("close initial nonce file handle: %w", err)
	}

	// Re-check aliasing after creation so inode comparison runs against concrete files.
	if strings.TrimSpace(mainDBPath) != "" {
		if err := ensureNotAliased(resolvedNonce, mainDBPath); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrUnsafeDBPath, err)
		}
	}

	dsn := buildSQLiteDSN(resolvedNonce)
	sqlDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open nonce sqlite: %w", err)
	}
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)

	s := &Store{sql: sqlDB, path: resolvedNonce}
	if err := s.init(ctx); err != nil {
		_ = sqlDB.Close()
		return nil, err
	}
	return s, nil
}

func validateSafeFilePath(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", errors.New("path must not be empty")
	}
	if strings.ContainsAny(raw, "?#%\x00") {
		return "", errors.New("path must not contain URI query, fragment, percent, or NUL characters")
	}
	abs, err := filepath.Abs(raw)
	if err != nil {
		return "", fmt.Errorf("abs path: %w", err)
	}

	// Walk every existing path component from root to target and reject symlinks?
	// Specifically: reject target itself being a symlink (even dangling), and resolve
	// existing parent directory symlinks canonically (e.g., /var -> /private/var on macOS).
	if info, err := os.Lstat(abs); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("target path must not be a symlink")
		}
		if !info.Mode().IsRegular() {
			return "", errors.New("target path must be a regular file")
		}
		if sys, ok := info.Sys().(*syscall.Stat_t); ok && sys.Nlink > 1 {
			return "", fmt.Errorf("target path has multiple hard links (nlink=%d)", sys.Nlink)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("lstat target: %w", err)
	}

	dir := filepath.Dir(abs)
	base := filepath.Base(abs)
	if base == "." || base == ".." || base == "/" {
		return "", errors.New("invalid file name")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create parent dir: %w", err)
	}
	resolvedDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", fmt.Errorf("resolve parent dir: %w", err)
	}
	resolved := filepath.Join(resolvedDir, base)
	// Also reject if resolved path itself is a symlink (handles dotdot across symlink).
	if info, err := os.Lstat(resolved); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("resolved target path must not be a symlink")
		}
		if sys, ok := info.Sys().(*syscall.Stat_t); ok && sys.Nlink > 1 {
			return "", fmt.Errorf("resolved target path has multiple hard links (nlink=%d)", sys.Nlink)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("lstat resolved target: %w", err)
	}
	return resolved, nil
}

func ensureNotAliased(resolvedNonce, mainDBPath string) error {
	mainAbs, err := filepath.Abs(mainDBPath)
	if err != nil {
		return fmt.Errorf("abs main db path: %w", err)
	}
	mainResolved := mainAbs
	if evalDir, err := filepath.EvalSymlinks(filepath.Dir(mainAbs)); err == nil {
		mainResolved = filepath.Join(evalDir, filepath.Base(mainAbs))
	}
	if evalFull, err := filepath.EvalSymlinks(mainAbs); err == nil {
		mainResolved = evalFull
	}

	if resolvedNonce == mainResolved ||
		resolvedNonce == mainResolved+"-wal" ||
		resolvedNonce == mainResolved+"-shm" ||
		mainResolved == resolvedNonce+"-wal" ||
		mainResolved == resolvedNonce+"-shm" {
		return errors.New("nonce db aliases main database path")
	}

	nonceInfo, nErr := os.Stat(resolvedNonce)
	mainInfo, mErr := os.Stat(mainResolved)
	if nErr == nil && mErr == nil && os.SameFile(nonceInfo, mainInfo) {
		return errors.New("nonce db references the same file inode as main database")
	}
	return nil
}

func buildSQLiteDSN(absPath string) string {
	// Percent-encode path segments while preserving slashes for SQLite URI compatibility.
	parts := strings.Split(filepath.ToSlash(absPath), "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	escaped := strings.Join(parts, "/")
	return fmt.Sprintf(
		"file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=foreign_keys(ON)&_txlock=immediate",
		escaped,
	)
}

func (s *Store) init(ctx context.Context) error {
	if err := s.sql.PingContext(ctx); err != nil {
		return fmt.Errorf("nonce db ping: %w", err)
	}
	const schema = `
CREATE TABLE IF NOT EXISTS nonces (
    sender_key_id TEXT NOT NULL,
    nonce         TEXT NOT NULL,
    expires_at    INTEGER NOT NULL,
    PRIMARY KEY (sender_key_id, nonce)
);
CREATE INDEX IF NOT EXISTS idx_nonces_expires_at ON nonces(expires_at);
`
	if _, err := s.sql.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("init nonces schema: %w", err)
	}
	return nil
}

// CheckAndRecord atomically verifies nonce freshness and records it.
// If an expired entry exists for the same (sender_key_id, nonce), it is purged first
// inside the same IMMEDIATE transaction so expired nonces do not linger indefinitely.
// Any database error fails closed by returning a non-nil error.
func (s *Store) CheckAndRecord(ctx context.Context, senderKeyID, nonce string, ttl time.Duration) error {
	if s == nil || s.closed || s.sql == nil {
		return ErrStoreClosed
	}
	if strings.TrimSpace(senderKeyID) == "" || strings.TrimSpace(nonce) == "" {
		return errors.New("sender_key_id and nonce must not be empty")
	}
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	nowUnix := time.Now().UTC().Unix()
	expiresAt := time.Now().UTC().Add(ttl).Unix()

	tx, err := s.sql.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin nonce tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	// Clean expired matching entry if any so legitimate post-expiry reuse is deterministic.
	if _, err := tx.ExecContext(
		ctx,
		`DELETE FROM nonces WHERE sender_key_id = ? AND nonce = ? AND expires_at <= ?`,
		senderKeyID, nonce, nowUnix,
	); err != nil {
		return fmt.Errorf("purge expired nonce: %w", err)
	}

	_, err = tx.ExecContext(
		ctx,
		`INSERT INTO nonces (sender_key_id, nonce, expires_at) VALUES (?, ?, ?)`,
		senderKeyID, nonce, expiresAt,
	)
	if err != nil {
		if isConstraintError(err) {
			return ErrReplayDetected
		}
		return fmt.Errorf("insert nonce: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit nonce tx: %w", err)
	}
	return nil
}

// Cleanup deletes expired nonce entries.
func (s *Store) Cleanup(ctx context.Context) (int64, error) {
	if s == nil || s.closed || s.sql == nil {
		return 0, ErrStoreClosed
	}
	nowUnix := time.Now().UTC().Unix()
	res, err := s.sql.ExecContext(ctx, `DELETE FROM nonces WHERE expires_at <= ?`, nowUnix)
	if err != nil {
		return 0, fmt.Errorf("cleanup nonces: %w", err)
	}
	return res.RowsAffected()
}

// Ping verifies the nonce database is reachable and usable.
func (s *Store) Ping(ctx context.Context) error {
	if s == nil || s.closed || s.sql == nil {
		return ErrStoreClosed
	}
	return s.sql.PingContext(ctx)
}

// Close closes the nonce database connection.
func (s *Store) Close() error {
	if s == nil || s.sql == nil {
		return nil
	}
	s.closed = true
	return s.sql.Close()
}

func isConstraintError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "UNIQUE constraint failed") ||
		strings.Contains(msg, "PRIMARY KEY constraint failed") ||
		strings.Contains(msg, "constraint failed")
}
