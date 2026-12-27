package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenAndHealthCheck(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "nested", "trustmesh.db")

	db, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	info, err := os.Stat(dbPath)
	if err != nil {
		t.Fatalf("Stat failed: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected file mode 0600, got %04o", perm)
	}

	status, err := db.HealthCheck(ctx)
	if err != nil {
		t.Fatalf("HealthCheck failed: %v", err)
	}
	if !status.OK {
		t.Fatalf("expected OK=true, got %+v", status)
	}
	if status.Driver != "sqlite" {
		t.Fatalf("expected driver sqlite, got %q", status.Driver)
	}
	if status.JournalMode != "wal" {
		t.Fatalf("expected journal mode wal, got %q", status.JournalMode)
	}
	if status.SchemaVersion != BootstrapVersion {
		t.Fatalf("expected schema version %d, got %d", BootstrapVersion, status.SchemaVersion)
	}

	// Verify reopen is idempotent.
	if err := db.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	reopened, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen failed: %v", err)
	}
	defer func() { _ = reopened.Close() }()

	status2, err := reopened.HealthCheck(ctx)
	if err != nil || !status2.OK || status2.SchemaVersion != BootstrapVersion {
		t.Fatalf("reopened HealthCheck failed: status=%+v err=%v", status2, err)
	}
}
