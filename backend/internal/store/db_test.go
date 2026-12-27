package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenMigrationsForeignKeysAndImmutableAudit(t *testing.T) {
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
	if !status.OK || !status.ForeignKeys || status.Driver != "sqlite" || status.JournalMode != "wal" || status.SchemaVersion != LatestVersion {
		t.Fatalf("unexpected health status: %+v", status)
	}

	// Verify foreign key enforcement blocks orphan agent insert.
	_, err = db.ExecRaw(
		ctx,
		`INSERT INTO agents (id, org_id, name, card_sha256, last_seen_at, expires_at, created_at, updated_at)
		 VALUES ('agt_orphan', 'org_missing', 'orphan', 'abc', '2026-01-01T00:00:00Z', '2026-01-01T00:05:00Z', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`,
	)
	if err == nil || !strings.Contains(err.Error(), "FOREIGN KEY") {
		t.Fatalf("expected FOREIGN KEY failure on orphan insert, got %v", err)
	}

	// Verify audit_events is append-only (UPDATE and DELETE blocked by trigger).
	if err := db.RecordAuditEvent(ctx, AuditEvent{
		ActorType:  "system",
		ActorID:    "test",
		Action:     "test.append",
		TargetType: "agent",
		TargetID:   "agt_1",
		Outcome:    "allowed",
	}); err != nil {
		t.Fatalf("RecordAuditEvent: %v", err)
	}
	if _, err := db.ExecRaw(ctx, `UPDATE audit_events SET action = 'tampered'`); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("expected UPDATE on audit_events blocked, got %v", err)
	}
	if _, err := db.ExecRaw(ctx, `DELETE FROM audit_events`); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("expected DELETE on audit_events blocked, got %v", err)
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
	if err != nil || !status2.OK || status2.SchemaVersion != LatestVersion {
		t.Fatalf("reopened HealthCheck failed: status=%+v err=%v", status2, err)
	}

	// Reject database ahead of supported schema version.
	if _, err := reopened.ExecRaw(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (99, '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("seed future version: %v", err)
	}
	_ = reopened.Close()
	if _, err := Open(ctx, dbPath); err == nil {
		t.Fatalf("expected error opening database ahead of binary schema version")
	}
}
