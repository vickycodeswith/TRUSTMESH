package nonce

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNonceReplayPersistenceAndExpiration(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	noncePath := filepath.Join(dir, "nonces.db")
	mainPath := filepath.Join(dir, "trustmesh.db")

	s, err := Open(ctx, noncePath, mainPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	info, err := os.Stat(noncePath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 mode, got %v err=%v", info.Mode().Perm(), err)
	}

	if err := s.CheckAndRecord(ctx, "kid_1", "n-1", 10*time.Second); err != nil {
		t.Fatalf("first insert failed: %v", err)
	}
	if err := s.CheckAndRecord(ctx, "kid_1", "n-1", 10*time.Second); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected, got %v", err)
	}
	// Distinct sender or nonce allowed
	if err := s.CheckAndRecord(ctx, "kid_2", "n-1", 10*time.Second); err != nil {
		t.Fatalf("distinct sender should succeed: %v", err)
	}

	// Persistence across restart
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	s2, err := Open(ctx, noncePath, mainPath)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = s2.Close() }()

	if err := s2.CheckAndRecord(ctx, "kid_1", "n-1", 10*time.Second); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("expected replay detection after restart, got %v", err)
	}

	// Expiration & post-expiry reuse
	if err := s2.CheckAndRecord(ctx, "kid_exp", "n-exp", 1*time.Second); err != nil {
		t.Fatalf("insert expiring nonce: %v", err)
	}
	time.Sleep(1200 * time.Millisecond)
	if deleted, err := s2.Cleanup(ctx); err != nil || deleted < 1 {
		t.Fatalf("expected cleanup to delete expired nonce, deleted=%d err=%v", deleted, err)
	}
	if err := s2.CheckAndRecord(ctx, "kid_exp", "n-exp", 5*time.Second); err != nil {
		t.Fatalf("expected reuse after expiry to succeed, got %v", err)
	}
}

func TestNonceConcurrentInsertion(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s, err := Open(ctx, filepath.Join(dir, "nonces.db"), filepath.Join(dir, "main.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	const workers = 16
	var okCount, replayCount atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			err := s.CheckAndRecord(ctx, "kid_race", "same-nonce", 30*time.Second)
			if err == nil {
				okCount.Add(1)
			} else if errors.Is(err, ErrReplayDetected) {
				replayCount.Add(1)
			} else {
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()

	if okCount.Load() != 1 || replayCount.Load() != workers-1 {
		t.Fatalf("expected exactly 1 success and %d replays, got ok=%d replay=%d", workers-1, okCount.Load(), replayCount.Load())
	}
}

func TestNonceFilesystemAliasingAndFailClosed(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	mainPath := filepath.Join(dir, "trustmesh.db")
	if err := os.WriteFile(mainPath, []byte("placeholder"), 0o600); err != nil {
		t.Fatalf("write main placeholder: %v", err)
	}

	// Same path as main DB
	if _, err := Open(ctx, mainPath, mainPath); !errors.Is(err, ErrUnsafeDBPath) {
		t.Fatalf("expected ErrUnsafeDBPath for same path, got %v", err)
	}

	// Symlink to main DB
	sym := filepath.Join(dir, "sym.db")
	if err := os.Symlink(mainPath, sym); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := Open(ctx, sym, mainPath); !errors.Is(err, ErrUnsafeDBPath) {
		t.Fatalf("expected ErrUnsafeDBPath for symlink, got %v", err)
	}

	// Dangling symlink
	dangling := filepath.Join(dir, "dangling.db")
	if err := os.Symlink(filepath.Join(dir, "nonexistent.db"), dangling); err != nil {
		t.Fatalf("dangling symlink: %v", err)
	}
	if _, err := Open(ctx, dangling, mainPath); !errors.Is(err, ErrUnsafeDBPath) {
		t.Fatalf("expected ErrUnsafeDBPath for dangling symlink, got %v", err)
	}

	// Hardlink to main DB
	hard := filepath.Join(dir, "hard.db")
	if err := os.Link(mainPath, hard); err != nil {
		t.Fatalf("hardlink: %v", err)
	}
	if _, err := Open(ctx, hard, mainPath); !errors.Is(err, ErrUnsafeDBPath) {
		t.Fatalf("expected ErrUnsafeDBPath for hardlink, got %v", err)
	}

	// URI query char rejected
	if _, err := Open(ctx, filepath.Join(dir, "bad?mode=memory.db"), mainPath); !errors.Is(err, ErrUnsafeDBPath) {
		t.Fatalf("expected ErrUnsafeDBPath for query char, got %v", err)
	}

	// Fail closed when store is closed
	s, err := Open(ctx, filepath.Join(dir, "valid.db"), mainPath)
	if err != nil {
		t.Fatalf("Open valid: %v", err)
	}
	_ = s.Close()
	if err := s.CheckAndRecord(ctx, "kid", "n", 10*time.Second); !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("expected fail-closed ErrStoreClosed, got %v", err)
	}
}
