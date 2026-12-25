package monitor

import (
	"context"
	"testing"
	"time"

	"github.com/crypt0rr/tailstate/internal/store"
)

// TestStoragePressureIsCheckedAfterEveryCleanupPass is the operator guarantee
// that the storage notice does not depend on a successful retention pass: a
// pass that fails, for example because expired rows cannot be removed, still
// reports that the database approaches its budget, and the next pass does not
// repeat it.
func TestStoragePressureIsCheckedAfterEveryCleanupPass(t *testing.T) {
	ctx := context.Background()
	st, _, db := monitorTestStoreWithDB(t)
	if _, err := db.ExecContext(ctx, "CREATE TABLE test_filler(data BLOB); INSERT INTO test_filler(data) VALUES(zeroblob(8388608)); DROP TABLE sessions"); err != nil {
		t.Fatal(err)
	}
	metrics, err := st.StorageMetrics(ctx)
	if err != nil {
		t.Fatal(err)
	}
	limits := store.DefaultStorageLimits()
	limits.DatabaseBytes = metrics.DatabaseUsedBytes * 100 / 85
	if err := st.SetStorageLimits(limits); err != nil {
		t.Fatal(err)
	}
	engine := New(st, "", "", "test")
	engine.ConfigureNotifications("lab", "https://tailstate.example")
	// Room for a slow machine: a transaction that overran its budget would be
	// deferred instead of failing the pass.
	options := store.CleanupOptions{Retention: time.Hour, TransactionBudget: time.Minute, PassBudget: 2 * time.Minute}
	var backoff cleanupBackoff
	for pass := 1; pass <= 2; pass++ {
		engine.cleanupPass(ctx, options, &backoff, pass == 1)
		if failures := engine.CleanupMetrics().Failures; failures != uint64(pass) {
			t.Fatalf("cleanup failures=%d after %d passes, want every pass to fail", failures, pass)
		}
		if got := queuedNotices(t, db, "TailState storage above 80% of its limit · lab (default tailnet)"); got != 1 {
			t.Fatalf("storage notices=%d after pass %d, want 1: %q", got, pass, renderedOutbox(t, db))
		}
	}
	// A pass cancelled by a shutdown, and one on an installation without
	// settings, check nothing.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	engine.cleanupPass(cancelled, options, &backoff, false)
	if _, err := db.ExecContext(ctx, "DELETE FROM settings; DELETE FROM meta WHERE key='storage_pressure_notified'"); err != nil {
		t.Fatal(err)
	}
	engine.cleanupPass(ctx, options, &backoff, false)
	if got := len(renderedOutbox(t, db)); got != 1 {
		t.Fatalf("queued messages=%d after a cancelled and an unconfigured pass, want 1", got)
	}
}
