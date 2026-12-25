package store

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/crypt0rr/tailstate/internal/notify"
)

func TestNextStoragePressure(t *testing.T) {
	for _, tc := range []struct {
		name     string
		notified int
		ratio    float64
		next     int
		crossed  bool
	}{
		{"low", 0, 0.5, 0, false},
		{"at the lower threshold", 0, 0.8, 0, false},
		{"above the lower threshold", 0, 0.801, 80, true},
		{"above the lower threshold again", 80, 0.9, 80, false},
		{"at the upper threshold", 80, 0.95, 80, false},
		{"above the upper threshold", 80, 0.951, 95, true},
		{"both thresholds at once", 0, 0.99, 95, true},
		{"over the budget", 95, 1.2, 95, false},
		{"just below the upper threshold", 95, 0.9, 95, false},
		{"clearly below the upper threshold", 95, 0.899, 80, false},
		{"just below the lower threshold", 80, 0.75, 80, false},
		{"clearly below the lower threshold", 80, 0.749, 0, false},
		{"clearly below both thresholds", 95, 0.2, 0, false},
	} {
		if next, crossed := nextStoragePressure(tc.notified, tc.ratio); next != tc.next || crossed != tc.crossed {
			t.Errorf("%s: next=%d crossed=%t, want %d and %t", tc.name, next, crossed, tc.next, tc.crossed)
		}
	}
}

// setStoragePressure chooses the database budget that puts the current
// database at the given pressure ratio.
func setStoragePressure(t *testing.T, st *Store, ratio float64) {
	t.Helper()
	metrics, err := st.StorageMetrics(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	limits := DefaultStorageLimits()
	limits.DatabaseBytes = int64(float64(metrics.DatabaseUsedBytes) / ratio)
	if err := st.SetStorageLimits(limits); err != nil {
		t.Fatal(err)
	}
}

// pressureStore returns a configured store large enough that queueing a
// message does not move its pressure ratio noticeably.
func pressureStore(t *testing.T) *Store {
	t.Helper()
	st := testStore(t)
	if _, err := st.SaveSettings(context.Background(), settings()); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec("CREATE TABLE test_filler(data BLOB); INSERT INTO test_filler(data) VALUES(zeroblob(8388608))"); err != nil {
		t.Fatal(err)
	}
	return st
}

// TestStoragePressureNotifiesEachCrossingOnce is the operator guarantee that a
// database approaching its budget sends one notice per crossed threshold,
// however often it is checked, another one after it dropped clearly below the
// threshold and rose again, and only the higher one when both are crossed
// between two checks.
func TestStoragePressureNotifiesEachCrossingOnce(t *testing.T) {
	ctx := context.Background()
	st := pressureStore(t)
	for step, tc := range []struct {
		ratio float64
		want  int
	}{
		{0.50, 0},
		{0.85, 80},
		{0.85, 0},
		{0.78, 0}, // Not clearly below 80%.
		{0.85, 0},
		{0.97, 95},
		{0.97, 0},
		{0.92, 0}, // Not clearly below 95%.
		{0.97, 0},
		{0.85, 0}, // Below 95%, and 80% was already notified.
		{0.97, 95},
		{0.50, 0},
		{0.85, 80},
		{0.50, 0},
		{0.97, 95}, // Both crossed at once.
		{0.97, 0},
	} {
		setStoragePressure(t, st, tc.ratio)
		before := outboxRowCount(t, st)
		got, err := st.RecordStoragePressure(ctx, notify.Context{Tailnet: "example.com"})
		if err != nil {
			t.Fatal(err)
		}
		queued := outboxRowCount(t, st) - before
		if got != tc.want || (queued == 1) != (tc.want > 0) || queued > 1 {
			t.Fatalf("step %d at %.0f%%: notified=%d queued=%d, want threshold %d", step+1, 100*tc.ratio, got, queued, tc.want)
		}
	}
}

// TestStoragePressureStateFollowsItsNotice checks that a threshold counts as
// notified only together with a queued notice: not while every destination is
// disabled, and not when the notice cannot be queued.
func TestStoragePressureStateFollowsItsNotice(t *testing.T) {
	ctx := context.Background()
	st := pressureStore(t)
	setStoragePressure(t, st, 0.85)
	notified := func() int {
		t.Helper()
		value, err := storagePressureNotified(ctx, st.db)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	if _, err := st.db.Exec("UPDATE notification_destinations SET enabled=0"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if threshold, err := st.RecordStoragePressure(ctx, notify.Context{}); !errors.Is(err, ErrNoEnabledDestination) || threshold != 0 || notified() != 0 {
			t.Fatalf("paused check notified=%d stored=%d err=%v", threshold, notified(), err)
		}
	}
	if _, err := st.db.Exec("UPDATE notification_destinations SET enabled=1; CREATE TRIGGER refuse_outbox BEFORE INSERT ON outbox BEGIN SELECT RAISE(ABORT, 'refused'); END"); err != nil {
		t.Fatal(err)
	}
	if threshold, err := st.RecordStoragePressure(ctx, notify.Context{}); err == nil || threshold != 0 || notified() != 0 {
		t.Fatalf("refused notice notified=%d stored=%d err=%v", threshold, notified(), err)
	}
	if _, err := st.db.Exec("DROP TRIGGER refuse_outbox"); err != nil {
		t.Fatal(err)
	}
	if threshold, err := st.RecordStoragePressure(ctx, notify.Context{}); err != nil || threshold != 80 || notified() != 80 {
		t.Fatalf("resumed check notified=%d stored=%d err=%v, want 80", threshold, notified(), err)
	}
	var payload string
	if err := st.db.QueryRow("SELECT payload FROM outbox WHERE batch_id IS NULL").Scan(&payload); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(payload, "TailState storage above 80% of its limit") {
		t.Fatalf("queued payload=%s", payload)
	}
	// An unreadable value repeats a notice rather than suppressing one.
	if _, err := st.db.Exec("UPDATE meta SET value='high' WHERE key=?", storagePressureMeta); err != nil {
		t.Fatal(err)
	}
	if threshold, err := st.RecordStoragePressure(ctx, notify.Context{}); err != nil || threshold != 80 {
		t.Fatalf("check with an unreadable state notified=%d err=%v", threshold, err)
	}
}
