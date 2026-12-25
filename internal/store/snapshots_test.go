package store

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/crypt0rr/tailstate/internal/model"
	"github.com/crypt0rr/tailstate/internal/notify"
)

// snapshotWriteCounter installs test-only triggers that count every row
// written to snapshots, so a test can assert on physical writes rather than on
// reported changes.
func snapshotWriteCounter(t *testing.T, st *Store) func() int {
	t.Helper()
	for _, statement := range []string{
		"CREATE TABLE test_snapshot_writes (n INTEGER NOT NULL)",
		"INSERT INTO test_snapshot_writes(n) VALUES(0)",
		"CREATE TRIGGER test_snapshot_insert AFTER INSERT ON snapshots BEGIN UPDATE test_snapshot_writes SET n=n+1; END",
		"CREATE TRIGGER test_snapshot_update AFTER UPDATE ON snapshots BEGIN UPDATE test_snapshot_writes SET n=n+1; END",
	} {
		if _, err := st.db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	return func() int {
		t.Helper()
		var n int
		if err := st.db.QueryRow("SELECT n FROM test_snapshot_writes").Scan(&n); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.Exec("UPDATE test_snapshot_writes SET n=0"); err != nil {
			t.Fatal(err)
		}
		return n
	}
}

func snapshotPollResources(name string, count int) []model.Collected {
	resources := make([]model.Resource, 0, count)
	for i := 0; i < count; i++ {
		id := string(rune('a' + i))
		resources = append(resources, model.Resource{ID: "device-" + id, Type: "device", Name: name + id, Data: map[string]any{"hostname": "host-" + id, "addresses": []any{"100.64.0." + id}}})
	}
	return []model.Collected{{Collector: "devices", Resources: resources}}
}

// TestIdenticalPollDoesNotRewriteSnapshots asserts that a poll whose
// resources are unchanged performs zero row writes to snapshots, while every
// state transition that does need persisting still rewrites the row.
func TestIdenticalPollDoesNotRewriteSnapshots(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	generation, err := st.SaveSettings(ctx, settings())
	if err != nil {
		t.Fatal(err)
	}
	digest := notify.TextDigest("digest")
	if _, err := st.ApplyBatchWithBatch(ctx, generation, snapshotPollResources("server-", 3), digest); err != nil {
		t.Fatal(err)
	}
	writes := snapshotWriteCounter(t, st)

	for poll := 0; poll < 2; poll++ {
		batch, err := st.ApplyBatchWithBatch(ctx, generation, snapshotPollResources("server-", 3), digest)
		if err != nil || len(batch.Changes) != 0 {
			t.Fatalf("identical poll changes=%v err=%v", batch.Changes, err)
		}
		if n := writes(); n != 0 {
			t.Fatalf("identical poll %d wrote %d snapshot rows, want 0", poll, n)
		}
	}

	// A rename (same content) must still be persisted.
	if _, err := st.ApplyBatchWithBatch(ctx, generation, snapshotPollResources("renamed-", 3), digest); err != nil {
		t.Fatal(err)
	}
	if n := writes(); n != 3 {
		t.Fatalf("rename wrote %d snapshot rows, want 3", n)
	}

	// A resource that was missing once and reappears must reset its counter.
	if _, err := st.db.Exec("UPDATE snapshots SET missing_count=1 WHERE resource_id='device-a'"); err != nil {
		t.Fatal(err)
	}
	writes()
	if _, err := st.ApplyBatchWithBatch(ctx, generation, snapshotPollResources("renamed-", 3), digest); err != nil {
		t.Fatal(err)
	}
	if n := writes(); n != 1 {
		t.Fatalf("missing_count reset wrote %d snapshot rows, want 1", n)
	}
	var missing int
	if err := st.db.QueryRow("SELECT missing_count FROM snapshots WHERE resource_id='device-a'").Scan(&missing); err != nil || missing != 0 {
		t.Fatalf("missing_count=%d err=%v", missing, err)
	}

	// A stored value in a non-canonical form (older normaliser) whose
	// re-normalised hash matches must be rewritten in the current form even
	// though no change is reported.
	var canonical []byte
	if err := st.db.QueryRow("SELECT canonical_json FROM snapshots WHERE resource_id='device-b'").Scan(&canonical); err != nil {
		t.Fatal(err)
	}
	legacy := []byte(" " + string(canonical))
	if _, err := st.db.Exec("UPDATE snapshots SET canonical_json=?,content_hash=?,content_bytes=? WHERE resource_id='device-b'", legacy, valueHash(legacy), len(legacy)); err != nil {
		t.Fatal(err)
	}
	writes()
	batch, err := st.ApplyBatchWithBatch(ctx, generation, snapshotPollResources("renamed-", 3), digest)
	if err != nil || len(batch.Changes) != 0 {
		t.Fatalf("re-normalised poll changes=%v err=%v", batch.Changes, err)
	}
	if n := writes(); n != 1 {
		t.Fatalf("re-normalised stored value wrote %d snapshot rows, want 1", n)
	}
	var restored []byte
	if err := st.db.QueryRow("SELECT canonical_json FROM snapshots WHERE resource_id='device-b'").Scan(&restored); err != nil || string(restored) != string(canonical) {
		t.Fatalf("stored value after rewrite=%s err=%v", restored, err)
	}
}

// TestRaisingSnapshotLimitRewritesTruncatedSnapshot verifies that the
// write-skip does not pin a truncation marker after the operator raises the
// snapshot budget, and that an unchanged truncated value is not rewritten.
func TestRaisingSnapshotLimitRewritesTruncatedSnapshot(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	generation, err := st.SaveSettings(ctx, settings())
	if err != nil {
		t.Fatal(err)
	}
	small := StorageLimits{SnapshotBytes: 1024, EventValueBytes: 1024, HistoryPageBytes: 4096, RejectBytes: 1 << 20, DatabaseBytes: 1 << 30}
	if err := st.SetStorageLimits(small); err != nil {
		t.Fatal(err)
	}
	large := []model.Collected{{Collector: "devices", Resources: []model.Resource{{
		ID: "device-1", Type: "device", Name: "server", Data: map[string]any{"hostname": strings.Repeat("x", 4096)},
	}}}}
	digest := notify.TextDigest("digest")
	if _, err := st.ApplyBatchWithBatch(ctx, generation, large, digest); err != nil {
		t.Fatal(err)
	}
	writes := snapshotWriteCounter(t, st)
	if _, err := st.ApplyBatchWithBatch(ctx, generation, large, digest); err != nil {
		t.Fatal(err)
	}
	if n := writes(); n != 0 {
		t.Fatalf("unchanged truncated snapshot wrote %d rows, want 0", n)
	}
	raised := small
	raised.SnapshotBytes = 1 << 20
	if err := st.SetStorageLimits(raised); err != nil {
		t.Fatal(err)
	}
	batch, err := st.ApplyBatchWithBatch(ctx, generation, large, digest)
	if err != nil || len(batch.Changes) != 0 {
		t.Fatalf("raised-limit poll changes=%v err=%v", batch.Changes, err)
	}
	if n := writes(); n != 1 {
		t.Fatalf("raising the limit wrote %d snapshot rows, want 1", n)
	}
	var truncated int
	var stored []byte
	if err := st.db.QueryRow("SELECT content_truncated,canonical_json FROM snapshots WHERE resource_id='device-1'").Scan(&truncated, &stored); err != nil {
		t.Fatal(err)
	}
	if truncated != 0 || len(stored) < 4096 {
		t.Fatalf("snapshot still truncated=%d bytes=%d after raising the limit", truncated, len(stored))
	}
}

// outboxRowCount returns the number of queued outbox rows.
func outboxRowCount(t *testing.T, st *Store) int {
	t.Helper()
	var n int
	if err := st.db.QueryRow("SELECT COUNT(*) FROM outbox").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestRecordCollectorHealthCommitsNoticeWithFlag checks that a collector is
// marked notified only together with its unhealthy notice: the third failure
// queues the notice and sets the flag, and the failures after it queue nothing.
func TestRecordCollectorHealthCommitsNoticeWithFlag(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	generation, err := st.SaveSettings(ctx, settings())
	if err != nil {
		t.Fatal(err)
	}
	messages := notify.Context{Label: "lab", Tailnet: "-"}
	failure := []CollectorFailure{{Collector: "devices", Reason: "upstream 5xx", Message: "temporary failure"}}
	for attempt := 1; attempt <= 2; attempt++ {
		if err := st.RecordCollectorHealth(ctx, generation, failure, messages); err != nil {
			t.Fatal(err)
		}
	}
	before := outboxRowCount(t, st)
	if err := st.RecordCollectorHealth(ctx, generation, failure, messages); err != nil {
		t.Fatal(err)
	}
	if unhealthy, err := st.CollectorWasUnhealthyWithError(ctx, generation, "devices"); err != nil || !unhealthy {
		t.Fatalf("third failure did not mark the collector notified: unhealthy=%v err=%v", unhealthy, err)
	}
	queued := outboxRowCount(t, st) - before
	if queued == 0 {
		t.Fatal("third failure queued no unhealthy notice")
	}
	if err := st.RecordCollectorHealth(ctx, generation, failure, messages); err != nil {
		t.Fatal(err)
	}
	if extra := outboxRowCount(t, st) - before - queued; extra != 0 {
		t.Fatalf("fourth failure queued %d more notices, want none", extra)
	}
}

// TestRecordCollectorHealthRollsBackWithNotice checks the other half of the
// guarantee: when the notice cannot be queued, neither the notified flag nor
// the failure count is committed, so the next failure crosses the threshold
// again and queues the notice then.
func TestRecordCollectorHealthRollsBackWithNotice(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	generation, err := st.SaveSettings(ctx, settings())
	if err != nil {
		t.Fatal(err)
	}
	messages := notify.Context{Label: "lab", Tailnet: "-"}
	failure := []CollectorFailure{{Collector: "devices", Reason: "upstream 5xx", Message: "temporary failure"}}
	for attempt := 1; attempt <= 2; attempt++ {
		if err := st.RecordCollectorHealth(ctx, generation, failure, messages); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.db.Exec("CREATE TRIGGER refuse_outbox BEFORE INSERT ON outbox BEGIN SELECT RAISE(ABORT, 'refused'); END"); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordCollectorHealth(ctx, generation, failure, messages); err == nil {
		t.Fatal("refused notice reported success")
	}
	if unhealthy, err := st.CollectorWasUnhealthyWithError(ctx, generation, "devices"); err != nil || unhealthy {
		t.Fatalf("refused notice left the collector notified: unhealthy=%v err=%v", unhealthy, err)
	}
	if _, err := st.db.Exec("DROP TRIGGER refuse_outbox"); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordCollectorHealth(ctx, generation, failure, messages); err != nil {
		t.Fatal(err)
	}
	if unhealthy, err := st.CollectorWasUnhealthyWithError(ctx, generation, "devices"); err != nil || !unhealthy {
		t.Fatalf("retried failure did not mark the collector notified: unhealthy=%v err=%v", unhealthy, err)
	}
	if rows := outboxRowCount(t, st); rows == 0 {
		t.Fatal("retried failure queued no unhealthy notice")
	}
}

// refuseOutbox makes every notification insert fail until accept is called.
func refuseOutbox(t *testing.T, st *Store) (accept func()) {
	t.Helper()
	if _, err := st.db.Exec("CREATE TRIGGER refuse_outbox BEFORE INSERT ON outbox BEGIN SELECT RAISE(ABORT, 'refused'); END"); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if _, err := st.db.Exec("DROP TRIGGER refuse_outbox"); err != nil {
			t.Fatal(err)
		}
	}
}

// TestBatchCommitsHealthNoticeWithItsFlag is the guarantee that a stop right
// after the commit of a batch cannot lose a one-time health notice: the batch
// stores the notice together with the state that keeps it from being sent
// again. When the notice cannot be stored neither is the state, so the next
// poll decides and reports the same transition, once.
func TestBatchCommitsHealthNoticeWithItsFlag(t *testing.T) {
	ctx := context.Background()
	devices := func(count int) model.Collected {
		result := model.Collected{Collector: "devices"}
		for i := range count {
			id := fmt.Sprintf("device-%d", i)
			result.Resources = append(result.Resources, model.Resource{ID: id, Type: "device", Name: id, Data: map[string]any{"hostname": id}})
		}
		return result
	}
	unsupported := model.Collected{Collector: "devices", Unsupported: true, UnsupportedReason: "unsupported (not available for this tailnet: HTTP 404)"}
	for _, test := range []struct {
		name   string
		before []model.Collected
		result model.Collected
		notice string
	}{
		{"confirmed unsupported", []model.Collected{devices(4), unsupported}, unsupported, "`devices`: unsupported (not available"},
		{"mass removal guard", []model.Collected{devices(4)}, devices(1), "`devices`: possible mass removal (3 of 4"},
		{"recovery", []model.Collected{devices(4), unsupported, unsupported}, devices(4), "collector recovered · lab (example.com)"},
	} {
		t.Run(test.name, func(t *testing.T) {
			st := testStore(t)
			generation, err := st.SaveSettings(ctx, settings())
			if err != nil {
				t.Fatal(err)
			}
			options := BatchOptions{Messages: notify.Context{Label: "lab", Tailnet: "example.com"}}
			apply := func(result model.Collected) error {
				_, err := st.ApplyBatchWithOptions(ctx, generation, []model.Collected{result}, notify.TextDigest("batch"), options)
				return err
			}
			state := func() string {
				t.Helper()
				var supported, failures, notified int
				var lastError string
				if err := st.db.QueryRow("SELECT supported,failure_count,unhealthy_notified,last_error FROM collector_state WHERE collector='devices'").Scan(&supported, &failures, &notified, &lastError); err != nil {
					t.Fatal(err)
				}
				return fmt.Sprintf("supported=%d failures=%d notified=%d error=%q", supported, failures, notified, lastError)
			}
			for _, result := range test.before {
				if err := apply(result); err != nil {
					t.Fatal(err)
				}
			}
			_, queued := queuedNotices(t, st, 0)
			previous := state()

			accept := refuseOutbox(t, st)
			if err := apply(test.result); err == nil {
				t.Fatal("a batch whose notice was refused was stored")
			}
			if got := state(); got != previous {
				t.Fatalf("refused notice left %s, want %s", got, previous)
			}
			accept()
			if err := apply(test.result); err != nil {
				t.Fatal(err)
			}
			if notices, _ := queuedNotices(t, st, queued); len(notices) != 1 || !strings.Contains(notices[0], test.notice) {
				t.Fatalf("the stored batch queued %q, want one notice with %q", notices, test.notice)
			}
			if err := apply(test.result); err != nil {
				t.Fatal(err)
			}
			if notices, _ := queuedNotices(t, st, queued); len(notices) != 1 {
				t.Fatalf("the notice was repeated: %q", notices)
			}
		})
	}
}

// TestRecordUnstoredResultsKeepsCountWithoutNotice covers a database that takes
// the small update of a failure count but not the notice due with it. The count
// must be stored on its own, and the notice must follow once it can be queued
// and a destination is enabled.
func TestRecordUnstoredResultsKeepsCountWithoutNotice(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	generation, err := st.SaveSettings(ctx, settings())
	if err != nil {
		t.Fatal(err)
	}
	messages := notify.Context{Label: "lab", Tailnet: "-"}
	record := func() error {
		return st.RecordUnstoredResults(ctx, generation, []string{"users", "devices"}, messages)
	}
	failures := func(want int) {
		t.Helper()
		counts, err := st.CollectorFailureCounts(ctx, generation, []string{"devices", "users"})
		if err != nil || counts["devices"] != want || counts["users"] != want {
			t.Fatalf("failure counts=%v err=%v, want %d each", counts, err, want)
		}
	}
	for range 2 {
		if err := record(); err != nil {
			t.Fatal(err)
		}
	}
	accept := refuseOutbox(t, st)
	if err := record(); err == nil {
		t.Fatal("a refused notice was not reported")
	}
	failures(3)
	accept()

	destinations, err := st.ListDestinations(ctx)
	if err != nil || len(destinations) != 1 {
		t.Fatalf("destinations=%d err=%v", len(destinations), err)
	}
	if err := st.SetDestinationEnabled(ctx, destinations[0].ID, false); err != nil {
		t.Fatal(err)
	}
	if err := record(); err != nil {
		t.Fatal(err)
	}
	failures(4)
	if unhealthy, err := st.CollectorWasUnhealthyWithError(ctx, generation, "users"); err != nil || unhealthy {
		t.Fatalf("a notice that nobody could receive was marked as sent: %v (%v)", unhealthy, err)
	}
	if err := st.SetDestinationEnabled(ctx, destinations[0].ID, true); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := record(); err != nil {
			t.Fatal(err)
		}
	}
	notices, _ := queuedNotices(t, st, 0)
	if len(notices) != 1 || !strings.Contains(notices[0], "`devices`: "+UnstoredResultsError) || !strings.Contains(notices[0], "`users`: "+UnstoredResultsError) {
		t.Fatalf("queued %q, want one notice naming both collectors", notices)
	}

	// A batch that settings of another tailnet overtook counts nowhere.
	if err := st.RecordUnstoredResults(ctx, generation+1, []string{"dns"}, messages); err != nil {
		t.Fatal(err)
	}
	if counts, err := st.CollectorFailureCounts(ctx, generation+1, []string{"dns"}); err != nil || len(counts) != 0 {
		t.Fatalf("an inactive generation stored %v (%v)", counts, err)
	}
}
