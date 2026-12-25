package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"modernc.org/sqlite"

	"github.com/crypt0rr/tailstate/internal/model"
	"github.com/crypt0rr/tailstate/internal/notify"
)

// retentionBatchFixture records one signed event batch per entry in sizes,
// each changing that many devices, and returns the event count per batch.
func retentionBatchFixture(t *testing.T, sizes ...int) (*Store, map[int64]int) {
	t.Helper()
	ctx := context.Background()
	st := testStore(t)
	generation, err := st.SaveSettings(ctx, settings())
	if err != nil {
		t.Fatal(err)
	}
	devices := 0
	for _, size := range sizes {
		devices = max(devices, size)
	}
	hostnames := make([]string, devices)
	collected := func(round, changed int) []model.Collected {
		resources := make([]model.Resource, 0, devices)
		for i := range devices {
			if hostnames[i] == "" || i < changed {
				hostnames[i] = fmt.Sprintf("host-%d-round-%d", i, round)
			}
			resources = append(resources, model.Resource{ID: fmt.Sprintf("device-%d", i), Type: "device", Name: fmt.Sprintf("device-%d", i), Data: map[string]any{"hostname": hostnames[i]}})
		}
		return []model.Collected{{Collector: "devices", Resources: resources}}
	}
	if _, err := st.ApplyBatchWithBatch(ctx, generation, collected(0, 0), notify.TextDigest("baseline")); err != nil {
		t.Fatal(err)
	}
	for round, size := range sizes {
		if _, err := st.ApplyBatchWithBatch(ctx, generation, collected(round+1, size), notify.TextDigest("changed")); err != nil {
			t.Fatal(err)
		}
	}
	counts := batchEventCounts(t, st)
	if len(counts) != len(sizes) {
		t.Fatalf("fixture batches=%v want %d", counts, len(sizes))
	}
	return st, counts
}

func batchEventCounts(t *testing.T, st *Store) map[int64]int {
	t.Helper()
	rows, err := st.db.Query("SELECT b.id,(SELECT COUNT(*) FROM events e WHERE e.batch_id=b.id) FROM event_batches b ORDER BY b.id")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	counts := map[int64]int{}
	for rows.Next() {
		var id int64
		var count int
		if err := rows.Scan(&id, &count); err != nil {
			t.Fatal(err)
		}
		counts[id] = count
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return counts
}

func cleanupPhaseNamed(t *testing.T, stats *CleanupStats, now time.Time, name string) cleanupPhase {
	t.Helper()
	for _, phase := range cleanupPhases(stats, now, time.Nanosecond) {
		if phase.name == name {
			return phase
		}
	}
	t.Fatalf("no cleanup phase %q", name)
	return cleanupPhase{}
}

// auditWholeLedger audits every ledger entry and fails the test on any
// audit error, including a false canonical-payload mismatch.
func auditWholeLedger(t *testing.T, st *Store) EvidenceAuditResult {
	t.Helper()
	result, err := st.AuditEvidenceLedger(context.Background(), EvidenceAuditOptions{Limit: 1000})
	if err != nil {
		t.Fatalf("evidence audit failed: %v", err)
	}
	if !result.Complete || result.VerifiedEntries != result.Entries || result.UnverifiableEntries > result.Entries {
		t.Fatalf("evidence audit result=%+v", result)
	}
	return result
}

// TestRetentionRemovesLargeBatchAtomically is the R-074 regression: a batch
// with more expired events than one cleanup transaction's row budget is
// removed with its events in a single transaction, so an audit right after
// that transaction counts the entry as unverifiable instead of reporting a
// canonical payload mismatch for a half-deleted batch.
func TestRetentionRemovesLargeBatchAtomically(t *testing.T) {
	st, counts := retentionBatchFixture(t, 300)
	for id, count := range counts {
		if count != 300 {
			t.Fatalf("batch %d has %d events, want 300", id, count)
		}
	}
	if result := auditWholeLedger(t, st); result.Entries != 1 || result.UnverifiableEntries != 0 {
		t.Fatalf("audit before cleanup=%+v", result)
	}
	var stats CleanupStats
	phase := cleanupPhaseNamed(t, &stats, time.Now().Add(time.Hour), "event_batches")
	changed, err := st.cleanupTransaction(context.Background(), &stats, phase, defaultCleanupBatchSize, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if changed != 301 || stats.EventsDeleted != 300 || stats.EventBatchesDeleted != 1 || stats.Transactions != 1 {
		t.Fatalf("one cleanup transaction changed=%d stats=%+v", changed, stats)
	}
	if remaining := batchEventCounts(t, st); len(remaining) != 0 {
		t.Fatalf("batch survived its transaction: %v", remaining)
	}
	var events int
	if err := st.db.QueryRow("SELECT COUNT(*) FROM events").Scan(&events); err != nil || events != 0 {
		t.Fatalf("events=%d err=%v", events, err)
	}
	if result := auditWholeLedger(t, st); result.UnverifiableEntries != 1 {
		t.Fatalf("audit after cleanup=%+v", result)
	}
}

// TestRetentionKeepsEveryBatchCompleteOrAbsent runs retention one
// transaction at a time and checks after each that every batch still holds
// all of its events, that the ledger audit passes, and that an evidence pack
// exported at that point verifies.
func TestRetentionKeepsEveryBatchCompleteOrAbsent(t *testing.T) {
	ctx := context.Background()
	st, original := retentionBatchFixture(t, 100, 100, 1, 200)
	var stats CleanupStats
	now := time.Now().Add(time.Hour)
	transactions := 0
	for _, name := range []string{"event_batches", "events", "event_batch_triggers"} {
		phase := cleanupPhaseNamed(t, &stats, now, name)
		for {
			changed, err := st.cleanupTransaction(ctx, &stats, phase, defaultCleanupBatchSize, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			transactions++
			for id, count := range batchEventCounts(t, st) {
				if count != original[id] {
					t.Fatalf("after transaction %d batch %d holds %d of its %d events", transactions, id, count, original[id])
				}
			}
			auditWholeLedger(t, st)
			if len(batchEventCounts(t, st)) > 0 {
				pack, err := st.ExportEvidencePack(ctx, HistoryFilter{})
				if err != nil {
					t.Fatal(err)
				}
				if err := VerifyEvidencePack(pack); err != nil {
					t.Fatalf("evidence pack exported after transaction %d does not verify: %v", transactions, err)
				}
			}
			if changed == 0 {
				break
			}
		}
	}
	// 100 and 100 do not fit one 128-row transaction together, 1 joins the
	// second, and 200 is taken alone; then one empty probe per phase.
	if stats.EventBatchesDeleted != 4 || stats.EventsDeleted != 401 || transactions != 3+3 {
		t.Fatalf("stats=%+v transactions=%d", stats, transactions)
	}
	if result := auditWholeLedger(t, st); result.UnverifiableEntries != 4 {
		t.Fatalf("final audit=%+v", result)
	}
}

// TestRetentionRemovesEventsWithoutABatch keeps the legacy path: expired
// events whose batch row is missing, or that never had one, still expire.
func TestRetentionRemovesEventsWithoutABatch(t *testing.T) {
	ctx := context.Background()
	st, _ := retentionBatchFixture(t, 2)
	old := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano)
	for _, batch := range []any{nil, int64(999999)} {
		if _, err := st.db.ExecContext(ctx, "INSERT INTO events(batch_id,generation,observed_at,collector,event_type,resource_id,name,changes_json) VALUES(?,1,?,'devices','changed','r','n','[]')", batch, old); err != nil {
			t.Fatal(err)
		}
	}
	stats, err := st.CleanupWithOptions(ctx, CleanupOptions{Retention: time.Minute})
	if err != nil || stats.EventsDeleted != 2 || stats.EventBatchesDeleted != 0 {
		t.Fatalf("orphan cleanup stats=%+v err=%v", stats, err)
	}
	if counts := batchEventCounts(t, st); len(counts) != 1 {
		t.Fatalf("batch inside the retention window was touched: %v", counts)
	}
	stats, err = st.CleanupWithOptions(ctx, CleanupOptions{Retention: -time.Hour})
	if err != nil || stats.EventsDeleted != 2 || stats.EventBatchesDeleted != 1 || stats.Remaining {
		t.Fatalf("expired batch cleanup stats=%+v err=%v", stats, err)
	}
}

// insertExpiredBacklog writes batches expired event batches of eventsEach
// events each directly into the tables. The snapshot pipeline would make a
// backlog of this size too slow to build.
func insertExpiredBacklog(t *testing.T, st *Store, batches, eventsEach int) {
	t.Helper()
	observed := formatTimestamp(time.Now().UTC().Add(-48 * time.Hour))
	if _, err := st.db.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?) INSERT INTO event_batches(id,generation,observed_at,change_count,created_at) SELECT i,1,?,?,? FROM n`, batches, observed, eventsEach, observed); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`WITH RECURSIVE b(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM b WHERE i<?), e(j) AS (SELECT 1 UNION ALL SELECT j+1 FROM e WHERE j<?) INSERT INTO events(batch_id,generation,observed_at,collector,event_type,resource_id,name,changes_json) SELECT b.i,1,?,'devices','changed','r',e.j,'[]' FROM b CROSS JOIN e`, batches, eventsEach, observed); err != nil {
		t.Fatal(err)
	}
}

// TestRetentionRemovesOversizedBatchUnderTightBudget is the acceptance probe
// for an oversized batch: its 3,000 events cannot fit a 5 ms transaction
// budget. No pass may fail, the batch must stay complete or go entirely, and
// repeated passes must also remove the expired orphan event, API token, and
// administrative audit row that sit in phases after the batch.
func TestRetentionRemovesOversizedBatchUnderTightBudget(t *testing.T) {
	ctx := context.Background()
	st, counts := retentionBatchFixture(t, 3000)
	for id, count := range counts {
		if count != 3000 {
			t.Fatalf("batch %d has %d events, want 3000", id, count)
		}
	}
	expired := formatTimestamp(time.Now().UTC().Add(-48 * time.Hour))
	auditExpired := formatTimestamp(time.Now().UTC().Add(-AdminAuditRetention - 24*time.Hour))
	for _, fixture := range []struct {
		statement string
		args      []any
	}{
		{`INSERT INTO events(batch_id,generation,observed_at,collector,event_type,resource_id,name,changes_json) VALUES(NULL,1,?,'devices','changed','orphan','orphan','[]')`, []any{expired}},
		{`INSERT INTO api_tokens(name,token_hash,scopes,created_at,expires_at) VALUES('expired','expired-token-hash','read',?,?)`, []any{expired, expired}},
		{`INSERT INTO admin_audit(created_at,event) VALUES(?,'expired.test')`, []any{auditExpired}},
	} {
		if _, err := st.db.Exec(fixture.statement, fixture.args...); err != nil {
			t.Fatal(err)
		}
	}
	drained := func() bool {
		var batches, events, tokens, audit int
		if err := st.db.QueryRow(`SELECT (SELECT COUNT(*) FROM event_batches),(SELECT COUNT(*) FROM events),(SELECT COUNT(*) FROM api_tokens WHERE token_hash='expired-token-hash'),(SELECT COUNT(*) FROM admin_audit WHERE event='expired.test')`).Scan(&batches, &events, &tokens, &audit); err != nil {
			t.Fatal(err)
		}
		return batches+events+tokens+audit == 0
	}
	options := CleanupOptions{Retention: -time.Hour, TransactionBudget: 5 * time.Millisecond}
	for pass := 1; !drained(); pass++ {
		if pass > 500 {
			t.Fatalf("retention still had work after %d passes", pass-1)
		}
		if _, err := st.CleanupWithOptions(ctx, options); err != nil {
			t.Fatalf("pass %d failed: %v", pass, err)
		}
		for id, count := range batchEventCounts(t, st) {
			if count != 3000 {
				t.Fatalf("pass %d left batch %d holding %d of its 3000 events", pass, id, count)
			}
		}
	}
	if result := auditWholeLedger(t, st); result.UnverifiableEntries != 1 {
		t.Fatalf("audit after cleanup=%+v", result)
	}
}

// TestRetentionBacklogPassesEndWithoutError drains 1,500 expired batches of
// 100 events under a 300 ms pass budget. Each batch fits one transaction, so
// every pass that leaves work behind must end on its budget with Remaining set
// and no error, and the backlog must drain completely.
//
// The transaction budget is 100 ms rather than the 250 ms default. A
// transaction starts only while a full transaction budget remains, so the
// default leaves a 50 ms window per pass. On a -race build the five empty
// phases ahead of event_batches alone take about 50-60 ms, so with the default
// no batch ever starts (150 batches needed 998 passes in a probe). At 100 ms
// the window is 200 ms and the same backlog drains in about 11 passes.
func TestRetentionBacklogPassesEndWithoutError(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	insertExpiredBacklog(t, st, 1500, 100)
	options := CleanupOptions{Retention: -time.Hour, TransactionBudget: 100 * time.Millisecond, PassBudget: 300 * time.Millisecond}
	passes := 0
	for {
		passes++
		stats, err := st.CleanupWithOptions(ctx, options)
		if err != nil {
			t.Fatalf("pass %d failed: %v (stats=%+v)", passes, err, stats)
		}
		if !stats.Remaining {
			break
		}
		if passes > 20000 {
			t.Fatalf("backlog still pending after %d passes: %+v", passes, stats)
		}
	}
	if passes < 2 {
		t.Fatal("backlog drained in one pass; the pass budget was never exercised")
	}
	var batches, events int
	if err := st.db.QueryRow(`SELECT (SELECT COUNT(*) FROM event_batches),(SELECT COUNT(*) FROM events)`).Scan(&batches, &events); err != nil || batches != 0 || events != 0 {
		t.Fatalf("backlog left batches=%d events=%d err=%v", batches, events, err)
	}
}

// TestRetentionEscalatesOneOversizedBatchPerPass gives a transaction budget no
// transaction can meet, so every transaction overruns, and a pass budget that a
// busy host can meet. A pass spends its one escalated retry on the first
// oversized batch; the second batch stays whole, the pass reports Remaining
// without an error, and the next pass removes it.
func TestRetentionEscalatesOneOversizedBatchPerPass(t *testing.T) {
	ctx := context.Background()
	st, _ := retentionBatchFixture(t, 3000, 3000)
	options := CleanupOptions{Retention: -time.Hour, TransactionBudget: time.Nanosecond, PassBudget: time.Minute}
	stats, err := st.CleanupWithOptions(ctx, options)
	if err != nil || !stats.Remaining || stats.EventBatchesDeleted != 1 || stats.EventsDeleted != 3000 {
		t.Fatalf("first pass stats=%+v err=%v", stats, err)
	}
	recorded := false
	for _, overrun := range stats.Overruns {
		recorded = recorded || (overrun.Phase == "event_batches" && !overrun.Escalated)
	}
	if !recorded {
		t.Fatalf("first pass did not record the oversized batch overrun: %+v", stats.Overruns)
	}
	remaining := batchEventCounts(t, st)
	if len(remaining) != 1 {
		t.Fatalf("first pass left batches=%v, want exactly one", remaining)
	}
	for id, count := range remaining {
		if count != 3000 {
			t.Fatalf("batch %d holds %d of its 3000 events", id, count)
		}
	}
	stats, err = st.CleanupWithOptions(ctx, options)
	if err != nil || stats.EventBatchesDeleted != 1 || len(batchEventCounts(t, st)) != 0 {
		t.Fatalf("second pass stats=%+v err=%v", stats, err)
	}
}

// slowBatchDelete replaces the delete of the event_batches phase with one that
// overruns whenever a transaction selects more than fits rows, and removes the
// batches otherwise. A phase running it needs a transaction budget of one
// nanosecond: the overrun then does not depend on real time, and no delete is
// quick enough to enlarge the selection again. The escalated retry, recognised
// by its much later deadline, always fits. Each attempt is recorded in attempts
// as its selection, negated for the escalated retry.
func slowBatchDelete(phase *cleanupPhase, fits int, attempts *[]int) {
	remove := phase.exec
	phase.exec = func(ctx context.Context, db *sql.DB, query string, args []any) (int64, error) {
		selection := args[len(args)-1].(int)
		if deadline, _ := ctx.Deadline(); time.Until(deadline) > time.Minute {
			*attempts = append(*attempts, -selection)
		} else {
			*attempts = append(*attempts, selection)
			if selection > fits {
				return 0, context.DeadlineExceeded
			}
		}
		return remove(context.WithoutCancel(ctx), db, query, args)
	}
}

// TestRetentionShrinksASelectionThatOverruns gives the event_batches phase a
// delete that is too slow for a full selection. Each pass that overruns must
// leave the phase with half the selection for the next one, until the selection
// fits and the backlog drains, or until it is a single batch, which gets the
// escalated budget once per pass whatever its event count. Every batch stays
// complete until it is removed.
func TestRetentionShrinksASelectionThatOverruns(t *testing.T) {
	for _, test := range []struct {
		name                string
		batches, eventsEach int
		// fits is the largest selection the delete can remove within its budget.
		fits int
		want [][]int
	}{
		// 16 transactions remove 128 batches; the last one finds none.
		{name: "a smaller selection fits", batches: 128, eventsEach: 1, fits: 8, want: [][]int{
			{128}, {64}, {32}, {16}, slices.Repeat([]int{8}, 17),
		}},
		// A selection of four holds two batches of two events, and a selection
		// of two holds one. After the escalated retry the pass tries once more.
		{name: "each batch is too slow on its own", batches: 3, eventsEach: 2, fits: 0, want: [][]int{
			{128}, {64}, {32}, {16}, {8}, {4}, {2, -1, 2}, {2, -1, 2}, {2, -1, 2},
		}},
		{name: "the only batch cannot be made smaller", batches: 1, eventsEach: 100, fits: 0, want: [][]int{
			{128, -1, 128},
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			st := testStore(t)
			insertExpiredBacklog(t, st, test.batches, test.eventsEach)
			var got [][]int
			for pass := 1; len(batchEventCounts(t, st)) > 0; pass++ {
				if pass > len(test.want) {
					t.Fatalf("the backlog is not drained after %d passes: selections=%v", pass-1, got)
				}
				var stats CleanupStats
				var attempts []int
				phase := cleanupPhaseNamed(t, &stats, time.Now(), "event_batches")
				slowBatchDelete(&phase, test.fits, &attempts)
				budget := cleanupBudget{deadline: time.Now().Add(24 * time.Hour), transaction: time.Nanosecond, escalation: time.Hour, batchSize: defaultCleanupBatchSize}
				if _, err := st.runCleanupPhase(context.Background(), &stats, phase, &budget); err != nil {
					t.Fatalf("pass %d failed: %v", pass, err)
				}
				got = append(got, attempts)
				for id, count := range batchEventCounts(t, st) {
					if count != test.eventsEach {
						t.Fatalf("pass %d left batch %d holding %d of its %d events", pass, id, count, test.eventsEach)
					}
				}
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("selections per pass (negative for the escalated retry)=%v, want %v", got, test.want)
			}
		})
	}
}

// TestRetentionCarriesOnPastAnUndeletableBatch runs whole passes against an
// oldest batch whose delete never finishes. Every pass, both while the
// selection shrinks and after it has reached one batch, must still clean every
// later table, escalate at most once, and not charge the escalated retry to the
// time left for those tables.
func TestRetentionCarriesOnPastAnUndeletableBatch(t *testing.T) {
	const escalatedTime = 20 * time.Millisecond
	st := testStore(t)
	insertExpiredBacklog(t, st, 3, 1)
	expired := formatTimestamp(time.Now().UTC().Add(-48 * time.Hour))
	auditExpired := formatTimestamp(time.Now().UTC().Add(-AdminAuditRetention - 24*time.Hour))
	escalations := 0
	for pass := 1; pass <= 9; pass++ {
		for _, fixture := range []struct {
			statement string
			args      []any
		}{
			{`INSERT INTO events(batch_id,generation,observed_at,collector,event_type,resource_id,name,changes_json) VALUES(NULL,1,?,'devices','changed','orphan','orphan','[]')`, []any{expired}},
			{`INSERT INTO api_tokens(name,token_hash,scopes,created_at,expires_at) VALUES('expired','expired-token-hash','read',?,?)`, []any{expired, expired}},
			{`INSERT INTO admin_audit(created_at,event) VALUES(?,'expired.test')`, []any{auditExpired}},
		} {
			if _, err := st.db.Exec(fixture.statement, fixture.args...); err != nil {
				t.Fatal(err)
			}
		}
		var stats CleanupStats
		deadline := time.Now().Add(24 * time.Hour)
		budget := cleanupBudget{deadline: deadline, transaction: time.Hour, escalation: 2 * time.Hour, batchSize: defaultCleanupBatchSize}
		for _, phase := range cleanupPhases(&stats, time.Now(), time.Hour) {
			want := cleanupPhaseDone
			if phase.name == "event_batches" {
				want = cleanupPhaseDeferred
				phase.exec = func(ctx context.Context, _ *sql.DB, _ string, _ []any) (int64, error) {
					// Only the escalated retry has more than an hour.
					if limit, _ := ctx.Deadline(); time.Until(limit) > 90*time.Minute {
						time.Sleep(escalatedTime)
					}
					return 0, context.DeadlineExceeded
				}
			}
			if outcome, err := st.runCleanupPhase(context.Background(), &stats, phase, &budget); err != nil || outcome != want {
				t.Fatalf("pass %d phase %s outcome=%v err=%v, want %v", pass, phase.name, outcome, err, want)
			}
		}
		if stats.EventsDeleted != 1 || stats.APITokensDeleted != 1 || stats.AdminAuditDeleted != 1 {
			t.Fatalf("pass %d did not clean the tables after the batch: %+v", pass, stats)
		}
		escalated := 0
		for _, overrun := range stats.Overruns {
			if overrun.Escalated {
				escalated++
			}
		}
		if moved := budget.deadline.Sub(deadline); escalated > 1 || moved < time.Duration(escalated)*escalatedTime {
			t.Fatalf("pass %d escalated %d times and moved its deadline by %s, want at most one escalation, and its %s not charged", pass, escalated, moved, escalatedTime)
		}
		escalations += escalated
	}
	// Selections of 128 to 2 hold several batches, so the escalated budget is
	// first used in the eighth pass.
	if escalations != 2 {
		t.Fatalf("nine passes escalated %d times, want 2", escalations)
	}
	if remaining := batchEventCounts(t, st); len(remaining) != 3 || remaining[1] != 1 {
		t.Fatalf("batches=%v, want all three complete", remaining)
	}
}

// TestRetentionSelectionRecoversAfterOverruns shrinks the selection of a plain
// table with a budget that no transaction can meet, and then gives every
// transaction ample time. The selection must reach one row and stay there, and
// must return to its full size when transactions are quick again, so that a
// busy moment does not slow down a backlog for good.
func TestRetentionSelectionRecoversAfterOverruns(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	expired := formatTimestamp(time.Now().UTC().Add(-time.Hour))
	if _, err := st.db.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<300) INSERT INTO sessions(token_hash,csrf_hash,expires_at,created_at) SELECT 'expired-'||i,'csrf',?,? FROM n`, expired, expired); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int{64, 32, 16, 8, 4, 2, 1, 1} {
		stats, err := st.CleanupWithOptions(ctx, CleanupOptions{Retention: 24 * time.Hour, TransactionBudget: time.Nanosecond})
		if err != nil || !stats.Remaining || stats.SessionsDeleted != 0 {
			t.Fatalf("pass without enough time stats=%+v err=%v", stats, err)
		}
		if got, _ := st.cleanupSelections.Load("sessions"); got != want {
			t.Fatalf("selection after an overrun=%v, want %d", got, want)
		}
	}
	stats, err := st.CleanupWithOptions(ctx, CleanupOptions{Retention: 24 * time.Hour, TransactionBudget: time.Hour, PassBudget: 2 * time.Hour})
	if err != nil || stats.Remaining || stats.SessionsDeleted != 300 {
		t.Fatalf("pass with enough time stats=%+v err=%v", stats, err)
	}
	if got, _ := st.cleanupSelections.Load("sessions"); got != defaultCleanupBatchSize {
		t.Fatalf("selection after quick transactions=%v, want %d", got, defaultCleanupBatchSize)
	}
}

// TestRetentionBudgetExpiringBeforeCommitIsAnOverrun lets each way a cleanup
// transaction can fail happen at its commit. database/sql rolls a transaction
// back when its context ends, so a commit just after that reports
// sql.ErrTxDone. It is an overrun only when the budget ended the transaction:
// a real commit error, also one that arrives after the budget, and the
// caller's own cancellation must still fail the pass.
func TestRetentionBudgetExpiringBeforeCommitIsAnOverrun(t *testing.T) {
	st, original := retentionBatchFixture(t, 3)
	errDiskFull := errors.New("database or disk is full (13)")
	// rolledBackCommit deletes every batch, waits until the budget or the caller
	// has ended the attempt and database/sql has rolled the transaction back, and
	// only then commits. The transaction has its own context so that no
	// statement can hit the budget first.
	rolledBackCommit := func(ctx context.Context, db *sql.DB) error {
		txCtx, end := context.WithCancel(context.Background())
		defer end()
		tx, err := db.BeginTx(txCtx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err := tx.Exec("DELETE FROM event_batches"); err != nil {
			return err
		}
		<-ctx.Done()
		end()
		for !errors.Is(err, sql.ErrTxDone) {
			_, err = tx.Exec("DELETE FROM event_batches")
			time.Sleep(time.Millisecond)
		}
		return tx.Commit()
	}
	for _, test := range []struct {
		name   string
		budget time.Duration
		// cancelled ends the caller's context while the transaction runs.
		cancelled bool
		commit    func(ctx context.Context, db *sql.DB) error
		overrun   bool
		want      error
	}{
		{name: "budget expires before the commit", budget: time.Millisecond, commit: rolledBackCommit, overrun: true},
		{name: "caller is cancelled before the commit", budget: time.Hour, cancelled: true, commit: rolledBackCommit, want: context.Canceled},
		{name: "commit fails after the budget", budget: time.Millisecond, commit: func(ctx context.Context, _ *sql.DB) error {
			<-ctx.Done()
			return errDiskFull
		}, want: errDiskFull},
		{name: "transaction ends within its budget", budget: time.Hour, commit: func(_ context.Context, db *sql.DB) error {
			tx, err := db.Begin()
			if err != nil {
				return err
			}
			if err := tx.Rollback(); err != nil {
				return err
			}
			return tx.Commit()
		}, want: sql.ErrTxDone},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var stats CleanupStats
			phase := cleanupPhaseNamed(t, &stats, time.Now().Add(time.Hour), "event_batches")
			var commitErr error
			phase.exec = func(ctx context.Context, db *sql.DB, _ string, _ []any) (int64, error) {
				if test.cancelled {
					cancel()
				}
				commitErr = test.commit(ctx, db)
				return 0, commitErr
			}
			budget := cleanupBudget{deadline: time.Now().Add(24 * time.Hour), transaction: test.budget, batchSize: defaultCleanupBatchSize}
			outcome, err := st.runCleanupPhase(ctx, &stats, phase, &budget)
			if test.overrun {
				if !errors.Is(commitErr, sql.ErrTxDone) {
					t.Fatalf("the commit after the budget returned %v, want sql.ErrTxDone", commitErr)
				}
				if err != nil || outcome != cleanupPhaseDeferred || len(stats.Overruns) != 1 || stats.Overruns[0] != (CleanupOverrun{Phase: "event_batches", Budget: test.budget}) {
					t.Fatalf("outcome=%v err=%v overruns=%+v, want the phase deferred with one overrun", outcome, err, stats.Overruns)
				}
			} else if !errors.Is(err, test.want) || len(stats.Overruns) != 0 {
				t.Fatalf("err=%v overruns=%+v, want the error %v and no overrun", err, stats.Overruns, test.want)
			}
			if remaining := batchEventCounts(t, st); len(remaining) != len(original) {
				t.Fatalf("a transaction that did not commit left batches=%v, want %v", remaining, original)
			}
		})
	}
}

// TestRetentionCommitThatOutlastsItsBudgetCounts ends the context of a cleanup
// transaction while its commit is running, as a budget does on a host with a
// slow disk. The commit stands, so its rows must count as removed: reported as
// an overrun, they would halve the selection of that table in every pass.
func TestRetentionCommitThatOutlastsItsBudgetCounts(t *testing.T) {
	for _, name := range []string{"sessions", "event_batches"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			st := testStore(t)
			insertExpiredBacklog(t, st, 10, 1)
			expired := formatTimestamp(time.Now().UTC().Add(-time.Hour))
			if _, err := st.db.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<10) INSERT INTO sessions(token_hash,csrf_hash,expires_at,created_at) SELECT 'expired-'||i,'csrf',?,? FROM n`, expired, expired); err != nil {
				t.Fatal(err)
			}
			conn, err := st.db.Conn(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			err = conn.Raw(func(driverConn any) error {
				driverConn.(sqlite.HookRegisterer).RegisterCommitHook(func() int32 {
					cancel()
					// Give the driver time to notice that the context has ended.
					time.Sleep(50 * time.Millisecond)
					return 0
				})
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			var stats CleanupStats
			phase := cleanupPhaseNamed(t, &stats, time.Now(), name)
			if _, err := st.cleanupTransaction(ctx, &stats, phase, 4, time.Hour); err != nil {
				t.Fatalf("a transaction that committed was reported as failed: %v", err)
			}
			if ctx.Err() == nil {
				t.Fatal("the context did not end during the commit")
			}
			var left int
			if err := st.readDB().QueryRow("SELECT COUNT(*) FROM " + name).Scan(&left); err != nil {
				t.Fatal(err)
			}
			if removed := stats.SessionsDeleted + stats.EventBatchesDeleted; left != 6 || removed != 4 {
				t.Fatalf("%d rows left and %d counted as removed, want 6 and 4", left, removed)
			}
		})
	}
}
