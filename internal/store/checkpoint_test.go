package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/crypt0rr/tailstate/internal/model"
	"github.com/crypt0rr/tailstate/internal/notify"
)

// checkpointFixture returns an audited ledger whose checkpoint destination is
// an enabled notification destination.
func checkpointFixture(t *testing.T) (*Store, context.Context, int64) {
	t.Helper()
	st, ctx := auditFixture(t)
	destinationID, err := st.SaveDestination(ctx, NotificationDestination{Name: "Ops", ServiceURL: "mattermost://TailState@example.invalid/ops", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetEvidenceCheckpointDestination(ctx, destinationID); err != nil {
		t.Fatal(err)
	}
	return st, ctx, destinationID
}

func checkpointMessage(checkpoint LedgerCheckpoint) notify.Message {
	return notify.Context{Label: "test", Tailnet: "example.com"}.LedgerCheckpoint(checkpoint.Sequence, checkpoint.Head, checkpoint.KeyID, checkpoint.Signature, checkpoint.RecordedAt)
}

// enqueueCheckpoint enqueues a checkpoint that is due at now and returns it.
func enqueueCheckpoint(t *testing.T, st *Store, now time.Time, interval time.Duration) LedgerCheckpoint {
	t.Helper()
	var captured LedgerCheckpoint
	sent, err := st.EnqueueLedgerCheckpointIfDue(context.Background(), now, interval, func(checkpoint LedgerCheckpoint) notify.Message {
		captured = checkpoint
		return checkpointMessage(checkpoint)
	})
	if err != nil || !sent {
		t.Fatalf("checkpoint at %s sent=%t err=%v", now, sent, err)
	}
	return captured
}

// advanceLedger appends one ledger entry by changing a device's hostname. Each
// name must be new so that the poll produces a change.
func advanceLedger(t *testing.T, st *Store, name string) {
	t.Helper()
	ctx := context.Background()
	current, err := st.Settings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ApplyBatchWithBatch(ctx, current.Generation, []model.Collected{historyResource(name, "100.64.0.1")}, notify.TextDigest(name)); err != nil {
		t.Fatal(err)
	}
}

// latestLedgerEntry returns the newest ledger sequence and its entry hash.
func latestLedgerEntry(t *testing.T, st *Store) (int64, string) {
	t.Helper()
	var sequence int64
	var head string
	if err := st.db.QueryRow("SELECT sequence,entry_hash FROM evidence_ledger ORDER BY sequence DESC LIMIT 1").Scan(&sequence, &head); err != nil {
		t.Fatal(err)
	}
	return sequence, head
}

// truncateLedgerTail removes ledger entries from sequence onward and rewrites
// the stored head to the new tail, as someone with database access could do.
func truncateLedgerTail(t *testing.T, st *Store, sequence int64) {
	t.Helper()
	if _, err := st.db.Exec("DELETE FROM evidence_ledger WHERE sequence>=?", sequence); err != nil {
		t.Fatal(err)
	}
	var head string
	if err := st.db.QueryRow("SELECT entry_hash FROM evidence_ledger ORDER BY sequence DESC LIMIT 1").Scan(&head); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec("UPDATE meta SET value=? WHERE key=?", head, evidenceLedgerHeadMeta); err != nil {
		t.Fatal(err)
	}
}

// checkpointRows counts the system notifications queued for one destination.
// Batch notifications carry a batch ID and are not counted.
func checkpointRows(t *testing.T, st *Store, destinationID int64) int {
	t.Helper()
	var count int
	if err := st.db.QueryRow("SELECT COUNT(*) FROM outbox WHERE destination_id=? AND batch_id IS NULL", destinationID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestLedgerCheckpointSignatureVerifiesWithInstanceKey(t *testing.T) {
	st, ctx, _ := checkpointFixture(t)
	now := time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC)
	checkpoint := enqueueCheckpoint(t, st, now, 6*time.Hour)
	sequence, head := latestLedgerEntry(t, st)
	if checkpoint.Sequence != sequence || checkpoint.Head != head || !checkpoint.RecordedAt.Equal(now) {
		t.Fatalf("checkpoint %+v, want sequence %d head %s recorded %s", checkpoint, sequence, head, now)
	}
	public, err := st.EvidenceSigningPublicKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyLedgerCheckpoint(checkpoint, public); err != nil {
		t.Fatalf("checkpoint does not verify with the instance public key: %v", err)
	}
	// Every signed field is covered: changing any one of them breaks the signature.
	for name, mutate := range map[string]func(*LedgerCheckpoint){
		"sequence":    func(c *LedgerCheckpoint) { c.Sequence++ },
		"head":        func(c *LedgerCheckpoint) { c.Head = strings.Repeat("0", 64) },
		"recorded_at": func(c *LedgerCheckpoint) { c.RecordedAt = c.RecordedAt.Add(time.Second) },
	} {
		tampered := checkpoint
		mutate(&tampered)
		if err := VerifyLedgerCheckpoint(tampered, public); err == nil {
			t.Fatalf("checkpoint with a changed %s still verified", name)
		}
	}
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyLedgerCheckpoint(checkpoint, other); err == nil {
		t.Fatal("checkpoint verified against a different public key")
	}
}

func TestLedgerCheckpointEnqueuedOncePerIntervalNotResent(t *testing.T) {
	st, ctx, destinationID := checkpointFixture(t)
	const interval = 6 * time.Hour
	start := time.Date(2026, 10, 23, 0, 0, 0, 0, time.UTC)
	enqueue := func(at time.Time) (bool, LedgerCheckpoint) {
		t.Helper()
		var captured LedgerCheckpoint
		sent, err := st.EnqueueLedgerCheckpointIfDue(ctx, at, interval, func(checkpoint LedgerCheckpoint) notify.Message {
			captured = checkpoint
			return checkpointMessage(checkpoint)
		})
		if err != nil {
			t.Fatalf("checkpoint at %s: %v", at, err)
		}
		return sent, captured
	}
	sent, first := enqueue(start)
	if !sent {
		t.Fatal("first checkpoint was not enqueued")
	}
	if sequence, _ := latestLedgerEntry(t, st); first.Sequence != sequence {
		t.Fatalf("first checkpoint sequence=%d, want %d", first.Sequence, sequence)
	}
	// The ledger advances, but the interval has not passed since the checkpoint.
	advanceLedger(t, st, "advance-one")
	if sent, _ := enqueue(start.Add(time.Hour)); sent {
		t.Fatal("checkpoint was enqueued before the interval passed")
	}
	// The interval has passed and the ledger advanced: the newest head is anchored.
	sent, second := enqueue(start.Add(interval))
	sequence, _ := latestLedgerEntry(t, st)
	if !sent || second.Sequence != sequence || second.Sequence <= first.Sequence {
		t.Fatalf("second checkpoint sent=%t sequence=%d, want %d after %d", sent, second.Sequence, sequence, first.Sequence)
	}
	// The ledger has not advanced. Later checks, including after the next
	// interval, must not resend the same sequence.
	for _, offset := range []time.Duration{interval + time.Minute, 2 * interval} {
		if sent, _ := enqueue(start.Add(offset)); sent {
			t.Fatalf("checkpoint resent at offset %s without a new ledger entry", offset)
		}
	}
	// A new entry is anchored once the interval since the last checkpoint has passed.
	advanceLedger(t, st, "advance-two")
	sent, third := enqueue(start.Add(2*interval + 30*time.Minute))
	sequence, _ = latestLedgerEntry(t, st)
	if !sent || third.Sequence != sequence {
		t.Fatalf("third checkpoint sent=%t sequence=%d, want %d", sent, third.Sequence, sequence)
	}
	if got := checkpointRows(t, st, destinationID); got != 3 {
		t.Fatalf("checkpoint notifications queued=%d, want 3", got)
	}
	// Checkpoints go only to the chosen destination, not to a later-added one.
	other, err := st.SaveDestination(ctx, NotificationDestination{Name: "Other", ServiceURL: "mattermost://TailState@example.invalid/other", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := checkpointRows(t, st, other); got != 0 {
		t.Fatalf("unchosen destination received %d checkpoints", got)
	}
}

func TestLedgerCheckpointWaitsWhileDestinationIsDisabled(t *testing.T) {
	st, ctx, destinationID := checkpointFixture(t)
	if err := st.SetDestinationEnabled(ctx, destinationID, false); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 10, 23, 0, 0, 0, 0, time.UTC)
	sent, err := st.EnqueueLedgerCheckpointIfDue(ctx, now, time.Hour, checkpointMessage)
	if sent || !errors.Is(err, ErrEvidenceCheckpointDestinationUnavailable) {
		t.Fatalf("disabled destination sent=%t err=%v", sent, err)
	}
	if err := st.SetEvidenceCheckpointDestination(ctx, destinationID); !errors.Is(err, ErrDestinationDisabled) {
		t.Fatalf("choosing a disabled destination err=%v", err)
	}
	// The unsent checkpoint is still due once the destination is enabled again.
	if err := st.SetDestinationEnabled(ctx, destinationID, true); err != nil {
		t.Fatal(err)
	}
	if sent, err := st.EnqueueLedgerCheckpointIfDue(ctx, now, time.Hour, checkpointMessage); !sent || err != nil {
		t.Fatalf("re-enabled destination sent=%t err=%v", sent, err)
	}
	if err := st.ClearEvidenceCheckpointDestination(ctx); err != nil {
		t.Fatal(err)
	}
	advanceLedger(t, st, "after-clear")
	if sent, err := st.EnqueueLedgerCheckpointIfDue(ctx, now.Add(2*time.Hour), time.Hour, checkpointMessage); sent || err != nil {
		t.Fatalf("checkpoints off sent=%t err=%v", sent, err)
	}
}

func TestEvidenceLedgerCheckpointDetectsTruncationAfterAnchor(t *testing.T) {
	st, ctx, _ := checkpointFixture(t)
	checkpoint := enqueueCheckpoint(t, st, time.Date(2026, 10, 23, 0, 0, 0, 0, time.UTC), time.Hour)
	options := EvidenceAuditOptions{Limit: 10, MinSequence: checkpoint.Sequence, ExpectHead: checkpoint.Head}
	// The unmodified ledger audits with the checkpoint supplied.
	result, err := st.AuditEvidenceLedger(ctx, options)
	if err != nil || !result.Complete || !result.CheckpointVerified {
		t.Fatalf("unmodified ledger audit=%+v err=%v", result, err)
	}
	// Truncate after the anchor and rewrite the stored head to match, which is
	// the attack a database-only audit cannot see.
	truncateLedgerTail(t, st, checkpoint.Sequence)
	if _, err := st.AuditEvidenceLedger(ctx, EvidenceAuditOptions{Limit: 10}); err != nil {
		t.Fatalf("database-only audit of the truncated ledger failed: %v", err)
	}
	_, err = st.AuditEvidenceLedger(ctx, options)
	var auditErr *EvidenceAuditError
	if !errors.As(err, &auditErr) || auditErr.Check != "checkpoint length" {
		t.Fatalf("truncated ledger with the checkpoint supplied err=%v, want a checkpoint length failure", err)
	}
}

func TestEvidenceLedgerCheckpointRejectsRewrittenTail(t *testing.T) {
	st, ctx, _ := checkpointFixture(t)
	now := time.Date(2026, 10, 23, 0, 0, 0, 0, time.UTC)
	checkpoint := enqueueCheckpoint(t, st, now, time.Hour)
	// Remove the anchored entry and reuse its sequence for a different batch,
	// which a party holding the instance key could produce.
	truncateLedgerTail(t, st, checkpoint.Sequence)
	if _, err := st.db.Exec("UPDATE sqlite_sequence SET seq=? WHERE name='evidence_ledger'", checkpoint.Sequence-1); err != nil {
		t.Fatal(err)
	}
	advanceLedger(t, st, "rewritten-tail")
	sequence, head := latestLedgerEntry(t, st)
	if sequence != checkpoint.Sequence || head == checkpoint.Head {
		t.Fatalf("rewrite did not reuse sequence %d: got sequence %d", checkpoint.Sequence, sequence)
	}
	// The rewritten chain is self-consistent, so only the checkpoint exposes it.
	if _, err := st.AuditEvidenceLedger(ctx, EvidenceAuditOptions{Limit: 10}); err != nil {
		t.Fatalf("rewritten ledger is not self-consistent: %v", err)
	}
	_, err := st.AuditEvidenceLedger(ctx, EvidenceAuditOptions{Limit: 10, MinSequence: checkpoint.Sequence, ExpectHead: checkpoint.Head})
	var auditErr *EvidenceAuditError
	if !errors.As(err, &auditErr) || auditErr.Check != "checkpoint head" {
		t.Fatalf("rewritten tail with the checkpoint head err=%v, want a checkpoint head failure", err)
	}
	// The scheduler also refuses to anchor on top of the rewritten chain.
	sent, err := st.EnqueueLedgerCheckpointIfDue(ctx, now.Add(2*time.Hour), time.Hour, checkpointMessage)
	if sent || err == nil || !strings.Contains(err.Error(), "changed since it was anchored") {
		t.Fatalf("scheduler on rewritten chain sent=%t err=%v", sent, err)
	}
}

func TestEvidenceAuditRejectsMalformedCheckpointOptions(t *testing.T) {
	st, ctx := auditFixture(t)
	head := strings.Repeat("a", 64)
	for name, options := range map[string]EvidenceAuditOptions{
		"negative sequence":     {MinSequence: -1},
		"head without sequence": {ExpectHead: head},
		"short head":            {MinSequence: 1, ExpectHead: "abc"},
		"non-hex head":          {MinSequence: 1, ExpectHead: strings.Repeat("g", 64)},
	} {
		if _, err := st.AuditEvidenceLedger(ctx, options); err == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
	normalized, err := NormalizeLedgerHead(fmt.Sprintf("  %s \n", strings.ToUpper(head)))
	if err != nil || normalized != head {
		t.Fatalf("normalized head=%q err=%v", normalized, err)
	}
}

// checkpointAt runs the scheduler at now with the production interval and
// reports whether it enqueued a checkpoint.
func checkpointAt(t *testing.T, st *Store, now time.Time) bool {
	t.Helper()
	sent, err := st.EnqueueLedgerCheckpointIfDue(context.Background(), now, 6*time.Hour, checkpointMessage)
	if err != nil {
		t.Fatalf("checkpoint at %s: %v", now, err)
	}
	return sent
}

// finishCheckpoint gives the newest checkpoint notification the outcome the
// delivery worker would record.
func finishCheckpoint(t *testing.T, st *Store, status string, at time.Time) {
	t.Helper()
	delivered := any(nil)
	if status == "delivered" {
		delivered = formatTimestamp(at)
	}
	result, err := st.db.Exec("UPDATE outbox SET status=?,delivered_at=? WHERE id=(SELECT MAX(id) FROM outbox WHERE batch_id IS NULL)", status, delivered)
	if err != nil {
		t.Fatal(err)
	}
	if changed, _ := result.RowsAffected(); changed != 1 {
		t.Fatalf("checkpoint notifications updated=%d, want 1", changed)
	}
}

// removeCheckpointRows deletes the finished checkpoint notifications, as
// retention does.
func removeCheckpointRows(t *testing.T, st *Store) {
	t.Helper()
	if _, err := st.db.Exec("DELETE FROM outbox WHERE batch_id IS NULL"); err != nil {
		t.Fatal(err)
	}
}

func checkpointStatus(t *testing.T, st *Store) EvidenceCheckpointStatus {
	t.Helper()
	status, err := st.EvidenceCheckpointStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return status
}

// TestLedgerCheckpointSentAgainOnlyAfterDeadLetter checks on an idle ledger
// that a dead-lettered checkpoint is queued again at the next interval, at most
// once per interval, while a checkpoint that was delivered, is still queued, or
// whose outcome is no longer known is never repeated.
func TestLedgerCheckpointSentAgainOnlyAfterDeadLetter(t *testing.T) {
	start := time.Date(2026, 10, 23, 0, 0, 0, 0, time.UTC)
	const interval = 6 * time.Hour
	for _, test := range []struct {
		name   string
		finish func(*testing.T, *Store)
		want   EvidenceCheckpointState
		again  bool
	}{
		{"dead", func(t *testing.T, st *Store) { finishCheckpoint(t, st, "dead", start) }, EvidenceCheckpointFailed, true},
		{"delivered", func(t *testing.T, st *Store) { finishCheckpoint(t, st, "delivered", start) }, EvidenceCheckpointDelivered, false},
		{"pending", func(*testing.T, *Store) {}, EvidenceCheckpointPending, false},
		{"processing", func(t *testing.T, st *Store) { finishCheckpoint(t, st, "processing", start) }, EvidenceCheckpointPending, false},
		{"removed by retention", removeCheckpointRows, EvidenceCheckpointUnknown, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			st, _, destinationID := checkpointFixture(t)
			first := enqueueCheckpoint(t, st, start, interval)
			test.finish(t, st)
			if got := checkpointStatus(t, st).LastDelivery; got != test.want {
				t.Fatalf("delivery=%q, want %q", got, test.want)
			}
			if checkpointAt(t, st, start.Add(interval-time.Second)) {
				t.Fatal("checkpoint sent again before the interval passed")
			}
			if !test.again {
				for _, offset := range []time.Duration{interval, 30 * 24 * time.Hour} {
					if checkpointAt(t, st, start.Add(offset)) {
						t.Fatalf("checkpoint sent again %s later", offset)
					}
				}
				return
			}
			again := enqueueCheckpoint(t, st, start.Add(interval), interval)
			if again.Sequence != first.Sequence || again.Head != first.Head || !again.RecordedAt.After(first.RecordedAt) {
				t.Fatalf("second checkpoint %+v does not restate %+v", again, first)
			}
			// A destination that keeps failing gets one checkpoint per interval.
			finishCheckpoint(t, st, "dead", start)
			if checkpointAt(t, st, start.Add(interval+15*time.Minute)) {
				t.Fatal("failing checkpoint sent twice in one interval")
			}
			if !checkpointAt(t, st, start.Add(2*interval)) {
				t.Fatal("failing checkpoint not sent at the next interval")
			}
			finishCheckpoint(t, st, "delivered", start.Add(2*interval))
			if checkpointAt(t, st, start.Add(10*interval)) {
				t.Fatal("checkpoint sent again after it was delivered")
			}
			if got := checkpointRows(t, st, destinationID); got != 3 {
				t.Fatalf("checkpoint notifications=%d, want 3", got)
			}
		})
	}
}

// TestLedgerCheckpointFollowsChangedDestination checks that a newly chosen
// destination receives the current head although the ledger is idle and the
// previous destination already has it, but not before the interval has passed.
func TestLedgerCheckpointFollowsChangedDestination(t *testing.T) {
	st, ctx, firstID := checkpointFixture(t)
	start := time.Date(2026, 10, 23, 0, 0, 0, 0, time.UTC)
	const interval = 6 * time.Hour
	first := enqueueCheckpoint(t, st, start, interval)
	finishCheckpoint(t, st, "delivered", start)
	secondID, err := st.SaveDestination(ctx, NotificationDestination{Name: "Second", ServiceURL: "mattermost://TailState@example.invalid/second", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetEvidenceCheckpointDestination(ctx, secondID); err != nil {
		t.Fatal(err)
	}
	if checkpointAt(t, st, start.Add(interval-time.Second)) {
		t.Fatal("changed destination received a checkpoint before the interval passed")
	}
	again := enqueueCheckpoint(t, st, start.Add(interval), interval)
	if again.Sequence != first.Sequence || checkpointRows(t, st, secondID) != 1 || checkpointRows(t, st, firstID) != 1 {
		t.Fatalf("checkpoint sequence=%d rows first=%d second=%d", again.Sequence, checkpointRows(t, st, firstID), checkpointRows(t, st, secondID))
	}
	finishCheckpoint(t, st, "delivered", start.Add(interval))
	if checkpointAt(t, st, start.Add(3*interval)) {
		t.Fatal("changed destination received the same sequence twice")
	}
}

// TestLedgerCheckpointStateIsSharedWithEarlierReleases covers an upgrade from
// v0.20 and an image rollback to it. A state without the notification fields
// has an unknown outcome and never causes a resend, not even when that
// notification is dead or the destination changes; the first new ledger entry
// is sent as before. The state written now still has every field v0.20 reads.
func TestLedgerCheckpointStateIsSharedWithEarlierReleases(t *testing.T) {
	st, ctx, _ := checkpointFixture(t)
	start := time.Date(2026, 10, 23, 0, 0, 0, 0, time.UTC)
	first := enqueueCheckpoint(t, st, start, 6*time.Hour)
	finishCheckpoint(t, st, "dead", start)
	earlier := fmt.Sprintf(`{"sequence":%d,"head":%q,"sent_at":%q}`, first.Sequence, first.Head, formatTimestamp(start))
	if _, err := st.db.Exec("UPDATE meta SET value=? WHERE key=?", earlier, evidenceCheckpointStateMeta); err != nil {
		t.Fatal(err)
	}
	otherID, err := st.SaveDestination(ctx, NotificationDestination{Name: "Other", ServiceURL: "mattermost://TailState@example.invalid/other", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []func() error{
		func() error { return nil },
		func() error { return st.SetEvidenceCheckpointDestination(ctx, otherID) },
	} {
		if err := change(); err != nil {
			t.Fatal(err)
		}
		if checkpointAt(t, st, start.Add(72*time.Hour)) {
			t.Fatal("state of an earlier release caused a resend")
		}
	}
	status := checkpointStatus(t, st)
	if status.LastSequence != first.Sequence || status.LastHead != first.Head || !status.LastSentAt.Equal(start) || status.LastDelivery != EvidenceCheckpointUnknown {
		t.Fatalf("status of an earlier release's state=%+v", status)
	}
	advanceLedger(t, st, "after-upgrade")
	next := enqueueCheckpoint(t, st, start.Add(96*time.Hour), 6*time.Hour)
	var raw string
	if err := st.db.QueryRow("SELECT value FROM meta WHERE key=?", evidenceCheckpointStateMeta).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var rolledBack struct {
		Sequence int64  `json:"sequence"`
		Head     string `json:"head"`
		SentAt   string `json:"sent_at"`
	}
	if err := json.Unmarshal([]byte(raw), &rolledBack); err != nil || rolledBack.Sequence != next.Sequence || rolledBack.Head != next.Head || rolledBack.SentAt != formatTimestamp(start.Add(96*time.Hour)) {
		t.Fatalf("state for an earlier release=%+v raw=%s err=%v", rolledBack, raw, err)
	}
}

// checkpointHealth reads the reported state and fails on an error.
func checkpointHealth(t *testing.T, st *Store) EvidenceCheckpointHealth {
	t.Helper()
	health, err := st.EvidenceCheckpointHealth(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return health
}

func setCheckpointMeta(t *testing.T, st *Store, key, value string) {
	t.Helper()
	if _, err := st.db.Exec("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", key, value); err != nil {
		t.Fatal(err)
	}
}

// TestEvidenceCheckpointHealthReportsEveryState drives a real ledger into each
// state an operator can meet, so that a quiet ledger, checkpoints that are off,
// and checkpoints that stopped are told apart.
func TestEvidenceCheckpointHealthReportsEveryState(t *testing.T) {
	start := time.Date(2026, 10, 23, 0, 0, 0, 0, time.UTC)
	send := func(status string) func(*testing.T, *Store, int64) {
		return func(t *testing.T, st *Store, _ int64) {
			enqueueCheckpoint(t, st, start, time.Hour)
			if status != "" {
				finishCheckpoint(t, st, status, start.Add(time.Minute))
			}
		}
	}
	covered := map[EvidenceCheckpointState]bool{}
	for _, test := range []struct {
		name  string
		setup func(*testing.T, *Store, int64)
		want  EvidenceCheckpointState
	}{
		{"turned off", func(t *testing.T, st *Store, id int64) {
			send("delivered")(t, st, id)
			if err := st.ClearEvidenceCheckpointDestination(context.Background()); err != nil {
				t.Fatal(err)
			}
		}, EvidenceCheckpointOff},
		{"chosen, nothing sent", func(*testing.T, *Store, int64) {}, EvidenceCheckpointNoneSent},
		{"queued", send(""), EvidenceCheckpointPending},
		{"in flight", send("processing"), EvidenceCheckpointPending},
		{"delivered", send("delivered"), EvidenceCheckpointDelivered},
		{"dead-lettered", send("dead"), EvidenceCheckpointFailed},
		{"destination disabled", func(t *testing.T, st *Store, id int64) {
			send("delivered")(t, st, id)
			if err := st.SetDestinationEnabled(context.Background(), id, false); err != nil {
				t.Fatal(err)
			}
		}, EvidenceCheckpointDestinationUnavailable},
		{"destination removed", func(t *testing.T, st *Store, id int64) {
			send("delivered")(t, st, id)
			if err := st.DeleteDestination(context.Background(), id); err != nil {
				t.Fatal(err)
			}
		}, EvidenceCheckpointDestinationUnavailable},
		{"unreadable destination", func(t *testing.T, st *Store, _ int64) {
			setCheckpointMeta(t, st, evidenceCheckpointDestinationMeta, "none")
		}, EvidenceCheckpointDestinationUnavailable},
		{"anchored entry removed", func(t *testing.T, st *Store, id int64) {
			send("delivered")(t, st, id)
			sequence, _ := latestLedgerEntry(t, st)
			truncateLedgerTail(t, st, sequence)
		}, EvidenceCheckpointIntegrityError},
		{"anchored entry changed", func(t *testing.T, st *Store, id int64) {
			send("delivered")(t, st, id)
			if _, err := st.db.Exec("UPDATE evidence_ledger SET entry_hash='changed' WHERE sequence=(SELECT MAX(sequence) FROM evidence_ledger)"); err != nil {
				t.Fatal(err)
			}
		}, EvidenceCheckpointIntegrityError},
		{"unreadable record", func(t *testing.T, st *Store, _ int64) {
			setCheckpointMeta(t, st, evidenceCheckpointStateMeta, "{")
		}, EvidenceCheckpointIntegrityError},
		{"notification no longer stored", func(t *testing.T, st *Store, id int64) {
			send("dead")(t, st, id)
			removeCheckpointRows(t, st)
		}, EvidenceCheckpointUnknown},
		{"another destination chosen", func(t *testing.T, st *Store, id int64) {
			send("delivered")(t, st, id)
			other, err := st.SaveDestination(context.Background(), NotificationDestination{Name: "Other", ServiceURL: "mattermost://TailState@example.invalid/other", Enabled: true})
			if err != nil {
				t.Fatal(err)
			}
			if err := st.SetEvidenceCheckpointDestination(context.Background(), other); err != nil {
				t.Fatal(err)
			}
		}, EvidenceCheckpointNoneSent},
	} {
		t.Run(test.name, func(t *testing.T) {
			st, _, destinationID := checkpointFixture(t)
			test.setup(t, st, destinationID)
			if got := checkpointHealth(t, st).State; got != test.want {
				t.Fatalf("state=%q, want %q", got, test.want)
			}
		})
		covered[test.want] = true
	}
	for _, state := range EvidenceCheckpointStates {
		if !covered[state] {
			t.Errorf("state %q has no case", state)
		}
	}
	if len(covered) != len(EvidenceCheckpointStates) {
		t.Errorf("states covered=%d listed=%d", len(covered), len(EvidenceCheckpointStates))
	}
}

// TestLastDeliveredCheckpointOutlivesItsNotification checks that the newest
// delivered checkpoint stays known after retention has removed its
// notification, and that a newer checkpoint replaces it only once delivered.
func TestLastDeliveredCheckpointOutlivesItsNotification(t *testing.T) {
	st, _, _ := checkpointFixture(t)
	start := time.Date(2026, 10, 23, 0, 0, 0, 0, time.UTC)
	const interval = 6 * time.Hour
	if health := checkpointHealth(t, st); health.DeliveredSequence != 0 || !health.DeliveredAt.IsZero() {
		t.Fatalf("health before the first checkpoint=%+v", health)
	}
	first := enqueueCheckpoint(t, st, start, interval)
	if health := checkpointHealth(t, st); health.DeliveredSequence != 0 {
		t.Fatalf("queued checkpoint counted as delivered: %+v", health)
	}
	deliveredAt := start.Add(time.Minute)
	finishCheckpoint(t, st, "delivered", deliveredAt)
	want := func(when string, state EvidenceCheckpointState) {
		t.Helper()
		if health := checkpointHealth(t, st); health.State != state || health.DeliveredSequence != first.Sequence || !health.DeliveredAt.Equal(deliveredAt) {
			t.Fatalf("health %s=%+v, want %s with sequence %d delivered %s", when, health, state, first.Sequence, deliveredAt)
		}
	}
	want("before the next check", EvidenceCheckpointDelivered)
	if checkpointAt(t, st, start.Add(15*time.Minute)) {
		t.Fatal("delivered checkpoint sent again")
	}
	removeCheckpointRows(t, st)
	want("after retention", EvidenceCheckpointDelivered)
	advanceLedger(t, st, "after-retention")
	second := enqueueCheckpoint(t, st, start.Add(interval), interval)
	want("with a newer checkpoint queued", EvidenceCheckpointPending)
	finishCheckpoint(t, st, "dead", start)
	want("with a newer checkpoint dead", EvidenceCheckpointFailed)
	finishCheckpoint(t, st, "delivered", start.Add(interval))
	if health := checkpointHealth(t, st); health.DeliveredSequence != second.Sequence || !health.DeliveredAt.Equal(start.Add(interval)) {
		t.Fatalf("health after the second delivery=%+v, want sequence %d", health, second.Sequence)
	}
}

// TestLateDeliveryIsRecordedWhileDestinationIsUnavailable checks that a
// checkpoint which arrived only after the next one became due is still recorded
// as delivered when its destination is disabled before the next check. No later
// checkpoint is sent then, so nothing else would record it before retention
// removes the notification.
func TestLateDeliveryIsRecordedWhileDestinationIsUnavailable(t *testing.T) {
	st, ctx, destinationID := checkpointFixture(t)
	start := time.Date(2026, 10, 23, 0, 0, 0, 0, time.UTC)
	const interval = 6 * time.Hour
	first := enqueueCheckpoint(t, st, start, interval)
	advanceLedger(t, st, "advanced")
	deliveredAt := start.Add(interval)
	finishCheckpoint(t, st, "delivered", deliveredAt)
	if err := st.SetDestinationEnabled(ctx, destinationID, false); err != nil {
		t.Fatal(err)
	}
	if sent, err := st.EnqueueLedgerCheckpointIfDue(ctx, deliveredAt.Add(time.Minute), interval, checkpointMessage); sent || !errors.Is(err, ErrEvidenceCheckpointDestinationUnavailable) {
		t.Fatalf("disabled destination sent=%t err=%v", sent, err)
	}
	removeCheckpointRows(t, st)
	if health := checkpointHealth(t, st); health.State != EvidenceCheckpointDestinationUnavailable || health.DeliveredSequence != first.Sequence || !health.DeliveredAt.Equal(deliveredAt) {
		t.Fatalf("health after retention=%+v, want sequence %d delivered %s", health, first.Sequence, deliveredAt)
	}
}

// TestLedgerCheckpointRepeatConfirmsAnIdleLedger checks the optional repeat: an
// idle ledger sends the last checkpoint again with a new recorded time and a
// valid signature once per repeat interval, and not at all while the repeat is
// off, which is the default.
func TestLedgerCheckpointRepeatConfirmsAnIdleLedger(t *testing.T) {
	st, ctx, destinationID := checkpointFixture(t)
	public, err := st.EvidenceSigningPublicKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	const interval, day = 6 * time.Hour, 24 * time.Hour
	first := enqueueCheckpoint(t, st, start, interval)
	finishCheckpoint(t, st, "delivered", start)
	if checkpointAt(t, st, start.Add(30*day)) {
		t.Fatal("checkpoint repeated while the repeat is off")
	}
	if err := st.SetEvidenceCheckpointRepeat(ctx, 7); err != nil {
		t.Fatal(err)
	}
	if got := checkpointStatus(t, st).RepeatDays; got != 7 {
		t.Fatalf("repeat days=%d, want 7", got)
	}
	if checkpointAt(t, st, start.Add(7*day-time.Second)) {
		t.Fatal("checkpoint repeated before the repeat interval passed")
	}
	repeated := enqueueCheckpoint(t, st, start.Add(7*day), interval)
	if repeated.Sequence != first.Sequence || repeated.Head != first.Head || !repeated.RecordedAt.Equal(start.Add(7*day)) || repeated.Signature == first.Signature {
		t.Fatalf("repeated checkpoint=%+v, first=%+v", repeated, first)
	}
	if err := VerifyLedgerCheckpoint(repeated, public); err != nil {
		t.Fatalf("repeated checkpoint does not verify: %v", err)
	}
	// Still queued: a repeat would only add a second copy.
	if checkpointAt(t, st, start.Add(14*day)) {
		t.Fatal("checkpoint repeated while the last one is still queued")
	}
	finishCheckpoint(t, st, "delivered", start.Add(7*day))
	if checkpointAt(t, st, start.Add(14*day-time.Second)) {
		t.Fatal("checkpoint repeated twice in one repeat interval")
	}
	// A new ledger entry is sent at the normal interval, not at the repeat's.
	advanceLedger(t, st, "moved")
	moved := enqueueCheckpoint(t, st, start.Add(7*day+interval), interval)
	if moved.Sequence <= first.Sequence {
		t.Fatalf("checkpoint after a new entry has sequence %d, want more than %d", moved.Sequence, first.Sequence)
	}
	finishCheckpoint(t, st, "delivered", start.Add(7*day+interval))
	if err := st.SetEvidenceCheckpointRepeat(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if checkpointAt(t, st, start.Add(60*day)) {
		t.Fatal("checkpoint repeated after the repeat was turned off")
	}
	if got := checkpointRows(t, st, destinationID); got != 3 {
		t.Fatalf("checkpoint notifications=%d, want 3", got)
	}
	for _, days := range []int{-1, MaxEvidenceCheckpointRepeatDays + 1} {
		if err := st.SetEvidenceCheckpointRepeat(ctx, days); err == nil {
			t.Fatalf("repeat of %d days was accepted", days)
		}
	}
}

// TestCheckpointDestinationChangesAreAuditedWithTheChange checks that choosing
// a destination and turning checkpoints off each leave one audit record that
// names the command line, that repeating the same choice leaves none, and that
// a change is not saved when its record cannot be written.
func TestCheckpointDestinationChangesAreAuditedWithTheChange(t *testing.T) {
	st, ctx, destinationID := checkpointFixture(t)
	target := fmt.Sprintf("destination:%d", destinationID)
	records := func() []AdminAuditEntry {
		t.Helper()
		entries, err := st.RecentAdminAudit(ctx, 10)
		if err != nil {
			t.Fatal(err)
		}
		return entries
	}
	check := func(count int, event string) {
		t.Helper()
		entries := records()
		if len(entries) != count || entries[0].Event != event || entries[0].Target != target || entries[0].SessionRef != AuditActorCommandLine || entries[0].Outcome != AuditSuccess || entries[0].ClientIP != "" {
			t.Fatalf("audit records=%+v, want %d with the newest %s for %s", entries, count, event, target)
		}
	}
	check(1, AuditCheckpointDestinationChosen)
	if err := st.SetEvidenceCheckpointDestination(ctx, destinationID); err != nil {
		t.Fatal(err)
	}
	if err := st.SetEvidenceCheckpointRepeat(ctx, 7); err != nil {
		t.Fatal(err)
	}
	check(1, AuditCheckpointDestinationChosen)

	if _, err := st.db.Exec("CREATE TRIGGER refuse_audit BEFORE INSERT ON admin_audit BEGIN SELECT RAISE(ABORT, 'refused'); END"); err != nil {
		t.Fatal(err)
	}
	if err := st.ClearEvidenceCheckpointDestination(ctx); err == nil {
		t.Fatal("checkpoints were turned off without an audit record")
	}
	if got := checkpointHealth(t, st).DestinationID; got != destinationID {
		t.Fatalf("destination after a refused change=%d, want %d", got, destinationID)
	}
	if _, err := st.db.Exec("DROP TRIGGER refuse_audit"); err != nil {
		t.Fatal(err)
	}

	for range 2 {
		if err := st.ClearEvidenceCheckpointDestination(ctx); err != nil {
			t.Fatal(err)
		}
	}
	check(2, AuditCheckpointsTurnedOff)
}
