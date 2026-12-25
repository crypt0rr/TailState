package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/crypt0rr/tailstate/internal/textutil"
)

// Status reads through the read-only pool so /readyz, /metrics, and the
// status page stay responsive while a write transaction is open.
func (s *Store) Status(ctx context.Context) (Status, error) {
	db := s.readDB()
	out := Status{ResourceCounts: map[string]int{}}
	var baseline, configured string
	err := db.QueryRowContext(ctx, "SELECT COALESCE(baseline_at,''),configured_at FROM settings WHERE id=1").Scan(&baseline, &configured)
	if err == nil {
		out.Configured = true
		if baseline != "" {
			t, parseErr := time.Parse(time.RFC3339Nano, baseline)
			if parseErr != nil {
				return out, fmt.Errorf("parse status baseline timestamp: %w", parseErr)
			}
			out.BaselineAt = &t
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return out, err
	}
	if out.Configured {
		generation, err := currentGeneration(ctx, db)
		if err != nil {
			return out, fmt.Errorf("load settings generation for status: %w", err)
		}
		source, err := readAttributionSource(ctx, db)
		if err != nil {
			return out, fmt.Errorf("load attribution source state: %w", err)
		}
		if source.Generation == generation {
			out.Attribution = source
		}
		rows, err := db.QueryContext(ctx, "SELECT collector,COUNT(*) FROM snapshots WHERE generation=? GROUP BY collector", generation)
		if err != nil {
			return out, err
		}
		for rows.Next() {
			var k string
			var n int
			if err := rows.Scan(&k, &n); err != nil {
				rows.Close()
				return out, err
			}
			out.ResourceCounts[k] = n
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return out, err
		}
		if err := rows.Close(); err != nil {
			return out, err
		}
		rows, err = db.QueryContext(ctx, "SELECT collector,supported,baseline,COALESCE(last_success,''),last_error,failure_count,COALESCE(next_poll,''),poll_duration_ms,partial,partial_error_count FROM collector_state WHERE generation=? ORDER BY collector", generation)
		if err != nil {
			return out, err
		}
		for rows.Next() {
			var c CollectorState
			var last, next string
			var supported, baseline, partial int
			if err := rows.Scan(&c.Name, &supported, &baseline, &last, &c.LastError, &c.FailureCount, &next, &c.PollDurationMS, &partial, &c.PartialErrorCount); err != nil {
				rows.Close()
				return out, err
			}
			c.Supported = supported == 1
			c.Baseline = baseline == 1
			c.Partial = partial == 1
			if last != "" {
				t, parseErr := time.Parse(time.RFC3339Nano, last)
				if parseErr != nil {
					rows.Close()
					return out, fmt.Errorf("parse collector success timestamp: %w", parseErr)
				}
				c.LastSuccess = &t
			}
			if next != "" {
				t, parseErr := time.Parse(time.RFC3339Nano, next)
				if parseErr != nil {
					rows.Close()
					return out, fmt.Errorf("parse collector next poll timestamp: %w", parseErr)
				}
				c.NextPoll = &t
			}
			out.Collectors = append(out.Collectors, c)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return out, err
		}
		if err := rows.Close(); err != nil {
			return out, err
		}
		pending := make([]string, 0)
		hasBaseline := false
		for _, collector := range out.Collectors {
			if collector.Supported && collector.Baseline {
				hasBaseline = true
				continue
			}
			if collector.Supported && !collector.Baseline {
				pending = append(pending, collector.Name)
			}
		}
		out.BaselineReady = hasBaseline
		configuredAt, parseErr := time.Parse(time.RFC3339Nano, configured)
		if parseErr != nil {
			return out, fmt.Errorf("parse settings configured timestamp: %w", parseErr)
		}
		graceUntil := configuredAt.Add(baselineGracePeriod)
		out.BaselineGraceUntil = &graceUntil
		if !time.Now().UTC().Before(graceUntil) && (!hasBaseline || len(pending) > 0) {
			out.BaselineReady = true
			out.BaselineDegraded = true
			if len(pending) == 0 {
				out.BaselineReason = "baseline grace period expired; no collector has completed a baseline"
			} else {
				out.BaselineReason = "baseline grace period expired; waiting for: " + strings.Join(pending, ", ")
			}
		}
	}
	if out.BaselineAt != nil {
		out.BaselineReady = true
		out.BaselineGraceUntil = nil
		out.BaselineDegraded, out.BaselineReason = postBaselineDegradation(out.Collectors)
	}
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM outbox WHERE status='pending'").Scan(&out.Pending); err != nil {
		return out, err
	}
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM outbox WHERE status='processing'").Scan(&out.Processing); err != nil {
		return out, err
	}
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM outbox WHERE status='dead'").Scan(&out.Dead); err != nil {
		return out, err
	}
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM notification_destinations WHERE deleted_at IS NULL").Scan(&out.Destinations); err != nil {
		return out, err
	}
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM notification_destinations WHERE deleted_at IS NULL AND enabled=1").Scan(&out.EnabledDestinations); err != nil {
		return out, err
	}
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM webhook_triggers WHERE status='pending'").Scan(&out.WebhookPending); err != nil {
		return out, err
	}
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM webhook_triggers WHERE status='processing'").Scan(&out.WebhookProcessing); err != nil {
		return out, err
	}
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM webhook_triggers WHERE status='dead'").Scan(&out.WebhookDead); err != nil {
		return out, err
	}
	if out.WebhookOldestPending, err = oldestPendingWebhookTrigger(ctx, db); err != nil {
		return out, err
	}
	if out.OutboxOldestPending, err = oldestPendingOutbox(ctx, db); err != nil {
		return out, err
	}
	return out, nil
}

// oldestPendingWebhookTriggerSQL selects when the oldest unreconciled webhook
// trigger was received. A trigger is 'processing' while an attempt runs, so
// that status counts too: otherwise the age of a stuck trigger would drop to
// zero during every retry. The status seeks on webhook_triggers_due read only
// waiting and in-flight rows, so the cost follows the backlog rather than the
// table.
func oldestPendingWebhookTriggerSQL() string {
	return "SELECT MIN(received_at) FROM webhook_triggers WHERE status IN ('pending','processing')"
}

// oldestPendingWebhookTrigger returns when the oldest waiting or in-flight
// webhook trigger was received, or the zero time when there is none.
func oldestPendingWebhookTrigger(ctx context.Context, db *sql.DB) (time.Time, error) {
	var received sql.NullString
	if err := db.QueryRowContext(ctx, oldestPendingWebhookTriggerSQL()).Scan(&received); err != nil {
		return time.Time{}, err
	}
	if !received.Valid {
		return time.Time{}, nil
	}
	return parseWebhookTimestamp(received.String, "received_at")
}

// oldestPendingOutboxSQL selects each active destination's oldest undelivered
// notification. Delivery claims a destination's rows in ID order and holds
// younger rows behind an older live one, so the lowest live ID is the head of
// that destination's queue. The head is 'processing' while a send runs, so that
// status counts too: otherwise the age of a stuck queue would drop during every
// retry. MIN(id) over outbox_destination_status is one index seek per
// destination and status, so the cost does not grow with the outbox. Disabling
// a destination dead-letters its live rows, so a disabled destination reads
// zero.
func oldestPendingOutboxSQL() string {
	return `SELECT d.id,o.created_at
		FROM notification_destinations d
		LEFT JOIN outbox o ON o.id=(SELECT MIN(p.id) FROM outbox p WHERE p.destination_id=d.id AND p.status IN ('pending','processing'))
		WHERE d.deleted_at IS NULL ORDER BY d.id`
}

// oldestPendingOutbox returns one entry per active destination; a destination
// with nothing waiting or in flight has the zero Enqueued time.
func oldestPendingOutbox(ctx context.Context, db *sql.DB) ([]DestinationOldestPending, error) {
	rows, err := db.QueryContext(ctx, oldestPendingOutboxSQL())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DestinationOldestPending
	for rows.Next() {
		var item DestinationOldestPending
		var created sql.NullString
		if err := rows.Scan(&item.DestinationID, &created); err != nil {
			return nil, err
		}
		if created.Valid {
			enqueued, parseErr := time.Parse(time.RFC3339Nano, created.String)
			if parseErr != nil {
				return nil, fmt.Errorf("parse outbox created_at timestamp: %w", parseErr)
			}
			item.Enqueued = enqueued
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// postBaselineDegradation keeps a historical baseline usable while making
// current collector health visible. A baseline timestamp is a statement about
// the first complete observation; it must not hide a later supported collector
// failure, partial response, or newly added collector waiting for its first
// observation. Confirmed unsupported collectors are intentionally excluded:
// those are plan-capability states, not transient monitoring failures.
func postBaselineDegradation(collectors []CollectorState) (bool, string) {
	degraded := make([]string, 0)
	for _, collector := range collectors {
		if !collector.Supported || (collector.Baseline && !collector.Partial && collector.FailureCount == 0) {
			continue
		}
		if strings.TrimSpace(collector.Name) == "" {
			degraded = append(degraded, "unknown")
			continue
		}
		degraded = append(degraded, collector.Name)
	}
	if len(degraded) == 0 {
		return false, ""
	}
	reason := "collector health degraded: " + strings.Join(degraded, ", ")
	return true, textutil.Truncate(reason, 200)
}

func (s *Store) currentGeneration(ctx context.Context) (int64, error) {
	return currentGeneration(ctx, s.db)
}

func currentGeneration(ctx context.Context, db *sql.DB) (int64, error) {
	var generation int64
	if err := db.QueryRowContext(ctx, "SELECT generation FROM settings WHERE id=1").Scan(&generation); err != nil {
		return 0, err
	}
	return generation, nil
}

// SettingsGeneration reads only the non-secret generation marker. The
// monitor uses it for its idle loop so ordinary timer wakeups do not decrypt
// OAuth and webhook credentials repeatedly.
func (s *Store) SettingsGeneration(ctx context.Context) (int64, error) {
	return s.currentGeneration(ctx)
}

// SettingsRevision reads only the non-secret settings change marker. Unlike
// Generation, this value changes for credential and polling updates that must
// not discard the inventory baseline. The monitor uses it to refresh its
// cached client without decrypting settings on every idle scheduler wake.
func (s *Store) SettingsRevision(ctx context.Context) (string, error) {
	var revision string
	if err := s.db.QueryRowContext(ctx, "SELECT configured_at FROM settings WHERE id=1").Scan(&revision); err != nil {
		return "", err
	}
	return revision, nil
}

// SetNextPollErr schedules collectors without mutating the caller's slice and
// returns persistence failures to the monitor so they can be surfaced.
func (s *Store) SetNextPollErr(ctx context.Context, generation int64, collectors []string, next time.Time) error {
	ordered := sortedUnique(collectors)
	if len(ordered) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var activeGeneration int64
	if err := tx.QueryRowContext(ctx, "SELECT generation FROM settings WHERE id=1").Scan(&activeGeneration); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	if activeGeneration != generation {
		return nil
	}
	value := formatTimestamp(next)
	args := make([]any, 0, len(ordered)*3)
	placeholders := make([]string, 0, len(ordered))
	for _, collector := range ordered {
		placeholders = append(placeholders, "(?,?,?)")
		args = append(args, generation, collector, value)
	}
	query := `INSERT INTO collector_state(generation,collector,next_poll) VALUES ` + strings.Join(placeholders, ",") + `
		ON CONFLICT(generation,collector) DO UPDATE SET next_poll=excluded.next_poll`
	if _, err := tx.ExecContext(ctx, query, args...); err != nil {
		return err
	}
	return tx.Commit()
}

// EarliestCollectorDue returns the soonest persisted poll deadline for the
// supplied collectors. A zero time with found=true means at least one
// collector is due immediately (its next_poll column is empty). The monitor
// uses this to wake for short confirmation/retry windows even when the normal
// inventory interval is much longer.
func (s *Store) EarliestCollectorDue(ctx context.Context, generation int64, collectors []string) (deadline time.Time, found bool, err error) {
	ordered := sortedUnique(collectors)
	if len(ordered) == 0 {
		return time.Time{}, false, nil
	}
	placeholders := make([]string, 0, len(ordered))
	args := make([]any, 0, len(ordered)+1)
	args = append(args, generation)
	for _, collector := range ordered {
		placeholders = append(placeholders, "?")
		args = append(args, collector)
	}
	rows, err := s.db.QueryContext(ctx, "SELECT COALESCE(next_poll,'') FROM collector_state WHERE generation=? AND collector IN ("+strings.Join(placeholders, ",")+")", args...)
	if err != nil {
		return time.Time{}, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return time.Time{}, false, err
		}
		if raw == "" {
			return time.Time{}, true, nil
		}
		value, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return time.Time{}, false, fmt.Errorf("parse collector next poll timestamp: %w", err)
		}
		if !found || value.Before(deadline) {
			deadline = value
			found = true
		}
	}
	if err := rows.Err(); err != nil {
		return time.Time{}, false, err
	}
	if err := rows.Close(); err != nil {
		return time.Time{}, false, err
	}
	return deadline, found, nil
}

// CollectorFailureCounts returns the consecutive failure count persisted for
// each supplied collector. Collectors without state are omitted. The monitor
// uses these counts to back off retries of collectors that keep failing or
// returning partial results.
func (s *Store) CollectorFailureCounts(ctx context.Context, generation int64, collectors []string) (map[string]int, error) {
	ordered := sortedUnique(collectors)
	counts := make(map[string]int, len(ordered))
	if len(ordered) == 0 {
		return counts, nil
	}
	placeholders := make([]string, 0, len(ordered))
	args := make([]any, 0, len(ordered)+1)
	args = append(args, generation)
	for _, collector := range ordered {
		placeholders = append(placeholders, "?")
		args = append(args, collector)
	}
	rows, err := s.db.QueryContext(ctx, "SELECT collector,failure_count FROM collector_state WHERE generation=? AND collector IN ("+strings.Join(placeholders, ",")+")", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var collector string
		var failures int
		if err := rows.Scan(&collector, &failures); err != nil {
			return nil, err
		}
		counts[collector] = failures
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return counts, nil
}

// CollectorDueWithError reports whether a collector is due and preserves
// database errors for callers that need to surface a degraded scheduler.
func (s *Store) CollectorDueWithError(ctx context.Context, generation int64, collector string) (bool, error) {
	var next string
	err := s.db.QueryRowContext(ctx, "SELECT COALESCE(next_poll,'') FROM collector_state WHERE generation=? AND collector=?", generation, collector).Scan(&next)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return true, err
	}
	if next == "" {
		return true, nil
	}
	when, err := time.Parse(time.RFC3339Nano, next)
	if err != nil {
		return true, err
	}
	return !when.After(time.Now()), nil
}

// RecordCollectorPoll stores bounded operational telemetry for the latest
// attempt. It is deliberately separate from ApplyBatch so failed upstream
// requests still expose their duration without changing snapshot state.
func (s *Store) RecordCollectorPoll(ctx context.Context, generation int64, collector string, duration time.Duration, partial bool) error {
	if duration < 0 {
		duration = 0
	}
	_, err := s.db.ExecContext(ctx, "UPDATE collector_state SET poll_duration_ms=?,partial=? WHERE generation=? AND collector=?", duration.Milliseconds(), boolInt(partial), generation, collector)
	return err
}

const (
	// Cleanup batches are deliberately small because SQLite has one writer in
	// the service. Each statement below runs in its own transaction, so a
	// large backlog cannot hold the writer for longer than one bounded batch.
	defaultCleanupBatchSize         = 128
	defaultCleanupTransactionBudget = 250 * time.Millisecond
	// The pass budget is also the budget of an escalated retry, a single
	// transaction. Other writers wait for that transaction, so it must stay
	// clearly below the 5-second busy_timeout and health bookkeeping timeout.
	defaultCleanupPassBudget = 2 * time.Second
)

// CleanupOptions controls one resumable retention pass. Zero values select
// the production budgets; callers may use smaller values in tests or during
// an operator-driven maintenance pass. A pass starts a transaction only while
// a full TransactionBudget remains, so PassBudget should exceed
// TransactionBudget.
type CleanupOptions struct {
	Retention         time.Duration
	BatchSize         int
	TransactionBudget time.Duration
	PassBudget        time.Duration
}

// CleanupStats describes the work completed by one retention pass. Counts
// are rows changed by the pass, not estimates of the remaining backlog.
type CleanupStats struct {
	SessionsDeleted           int64
	AuthTokensDeleted         int64
	MetaDeleted               int64
	OutboxDeadLettered        int64
	WebhookDeadLettered       int64
	EventsDeleted             int64
	EventBatchesDeleted       int64
	EventBatchTriggersDeleted int64
	WebhookTriggersDeleted    int64
	DeliveredOutboxDeleted    int64
	DeadOutboxDeleted         int64
	AdminAuditDeleted         int64
	APITokensDeleted          int64
	Transactions              int
	Duration                  time.Duration
	Remaining                 bool
	FailedPhase               string
	// Overruns lists, in order, each transaction that ran past its budget
	// while the caller was still live. An overrun does not fail the pass; see
	// CleanupWithOptions.
	Overruns []CleanupOverrun
	// PagesReleased counts free pages returned to the filesystem by
	// incremental_vacuum (only on databases compacted with auto_vacuum=
	// INCREMENTAL). WALCheckpointed reports a successful TRUNCATE
	// checkpoint after a pass that changed rows.
	PagesReleased   int64
	WALCheckpointed bool
}

// CleanupOverrun records one transaction that ran past its budget while the
// caller's context was still live. Escalated marks the retry of a single batch
// that cannot be made smaller, which runs with the pass budget.
type CleanupOverrun struct {
	Phase     string
	Budget    time.Duration
	Escalated bool
}

// TotalRowsChanged returns the total number of rows changed by the pass.
func (c CleanupStats) TotalRowsChanged() int64 {
	return c.SessionsDeleted + c.AuthTokensDeleted + c.MetaDeleted + c.OutboxDeadLettered + c.WebhookDeadLettered + c.EventsDeleted + c.EventBatchesDeleted + c.EventBatchTriggersDeleted + c.WebhookTriggersDeleted + c.DeliveredOutboxDeleted + c.DeadOutboxDeleted + c.AdminAuditDeleted + c.APITokensDeleted
}

// Cleanup expires short-lived authentication/session state, bounds pending
// notification retries, and applies the configured retention window. It
// retains the historical error-only API for existing callers.
func (s *Store) Cleanup(ctx context.Context, retention time.Duration) error {
	_, err := s.CleanupWithOptions(ctx, CleanupOptions{Retention: retention})
	return err
}

// CleanupWithOptions runs a bounded, resumable retention pass. Every batch is
// an independent transaction capped by BatchSize and TransactionBudget. A
// transaction that runs past its budget is recorded in Overruns and does not
// fail the pass: its phase is left for a later pass, which selects half as many
// rows, and the phases after it still run. An event batch that overruns on its
// own cannot be made smaller, so one such batch per pass is retried with the
// pass budget (see runCleanupPhase). When less than one TransactionBudget
// remains, the pass ends with Remaining set, and a later pass continues from
// the same keyset predicates without skipping rows.
func (s *Store) CleanupWithOptions(ctx context.Context, options CleanupOptions) (stats CleanupStats, err error) {
	started := time.Now()
	defer func() { stats.Duration = time.Since(started) }()
	if err := ctx.Err(); err != nil {
		return stats, err
	}
	if options.BatchSize <= 0 {
		options.BatchSize = defaultCleanupBatchSize
	}
	if options.BatchSize > 1024 {
		options.BatchSize = 1024
	}
	if options.TransactionBudget <= 0 {
		options.TransactionBudget = defaultCleanupTransactionBudget
	}
	if options.PassBudget <= 0 {
		options.PassBudget = defaultCleanupPassBudget
	}
	deadline := time.Now().Add(options.PassBudget)
	budget := cleanupBudget{deadline: deadline, transaction: options.TransactionBudget, escalation: options.PassBudget, batchSize: options.BatchSize}
	phases := cleanupPhases(&stats, time.Now().UTC(), options.Retention)
	for _, phase := range phases {
		outcome, phaseErr := s.runCleanupPhase(ctx, &stats, phase, &budget)
		if phaseErr != nil {
			stats.FailedPhase = phase.name
			return stats, phaseErr
		}
		if outcome != cleanupPhaseDone {
			stats.Remaining = true
		}
		if outcome == cleanupPhaseOutOfBudget {
			break
		}
	}
	if stats.TotalRowsChanged() > 0 {
		s.reclaimAfterCleanup(ctx, &stats)
	}
	s.cleanupSuccessNanos.Store(time.Now().UnixNano())
	return stats, nil
}

// LastCleanupSuccess reports when a retention pass last finished without an
// error, or the zero time before the first one. The value is process-local: it
// starts at zero after a restart and is set again when the startup pass
// succeeds. Failed and canceled passes never move it.
func (s *Store) LastCleanupSuccess() time.Time {
	nanos := s.cleanupSuccessNanos.Load()
	if nanos == 0 {
		return time.Time{}
	}
	return time.Unix(0, nanos)
}

// incrementalVacuumPages bounds the pages one cleanup pass returns to the
// filesystem (8 MiB at the default 4 KiB page size), keeping the write short.
const incrementalVacuumPages = 2048

// reclaimAfterCleanup runs after a pass that deleted or updated rows. On a
// database compacted with auto_vacuum=INCREMENTAL it releases a bounded number
// of free pages; on other databases incremental_vacuum is a no-op. It then
// checkpoints the WAL with TRUNCATE so the log a cleanup burst produced does
// not stay on disk. Both steps are best-effort maintenance: a busy reader or a
// canceled context only skips them until the next pass that does work.
func (s *Store) reclaimAfterCleanup(ctx context.Context, stats *CleanupStats) {
	if ctx.Err() != nil {
		return
	}
	var before, after int64
	if err := s.db.QueryRowContext(ctx, "PRAGMA freelist_count").Scan(&before); err == nil {
		if _, err := s.db.ExecContext(ctx, "PRAGMA incremental_vacuum("+strconv.Itoa(incrementalVacuumPages)+")"); err != nil {
			slog.Warn("incremental vacuum after cleanup failed", "error", err)
		} else if err := s.db.QueryRowContext(ctx, "PRAGMA freelist_count").Scan(&after); err == nil && after < before {
			stats.PagesReleased = before - after
		}
	}
	checkpointed, err := s.checkpointWithoutWaiting(ctx)
	if err != nil {
		slog.Warn("WAL checkpoint after cleanup failed", "error", err)
		return
	}
	stats.WALCheckpointed = checkpointed
}

// checkpointWithoutWaiting runs a TRUNCATE checkpoint on the writer
// connection with busy_timeout=0. A TRUNCATE checkpoint holds the write lock
// while it waits for readers, so with the normal timeout one open reader (a
// long History read or admin backup, for example) would stall every writer
// for the full timeout. Without a busy handler it gives up at once and the
// next pass that does work tries again. The connection's previous timeout is
// restored before it returns to the pool.
func (s *Store) checkpointWithoutWaiting(ctx context.Context) (done bool, err error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	var timeout int64
	if err := conn.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&timeout); err != nil {
		return false, err
	}
	if _, err := conn.ExecContext(ctx, "PRAGMA busy_timeout=0"); err != nil {
		return false, err
	}
	defer func() {
		if _, resetErr := conn.ExecContext(context.WithoutCancel(ctx), "PRAGMA busy_timeout="+strconv.FormatInt(timeout, 10)); resetErr != nil {
			// A writer without a busy handler would fail instead of
			// waiting, so the connection is discarded rather than reused.
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
			if err == nil {
				err = resetErr
			}
		}
	}()
	var busy, logFrames, checkpointed int64
	if err := conn.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logFrames, &checkpointed); err != nil {
		return false, err
	}
	return busy == 0, nil
}

// cleanupPhases returns the retention statements in execution order. Every
// statement must be able to reach its candidate rows through an index range
// (asserted by TestCleanupStatementsUseIndexedPlans): a no-op pass then costs
// a few index probes instead of a full table scan that could exceed the
// per-transaction budget on large or slow hosts.
func cleanupPhases(stats *CleanupStats, now time.Time, retention time.Duration) []cleanupPhase {
	nowValue := formatTimestamp(now)
	retryCutoff := formatTimestamp(now.Add(-outboxRetryWindow))
	webhookRetryCutoff := formatTimestamp(now.Add(-webhookTriggerRetryWindow))
	cutoff := formatTimestamp(now.Add(-retention))
	// Observation times are signed evidence and may still hold the legacy
	// RFC 3339 form, so they are compared with a whole-second bound that
	// orders both forms (see observationBound).
	observedCutoff := observationBound(now.Add(-retention))
	adminAuditCutoff := formatTimestamp(now.Add(-AdminAuditRetention))
	return []cleanupPhase{
		{name: "sessions", query: `DELETE FROM sessions WHERE rowid IN (SELECT rowid FROM sessions WHERE expires_at<=? ORDER BY expires_at,rowid LIMIT ?)`, args: []any{nowValue}, add: func(n int64) { stats.SessionsDeleted += n }},
		{name: "auth_tokens", query: `DELETE FROM auth_tokens WHERE rowid IN (SELECT rowid FROM auth_tokens WHERE expires_at<=? ORDER BY expires_at,rowid LIMIT ?)`, args: []any{nowValue}, add: func(n int64) { stats.AuthTokensDeleted += n }},
		// The legacy token-hash cleanup matches at most two rows, so it needs
		// no ordering; auth_tokens_kind keeps the existence checks indexed.
		{name: "meta", query: `DELETE FROM meta WHERE rowid IN (SELECT rowid FROM meta WHERE (key='setup_token_hash' AND NOT EXISTS (SELECT 1 FROM auth_tokens WHERE kind='setup')) OR (key='reset_token_hash' AND NOT EXISTS (SELECT 1 FROM auth_tokens WHERE kind='reset')) LIMIT ?)`, args: nil, add: func(n int64) { stats.MetaDeleted += n }},
		// Dead-lettering changes status, so a processed row no longer matches
		// and a later batch or pass resumes without ordering. Ordering by
		// first_attempt across two status values would force a temporary sort.
		{name: "outbox_dead_letter", query: `UPDATE outbox SET status='dead',next_attempt=?,lease_until=NULL,lease_token='',last_error=CASE WHEN TRIM(last_error)='' THEN 'delivery retry window expired' ELSE last_error END WHERE rowid IN (SELECT rowid FROM outbox WHERE status IN ('pending','processing') AND first_attempt<=? AND (status='pending' OR lease_until IS NULL OR lease_until<=?) LIMIT ?)`, args: []any{nowValue, retryCutoff, nowValue}, add: func(n int64) { stats.OutboxDeadLettered += n }},
		{name: "webhook_dead_letter", query: `UPDATE webhook_triggers SET status='dead',next_attempt_at=?,lease_until=NULL,lease_token='',last_error=CASE WHEN TRIM(last_error)='' THEN 'reconciliation retry window expired' ELSE last_error END WHERE rowid IN (SELECT rowid FROM webhook_triggers WHERE status IN ('pending','processing') AND received_at<=? AND (status='pending' OR lease_until IS NULL OR lease_until<=?) LIMIT ?)`, args: []any{nowValue, webhookRetryCutoff, nowValue}, add: func(n int64) { stats.WebhookDeadLettered += n }},
		// An expired batch is removed together with its events in one
		// transaction (see deleteExpiredBatches), so an evidence audit or
		// export never sees a batch row that has lost some of its events and
		// mistakes it for tampering. The query selects the candidate batches;
		// a batch and its events share one observed_at.
		{name: "event_batches", query: `SELECT b.id,(SELECT COUNT(*) FROM events WHERE events.batch_id=b.id) FROM event_batches b WHERE b.observed_at<? ORDER BY b.observed_at,b.rowid LIMIT ?`, args: []any{observedCutoff}, exec: func(ctx context.Context, db *sql.DB, query string, args []any) (int64, error) {
			events, batches, err := deleteExpiredBatches(ctx, db, query, args)
			stats.EventsDeleted += events
			stats.EventBatchesDeleted += batches
			return events + batches, err
		}},
		// Events without a batch row (legacy rows, or rows whose batch is
		// already gone) expire on their own.
		{name: "events", query: `DELETE FROM events WHERE rowid IN (SELECT rowid FROM events WHERE observed_at<? AND (batch_id IS NULL OR NOT EXISTS (SELECT 1 FROM event_batches b WHERE b.id=events.batch_id)) ORDER BY observed_at,rowid LIMIT ?)`, args: []any{observedCutoff}, add: func(n int64) { stats.EventsDeleted += n }},
		// Trigger links are removed after their batch. Batch IDs are
		// allocated in observation order, so links of expired batches sort
		// below the first batch that is still inside the retention window;
		// the NOT EXISTS guard keeps any out-of-order link that still has a
		// batch. When no batch remains, every link is a candidate.
		{name: "event_batch_triggers", query: `DELETE FROM event_batch_triggers WHERE rowid IN (SELECT t.rowid FROM event_batch_triggers t WHERE t.batch_id<COALESCE((SELECT b.id FROM event_batches b WHERE b.observed_at>=? ORDER BY b.observed_at,b.id LIMIT 1),9223372036854775807) AND NOT EXISTS (SELECT 1 FROM event_batches WHERE event_batches.id=t.batch_id) ORDER BY t.batch_id,t.trigger_id LIMIT ?)`, args: []any{observedCutoff}, add: func(n int64) { stats.EventBatchTriggersDeleted += n }},
		// Ledger entries are intentionally absent from this list. They outlive
		// event snapshots so the signed chain remains an audit trail.
		// Only rows past the retention cutoff are candidates, so drive the
		// search from the received_at index. The unary + keeps the planner from
		// choosing the status index, which would visit every processed row
		// inside the retention window and then sort.
		{name: "webhook_triggers", query: `DELETE FROM webhook_triggers WHERE rowid IN (SELECT rowid FROM webhook_triggers WHERE received_at<? AND +status IN ('processed','dead') ORDER BY received_at,id LIMIT ?)`, args: []any{cutoff}, add: func(n int64) { stats.WebhookTriggersDeleted += n }},
		{name: "delivered_outbox", query: `DELETE FROM outbox WHERE rowid IN (SELECT rowid FROM outbox WHERE status='delivered' AND delivered_at<? ORDER BY delivered_at,created_at,id LIMIT ?)`, args: []any{cutoff}, add: func(n int64) { stats.DeliveredOutboxDeleted += n }},
		{name: "dead_outbox", query: `DELETE FROM outbox WHERE rowid IN (SELECT rowid FROM outbox WHERE status='dead' AND created_at<? ORDER BY created_at,rowid LIMIT ?)`, args: []any{cutoff}, add: func(n int64) { stats.DeadOutboxDeleted += n }},
		// The administrative audit trail has its own, longer retention
		// period, independent of the history retention window.
		{name: "admin_audit", query: `DELETE FROM admin_audit WHERE rowid IN (SELECT rowid FROM admin_audit WHERE created_at<? ORDER BY created_at,id LIMIT ?)`, args: []any{adminAuditCutoff}, add: func(n int64) { stats.AdminAuditDeleted += n }},
		// Expired API tokens stay listed (as expired or revoked) for one
		// retention window after their expiry, then their rows are removed.
		{name: "api_tokens", query: `DELETE FROM api_tokens WHERE rowid IN (SELECT rowid FROM api_tokens WHERE expires_at<? ORDER BY expires_at,id LIMIT ?)`, args: []any{cutoff}, add: func(n int64) { stats.APITokensDeleted += n }},
	}
}

type cleanupPhase struct {
	name  string
	query string
	args  []any
	add   func(int64)
	// exec, when set, runs one bounded transaction of the phase in place of
	// executing query as one statement. It records its own counts and
	// returns the number of rows it changed. query lists candidate batches
	// oldest first with their event counts, so running it with a limit of two
	// reports whether a selection held only the oldest batch (see
	// selectedSingleBatch).
	exec func(ctx context.Context, db *sql.DB, query string, args []any) (int64, error)
}

// cleanupBudget is the time one pass may spend. A transaction starts only when
// a full transaction budget remains before deadline.
type cleanupBudget struct {
	deadline    time.Time
	transaction time.Duration
	// escalation is the budget of the one escalated retry a pass may spend on
	// a single batch that overran: the pass budget itself.
	escalation time.Duration
	// escalated records that the pass has spent its escalated retry.
	escalated bool
	// batchSize is the full selection of a transaction. A phase that overran
	// selects fewer rows (see runCleanupPhase).
	batchSize int
}

// cleanupPhaseOutcome is how far one phase got in a pass. It is meaningful
// only when runCleanupPhase returns no error.
type cleanupPhaseOutcome int

const (
	// cleanupPhaseDone means the phase found no candidate rows.
	cleanupPhaseDone cleanupPhaseOutcome = iota
	// cleanupPhaseDeferred means the phase still has rows because one of its
	// transactions overran. The pass carries on with the phases after it.
	cleanupPhaseDeferred
	// cleanupPhaseOutOfBudget means less than one transaction budget is left
	// in the pass, so the pass ends with Remaining set.
	cleanupPhaseOutOfBudget
)

// runCleanupPhase runs one phase's transactions until the phase has no
// candidate rows, a transaction overruns, or the pass has no budget left.
//
// A transaction that exceeds its budget while ctx is live is an overrun, not a
// failure. The phase is then deferred to a later pass, which selects half as
// many rows, down to one. Deferring instead of retrying at once keeps the pass
// budget for the phases after this one. A transaction that needs at most a
// quarter of its budget doubles a reduced selection again, so one slow moment
// does not slow down the rest of a backlog; the margin keeps the larger
// selection from overrunning in turn.
//
// A single event batch is removed whole and cannot be made smaller, so it gets
// one escalated retry per pass instead, whatever its event count. If that retry
// also overruns, the phase is deferred.
func (s *Store) runCleanupPhase(ctx context.Context, stats *CleanupStats, phase cleanupPhase, budget *cleanupBudget) (cleanupPhaseOutcome, error) {
	selection := budget.batchSize
	if reduced, ok := s.cleanupSelections.Load(phase.name); ok {
		selection = min(selection, reduced.(int))
	}
	for {
		if err := ctx.Err(); err != nil {
			return cleanupPhaseOutOfBudget, err
		}
		// A transaction is never shortened to the time left in the pass,
		// because that would turn the pass boundary into a DeadlineExceeded
		// failure. The pass ends with Remaining set instead.
		if time.Until(budget.deadline) < budget.transaction {
			return cleanupPhaseOutOfBudget, nil
		}
		started := time.Now()
		changed, err := s.cleanupTransaction(ctx, stats, phase, selection, budget.transaction)
		if err == nil {
			if selection < budget.batchSize && time.Since(started) <= budget.transaction/4 {
				selection = min(2*selection, budget.batchSize)
				s.cleanupSelections.Store(phase.name, selection)
			}
			if changed == 0 {
				return cleanupPhaseDone, nil
			}
			continue
		}
		if !isCleanupOverrun(ctx, err) {
			return cleanupPhaseOutOfBudget, err
		}
		stats.Overruns = append(stats.Overruns, CleanupOverrun{Phase: phase.name, Budget: budget.transaction})
		single, err := s.selectedSingleBatch(ctx, phase, selection)
		if err != nil {
			return cleanupPhaseOutOfBudget, err
		}
		if !single {
			s.cleanupSelections.Store(phase.name, max(selection/2, 1))
			return cleanupPhaseDeferred, nil
		}
		if budget.escalated || budget.escalation <= budget.transaction {
			return cleanupPhaseDeferred, nil
		}
		budget.escalated = true
		started = time.Now()
		changed, err = s.cleanupTransaction(ctx, stats, phase, 1, budget.escalation)
		// The escalated attempt does not reduce the time left for the phases
		// after this one, so one slow batch cannot starve them.
		budget.deadline = budget.deadline.Add(time.Since(started))
		if err == nil {
			if changed == 0 {
				return cleanupPhaseDone, nil
			}
			continue
		}
		if !isCleanupOverrun(ctx, err) {
			return cleanupPhaseOutOfBudget, err
		}
		stats.Overruns = append(stats.Overruns, CleanupOverrun{Phase: phase.name, Budget: budget.escalation, Escalated: true})
		return cleanupPhaseDeferred, nil
	}
}

// selectedSingleBatch reports whether a transaction of the given selection took
// only the oldest batch, so that a smaller selection would take the same one.
// That is the case when the selection is one, when there is no second
// candidate, or when the two oldest batches together hold more events than the
// selection (see deleteExpiredBatches). It is false for a phase that selects
// rows instead of batches. The probe reads through the reader pool, so it
// neither waits for the writer nor counts against a transaction budget.
func (s *Store) selectedSingleBatch(ctx context.Context, phase cleanupPhase, selection int) (bool, error) {
	if phase.exec == nil {
		return false, nil
	}
	args := append(append([]any(nil), phase.args...), 2)
	rows, err := s.readDB().QueryContext(ctx, phase.query, args...)
	if err != nil {
		return false, fmt.Errorf("cleanup %s: %w", phase.name, err)
	}
	defer rows.Close()
	var batches int
	var events int64
	for rows.Next() {
		var batch, count int64
		if err := rows.Scan(&batch, &count); err != nil {
			return false, fmt.Errorf("cleanup %s: %w", phase.name, err)
		}
		batches++
		events += count
	}
	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("cleanup %s: %w", phase.name, err)
	}
	return batches == 1 || batches == 2 && (selection == 1 || events > int64(selection)), nil
}

// isCleanupOverrun reports whether err is a transaction exceeding its own
// budget, as opposed to the caller being cancelled or a database failure.
func isCleanupOverrun(ctx context.Context, err error) bool {
	return ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded)
}

// cleanupTransaction runs one bounded transaction of a cleanup phase and
// returns the number of rows it changed.
func (s *Store) cleanupTransaction(ctx context.Context, stats *CleanupStats, phase cleanupPhase, batchSize int, transactionBudget time.Duration) (int64, error) {
	args := append([]any(nil), phase.args...)
	args = append(args, batchSize)
	batchCtx, cancel := context.WithTimeout(ctx, transactionBudget)
	defer cancel()
	stats.Transactions++
	run := phase.exec
	if run == nil {
		run = runCleanupStatement
	}
	changed, err := run(batchCtx, s.db, phase.query, args)
	if errors.Is(err, sql.ErrTxDone) && batchCtx.Err() != nil {
		// database/sql rolls a transaction back once its context ends, and a
		// Commit just after that reports ErrTxDone. Report why the context
		// ended instead, so that an expired budget is an overrun. Any other
		// commit error is a real failure, even after the budget.
		err = batchCtx.Err()
	}
	if err != nil {
		return 0, fmt.Errorf("cleanup %s: %w", phase.name, err)
	}
	if changed > 0 && phase.add != nil {
		phase.add(changed)
	}
	return changed, nil
}

// runCleanupStatement runs query as one transaction and returns the number of
// rows it changed. The commit is explicit because the driver reports a statement
// in autocommit mode as interrupted when its context ends during the commit,
// although the commit stands. On a host with a slow disk such rows would count
// as an overrun, and the selection would shrink although a smaller one does not
// commit any faster.
func runCleanupStatement(ctx context.Context, db *sql.DB, query string, args []any) (int64, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return changed, nil
}

// deleteExpiredBatches removes the oldest expired event batches together
// with their events in one transaction, so a batch is always either complete
// or absent. query lists candidate batches oldest first with their event
// counts; its last argument is the batch size, which bounds the events one
// transaction deletes. The oldest batch is always taken, even when it alone
// holds more events; runCleanupPhase retries a single batch that overruns once
// per pass with the pass budget, so a slow batch cannot stall retention.
func deleteExpiredBatches(ctx context.Context, db *sql.DB, query string, args []any) (events, batches int64, err error) {
	limit := int64(args[len(args)-1].(int))
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return 0, 0, err
	}
	var ids []int64
	var selected int64
	for rows.Next() {
		var id, count int64
		if err := rows.Scan(&id, &count); err != nil {
			rows.Close()
			return 0, 0, err
		}
		if len(ids) > 0 && selected+count > limit {
			break
		}
		ids = append(ids, id)
		selected += count
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, 0, err
	}
	if err := rows.Close(); err != nil {
		return 0, 0, err
	}
	for _, id := range ids {
		result, err := tx.ExecContext(ctx, "DELETE FROM events WHERE batch_id=?", id)
		if err != nil {
			return 0, 0, err
		}
		deleted, err := result.RowsAffected()
		if err != nil {
			return 0, 0, err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM event_batches WHERE id=?", id); err != nil {
			return 0, 0, err
		}
		events += deleted
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return events, int64(len(ids)), nil
}
