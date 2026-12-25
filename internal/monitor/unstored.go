package monitor

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/crypt0rr/tailstate/internal/model"
	"github.com/crypt0rr/tailstate/internal/notify"
	"github.com/crypt0rr/tailstate/internal/store"
)

// Reasons why poll results could not be stored. They are shown on the status
// page, so they are a fixed vocabulary and never database error text.
const (
	unstoredStorageFull   = "the database limit is reached or the volume is full"
	unstoredDatabaseError = "the database did not accept the write"
)

// unstoredSummary is the readiness reason while poll results are not stored.
const unstoredSummary = "poll results cannot be stored"

// UnstoredResults describes poll results that the database did not accept.
type UnstoredResults struct {
	// Since is the first and Last the most recent failed attempt to store
	// results that are still missing.
	Since, Last time.Time
	// Reason is a fixed text, never database error text.
	Reason string
}

// heldDeadline is a poll deadline that the database did not accept.
type heldDeadline struct {
	generation int64
	at         time.Time
}

// unstoredState is what the engine remembers about database writes that
// failed. It lives in memory because the database is what is failing: on a full
// volume nothing about the failure can be written there.
type unstoredState struct {
	mu       sync.Mutex
	failures uint64
	since    time.Time
	last     time.Time
	reason   string
	// polls counts, per collector, the polls in a row that stored nothing. An
	// unsupported response counts as zero: it has no results, but the collector
	// still waits for a batch that is stored. The state is kept per collector
	// because devices and inventory are polled by separate batches, and one of
	// them can keep failing while the other succeeds.
	polls map[string]int
	// deadlines replace the stored next poll of their collectors.
	deadlines map[string]heldDeadline
}

// failed records a poll that was not stored.
func (u *unstoredState) failed(results []model.Collected, reason string, now time.Time) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.failures++
	if len(u.polls) == 0 {
		u.since = now
		u.polls = make(map[string]int, len(results))
	}
	u.last, u.reason = now, reason
	for _, result := range results {
		if result.Unsupported {
			u.polls[result.Collector] += 0
			continue
		}
		u.polls[result.Collector]++
	}
}

// stored clears the collectors of a poll that was stored.
func (u *unstoredState) stored(collectors []string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, collector := range collectors {
		delete(u.polls, collector)
		delete(u.deadlines, collector)
	}
}

// hold keeps the deadline of collectors whose next poll could not be stored.
func (u *unstoredState) hold(generation int64, collectors []string, at time.Time) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.deadlines == nil {
		u.deadlines = make(map[string]heldDeadline, len(collectors))
	}
	for _, collector := range collectors {
		u.deadlines[collector] = heldDeadline{generation: generation, at: at}
	}
}

// release drops the held deadlines of collectors whose next poll was stored.
func (u *unstoredState) release(collectors []string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, collector := range collectors {
		delete(u.deadlines, collector)
	}
}

// deadline returns the held deadline of a collector, if it has one.
func (u *unstoredState) deadline(generation int64, collector string) (time.Time, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	held, found := u.deadlines[collector]
	if !found || held.generation != generation {
		return time.Time{}, false
	}
	return held.at, true
}

// unstoredAll reports whether the last results of every collector are missing
// from the database.
func (u *unstoredState) unstoredAll(collectors []string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, collector := range collectors {
		if _, found := u.polls[collector]; !found {
			return false
		}
	}
	return true
}

// PollApplyFailures counts the polls whose results could not be stored.
func (e *Engine) PollApplyFailures() uint64 {
	e.unstored.mu.Lock()
	defer e.unstored.mu.Unlock()
	return e.unstored.failures
}

// UnstoredResults reports whether the results of any collector's last poll are
// missing from the database, and since when.
func (e *Engine) UnstoredResults() (UnstoredResults, bool) {
	e.unstored.mu.Lock()
	defer e.unstored.mu.Unlock()
	if len(e.unstored.polls) == 0 {
		return UnstoredResults{}, false
	}
	return UnstoredResults{Since: e.unstored.since, Last: e.unstored.last, Reason: e.unstored.reason}, true
}

// AddUnstoredResults completes a status read from the database with the poll
// results that could not be written to it. Without it a database that rejects
// writes keeps showing the health from before the fault.
func (e *Engine) AddUnstoredResults(status *store.Status) {
	e.unstored.mu.Lock()
	defer e.unstored.mu.Unlock()
	if len(e.unstored.polls) == 0 {
		return
	}
	for i := range status.Collectors {
		collector := &status.Collectors[i]
		if polls := e.unstored.polls[collector.Name]; collector.Supported && polls > collector.FailureCount {
			collector.FailureCount = polls
			collector.LastError = store.UnstoredResultsError
		}
		if held, found := e.unstored.deadlines[collector.Name]; found {
			next := held.at.UTC()
			collector.NextPoll = &next
		}
	}
	// Before the first baseline the status is "not ready", which is worse than
	// degraded and stays that way.
	status.BaselineDegraded = status.BaselineReady
	if status.BaselineReason != "" {
		status.BaselineReason += "; "
	}
	status.BaselineReason += unstoredSummary
}

// recordUnstoredResults makes a batch that was not stored visible: in memory
// for certain, and in the database for as far as it still accepts small writes.
// Collectors that already count as failed in this poll, and unsupported ones,
// are not counted again there.
func (e *Engine) recordUnstoredResults(ctx context.Context, generation int64, results []model.Collected, cause error, messages notify.Context) {
	reason := unstoredDatabaseError
	if errors.Is(cause, store.ErrStorageBudgetExceeded) {
		reason = unstoredStorageFull
	}
	e.unstored.failed(results, reason, time.Now())
	collectors := make([]string, 0, len(results))
	for _, result := range results {
		if result.Error == nil && !result.Partial && !result.Unsupported {
			collectors = append(collectors, result.Collector)
		}
	}
	if len(collectors) == 0 {
		return
	}
	bookkeepingCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), healthBookkeepingTimeout)
	defer cancel()
	if err := e.store.RecordUnstoredResults(bookkeepingCtx, generation, collectors, messages); err != nil {
		slog.Error("record collectors without stored results", "collectors", len(collectors), "error", err)
	}
}

// setNextPoll stores when collectors are polled next. A deadline that the
// database does not accept is held in memory: the stored one is in the past, so
// the scheduler would otherwise poll again every second while writes fail.
func (e *Engine) setNextPoll(ctx context.Context, generation int64, collectors []string, next time.Time) error {
	if err := e.store.SetNextPollErr(ctx, generation, collectors, next); err != nil {
		e.unstored.hold(generation, collectors, next)
		return err
	}
	e.unstored.release(collectors)
	return nil
}

// collectorDue reports whether a collector is due, by its held deadline when it
// has one and by the stored one otherwise.
func (e *Engine) collectorDue(ctx context.Context, generation int64, collector string) (bool, error) {
	if deadline, held := e.unstored.deadline(generation, collector); held {
		return !deadline.After(time.Now()), nil
	}
	return e.store.CollectorDueWithError(ctx, generation, collector)
}

// awaitsStoredPoll reports whether the last results of all these collectors
// could not be stored and none of them is due for its retry yet.
func (e *Engine) awaitsStoredPoll(ctx context.Context, generation int64, collectors []string) bool {
	if !e.unstored.unstoredAll(collectors) {
		return false
	}
	deadline, found, err := e.earliestCollectorDue(ctx, generation, collectors)
	return err == nil && found && deadline.After(time.Now())
}

// earliestCollectorDue is store.EarliestCollectorDue with held deadlines
// standing in for the stored ones.
func (e *Engine) earliestCollectorDue(ctx context.Context, generation int64, collectors []string) (time.Time, bool, error) {
	var held []time.Time
	stored := make([]string, 0, len(collectors))
	for _, collector := range collectors {
		if at, found := e.unstored.deadline(generation, collector); found {
			held = append(held, at)
		} else {
			stored = append(stored, collector)
		}
	}
	deadline, found, err := e.store.EarliestCollectorDue(ctx, generation, stored)
	if err != nil {
		return time.Time{}, false, err
	}
	for _, at := range held {
		if !found || at.Before(deadline) {
			deadline, found = at, true
		}
	}
	return deadline, found, nil
}
