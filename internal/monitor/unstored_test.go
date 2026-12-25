package monitor

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/crypt0rr/tailstate/internal/model"
	"github.com/crypt0rr/tailstate/internal/store"
)

// refuseWrites makes the database refuse inserts into, and updates of, the
// tables, with the error of a full volume. It returns a function that accepts
// them again.
func refuseWrites(t *testing.T, db *sql.DB, tables ...string) (accept func()) {
	t.Helper()
	var drop strings.Builder
	for _, table := range tables {
		for _, operation := range []string{"INSERT", "UPDATE"} {
			name := "refuse_" + strings.ToLower(operation) + "_" + table
			if _, err := db.Exec("CREATE TRIGGER " + name + " BEFORE " + operation + " ON " + table + " BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END"); err != nil {
				t.Fatal(err)
			}
			drop.WriteString("DROP TRIGGER " + name + ";")
		}
	}
	return func() {
		t.Helper()
		if _, err := db.Exec(drop.String()); err != nil {
			t.Fatal(err)
		}
	}
}

// engineStatus is the status that the probes, the metrics, and the status page
// show: the stored one completed by the engine.
func engineStatus(t *testing.T, st *store.Store, engine *Engine) store.Status {
	t.Helper()
	status, err := st.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	engine.AddUnstoredResults(&status)
	return status
}

func collectorState(t *testing.T, status store.Status, name string) store.CollectorState {
	t.Helper()
	for _, collector := range status.Collectors {
		if collector.Name == name {
			return collector
		}
	}
	t.Fatalf("no state for collector %s", name)
	return store.CollectorState{}
}

// TestFullDatabaseIsVisibleAndNotPolledEverySecond runs the scheduler against a
// database that refuses every write, as on a full volume. Nothing about the
// fault can be stored there, and neither can the time of the next poll. The
// status must still turn degraded, and TailState must keep polling at the
// ordinary retry interval, not every second. Once writes work again, the next
// poll records the change that was held up and the status recovers.
func TestFullDatabaseIsVisibleAndNotPolledEverySecond(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := newVirtualTailnet(t)
		st, _, db := hourlyStore(t)
		engine := api.engine(st)
		runScheduler(t, engine)
		wait(59 * time.Minute)
		if status := engineStatus(t, st, engine); status.BaselineDegraded || engine.PollApplyFailures() != 0 {
			t.Fatalf("healthy start: degraded=%v (%s) failures=%d", status.BaselineDegraded, status.BaselineReason, engine.PollApplyFailures())
		}
		if _, failing := engine.UnstoredResults(); failing {
			t.Fatal("results count as unstored before any failure")
		}

		acceptChanges := refuseWrites(t, db, "events")
		acceptRest := refuseWrites(t, db, "collector_state", "event_batches", "outbox", "snapshots", "meta")
		api.set(func(a *virtualTailnet) { a.username = "bob" })
		wait(6 * time.Minute)

		users := api.seen("tailnet/-/users")[1:]
		if len(users) < 5 {
			t.Fatalf("users were polled at %v during the fault, want a retry every %s", users, collectorRetryInterval)
		}
		for i := 1; i < len(users); i++ {
			if gap := users[i] - users[i-1]; gap < collectorRetryInterval {
				t.Fatalf("polls at %v are %s apart, want at least %s", users, gap, collectorRetryInterval)
			}
		}
		if got := engine.PollApplyFailures(); got < uint64(len(users)) {
			t.Fatalf("apply failures=%d after %d failed inventory polls", got, len(users))
		}
		unstored, failing := engine.UnstoredResults()
		if !failing || unstored.Reason != unstoredStorageFull || unstored.Since.Sub(api.start) != time.Hour || time.Since(unstored.Last) > collectorRetryInterval {
			t.Fatalf("unstored results=%+v failing=%v", unstored, failing)
		}
		status := engineStatus(t, st, engine)
		if !status.BaselineReady || !status.BaselineDegraded || !strings.Contains(status.BaselineReason, unstoredSummary) {
			t.Fatalf("status during the fault: ready=%v degraded=%v (%s)", status.BaselineReady, status.BaselineDegraded, status.BaselineReason)
		}
		for _, name := range []string{"devices", "users"} {
			if state := collectorState(t, status, name); state.FailureCount < 3 || state.LastError != store.UnstoredResultsError {
				t.Fatalf("%s during the fault: %+v, want at least 3 failures", name, state)
			}
			if state := collectorState(t, status, name); state.NextPoll == nil || !state.NextPoll.After(time.Now()) {
				t.Fatalf("%s during the fault: next poll %v is not the coming retry", name, state.NextPoll)
			}
		}

		// With a little room the time of the next poll is stored again, but the
		// results are not. The time held in memory must not be used any longer.
		acceptRest()
		wait(5 * time.Minute)
		users = api.seen("tailnet/-/users")[1:]
		for i := 1; i < len(users); i++ {
			if gap := users[i] - users[i-1]; gap < collectorRetryInterval {
				t.Fatalf("polls at %v are %s apart, want at least %s", users, gap, collectorRetryInterval)
			}
		}

		acceptChanges()
		wait(collectorRetryInterval)
		if status := engineStatus(t, st, engine); status.BaselineDegraded || collectorState(t, status, "users").FailureCount != 0 {
			t.Fatalf("status after the fault: degraded=%v (%s)", status.BaselineDegraded, status.BaselineReason)
		}
		if unstored, failing := engine.UnstoredResults(); failing {
			t.Fatalf("results still count as unstored after a stored poll: %+v", unstored)
		}
		page, err := st.ListHistory(t.Context(), store.HistoryFilter{Collector: "users"})
		if err != nil || len(page.Batches) != 1 {
			t.Fatalf("recorded changes=%d err=%v, want the change made during the fault", len(page.Batches), err)
		}
		// The scheduler is back on the stored hourly schedule.
		polled := len(api.seen("tailnet/-/users"))
		wait(50 * time.Minute)
		if got := len(api.seen("tailnet/-/users")); got != polled {
			t.Fatalf("users were polled %d more times within the hour after the fault", got-polled)
		}
	})
}

// TestUnstoredResultsCountOncePerCollector polls while the database still
// accepts small updates but neither changes nor notices, as at its size limit.
// Each collector whose results were lost counts one failure per poll. One that
// had already failed or was partial is not counted twice, and an unsupported one
// is not turned into a failing one. The count must not depend on the notice that is due with
// the third failure, and that notice follows as soon as it can be queued.
func TestUnstoredResultsCountOncePerCollector(t *testing.T) {
	ctx := context.Background()
	api := newVirtualTailnet(t)
	st, settings, db := monitorTestStoreWithDB(t)
	engine := api.engine(st)
	client := api.client()
	collectors := []string{"users", "webhooks", "contacts", "device_details"}
	poll := func(want bool) {
		t.Helper()
		if got := engine.poll(ctx, client, settings, collectors, true); got != want {
			t.Fatalf("poll success=%v, want %v", got, want)
		}
	}
	poll(true)

	acceptChanges := refuseWrites(t, db, "events")
	acceptNotices := refuseWrites(t, db, "outbox")
	api.set(func(a *virtualTailnet) {
		a.username = "bob"
		a.broken["tailnet/-/webhooks"], a.broken["device/d2/attributes"] = true, true
	})
	for range 2 {
		poll(false)
	}
	stored, err := st.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if users, webhooks := collectorState(t, stored, "users"), collectorState(t, stored, "webhooks"); users.FailureCount != 2 || users.LastError != store.UnstoredResultsError || webhooks.FailureCount != 2 || webhooks.LastError == store.UnstoredResultsError {
		t.Fatalf("stored failures after two polls: users=%+v webhooks=%+v, want 2 each with their own reason", users, webhooks)
	}
	if details := collectorState(t, stored, "device_details"); details.FailureCount != 2 || details.LastError == store.UnstoredResultsError {
		t.Fatalf("partial collector after two polls: %+v, want 2 failures with their own reason", details)
	}
	if contacts := collectorState(t, stored, "contacts"); contacts.Supported || contacts.FailureCount != 0 {
		t.Fatalf("unsupported collector after two polls: %+v, want it unchanged", contacts)
	}
	poll(false)
	if stored, err = st.Status(ctx); err != nil || collectorState(t, stored, "users").FailureCount != 3 {
		t.Fatalf("users=%+v err=%v after a third poll whose notice was refused, want 3 stored failures", collectorState(t, stored, "users"), err)
	}
	if got := renderedOutbox(t, db); len(got) != 0 {
		t.Fatalf("refused notices were queued: %q", got)
	}

	acceptNotices()
	poll(false)
	poll(false)
	if got := queuedNotices(t, db, "`users`: "+store.UnstoredResultsError); got != 1 {
		t.Fatalf("notices about users=%d, want 1: %q", got, renderedOutbox(t, db))
	}

	acceptChanges()
	api.set(func(a *virtualTailnet) { a.broken = map[string]bool{} })
	poll(true)
	if status := engineStatus(t, st, engine); collectorState(t, status, "users").FailureCount != 0 || collectorState(t, status, "webhooks").FailureCount != 0 {
		t.Fatalf("collectors after the fault: %+v", status.Collectors)
	}
	if got := queuedNotices(t, db, "collectors recovered"); got != 1 {
		t.Fatalf("recovered notices=%d, want 1: %q", got, renderedOutbox(t, db))
	}
}

// TestUnstoredResultsReplaceAnOlderPartialState keeps the status from blaming
// the devices that failed before the fault for results that were not stored.
func TestUnstoredResultsReplaceAnOlderPartialState(t *testing.T) {
	engine := &Engine{}
	for range 2 {
		engine.unstored.failed([]model.Collected{{Collector: "device_details"}}, unstoredStorageFull, time.Now())
	}
	status := store.Status{BaselineReady: true, Collectors: []store.CollectorState{{Name: "device_details", Supported: true, Baseline: true, FailureCount: 1, LastError: "not found", Partial: true, PartialErrorCount: 2}}}
	engine.AddUnstoredResults(&status)
	if got := status.Collectors[0]; got.FailureCount != 2 || got.LastError != store.UnstoredResultsError || got.Partial || got.PartialErrorCount != 0 {
		t.Fatalf("collector during the fault: %+v", got)
	}
}

// TestUnstoredResultsClearPerCollector covers the two polling schedules. While
// one batch cannot be stored, a stored batch of other collectors must not make
// the status healthy again.
func TestUnstoredResultsClearPerCollector(t *testing.T) {
	ctx := context.Background()
	api := newVirtualTailnet(t)
	st, settings, db := monitorTestStoreWithDB(t)
	engine := api.engine(st)
	poll := func(collector string) bool {
		return engine.poll(ctx, api.client(), settings, []string{collector}, true)
	}
	if !poll("users") || !poll("devices") {
		t.Fatal("baseline polls failed")
	}
	accept := refuseWrites(t, db, "events")
	api.set(func(a *virtualTailnet) { a.username = "bob" })
	if poll("users") || !poll("devices") {
		t.Fatal("want only the users poll to fail")
	}
	if _, failing := engine.UnstoredResults(); !failing || !engineStatus(t, st, engine).BaselineDegraded {
		t.Fatal("a stored devices poll hid the unstored users poll")
	}
	accept()
	if !poll("users") {
		t.Fatal("users poll failed after the fault")
	}
	if _, failing := engine.UnstoredResults(); failing {
		t.Fatal("results still count as unstored after the users poll was stored")
	}
	if status := engineStatus(t, st, engine); status.BaselineDegraded {
		t.Fatalf("status after the fault is still degraded: %s", status.BaselineReason)
	}
}

// TestShutdownDuringApplyIsNotAnUnstoredResult stops the service after every
// collector has answered, while the poll is being stored. That says nothing
// about the database, so it must not count as a fault or a collector failure.
func TestShutdownDuringApplyIsNotAnUnstoredResult(t *testing.T) {
	ctx := context.Background()
	api := newVirtualTailnet(t)
	st, settings, db := monitorTestStoreWithDB(t)
	engine := api.engine(st)
	if !engine.poll(ctx, api.client(), settings, []string{"users"}, true) {
		t.Fatal("baseline poll failed")
	}
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	api.set(func(a *virtualTailnet) {
		a.username = "bob"
		a.onServe = func(path string) {
			// The change is attributed after the answers and before the write.
			if path == "tailnet/-/logging/configuration" {
				stop()
			}
		}
	})
	outcome := engine.pollWithOutcomes(runCtx, api.client(), settings, []string{"users"}, true)
	if runCtx.Err() == nil {
		t.Fatal("the poll was not interrupted while it was stored")
	}
	if outcome.success || outcome.succeeds(nil) || !outcome.interrupted {
		t.Fatalf("outcome of the interrupted poll: %+v", outcome)
	}
	if _, failing := engine.UnstoredResults(); failing || engine.PollApplyFailures() != 0 {
		t.Fatalf("the shutdown counted as %d apply failures", engine.PollApplyFailures())
	}
	if failed := collectorsWhere(t, db, "failure_count<>0"); len(failed) != 0 {
		t.Fatalf("the shutdown was stored as a failure of %v", failed)
	}
}

// TestStorageLimitReachedIsStoredAsAFailure uses the real size limit of the
// database instead of refused writes. At the limit an update of the collector
// state still fits, so the failure is also stored and survives a restart.
func TestStorageLimitReachedIsStoredAsAFailure(t *testing.T) {
	ctx := context.Background()
	api := newVirtualTailnet(t)
	st, settings, _ := monitorTestStoreWithDB(t)
	engine := api.engine(st)
	poll := func() bool {
		return engine.poll(ctx, api.client(), settings, []string{"devices", "users"}, true)
	}
	if !poll() {
		t.Fatal("baseline poll failed")
	}
	metrics, err := st.StorageMetrics(ctx)
	if err != nil {
		t.Fatal(err)
	}
	limits := store.DefaultStorageLimits()
	limits.DatabaseBytes = metrics.DatabaseUsedBytes
	if err := st.SetStorageLimits(limits); err != nil {
		t.Fatal(err)
	}
	api.set(func(a *virtualTailnet) { a.username = strings.Repeat("b", 100_000) })
	for range 3 {
		if poll() {
			t.Fatal("a poll beyond the storage limit succeeded")
		}
	}
	stored, err := st.Status(ctx)
	if err != nil || !stored.BaselineDegraded || collectorState(t, stored, "devices").FailureCount != 3 || collectorState(t, stored, "users").FailureCount != 3 {
		t.Fatalf("stored status at the limit: degraded=%v collectors=%+v err=%v", stored.BaselineDegraded, stored.Collectors, err)
	}
	if err := st.SetStorageLimits(store.DefaultStorageLimits()); err != nil {
		t.Fatal(err)
	}
	if !poll() {
		t.Fatal("poll failed after the limit was raised")
	}
	if status := engineStatus(t, st, engine); status.BaselineDegraded {
		t.Fatalf("status after the limit was raised: %s", status.BaselineReason)
	}
	page, err := st.ListHistory(ctx, store.HistoryFilter{Collector: "users"})
	if err != nil || len(page.Batches) != 1 {
		t.Fatalf("recorded changes=%d err=%v, want the change that did not fit", len(page.Batches), err)
	}
}

// TestStorageFaultStaysVisibleWhileTailscaleFails adds an outage of the API to
// a database that refuses every write. A poll without any answer has only its
// failures to store, so its batch is empty and succeeds. That must not count as
// recovery: nothing else reports either fault.
func TestStorageFaultStaysVisibleWhileTailscaleFails(t *testing.T) {
	ctx := context.Background()
	for _, test := range []struct {
		name        string
		answerFirst bool
	}{
		{"after a poll that was answered", true},
		{"from the start of the storage fault", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			api := newVirtualTailnet(t)
			st, settings, db := monitorTestStoreWithDB(t)
			engine := api.engine(st)
			poll := func() bool {
				return engine.poll(ctx, api.client(), settings, []string{"users", "webhooks"}, true)
			}
			setOutage := func(down bool) {
				api.set(func(a *virtualTailnet) { a.broken["tailnet/-/users"], a.broken["tailnet/-/webhooks"] = down, down })
			}
			if !poll() {
				t.Fatal("baseline poll failed")
			}
			accept := refuseWrites(t, db, "collector_state", "events", "outbox", "snapshots")
			var want uint64
			if test.answerFirst {
				if poll() {
					t.Fatal("a poll that was not stored succeeded")
				}
				want++
			}
			setOutage(true)
			for range 2 {
				if poll() {
					t.Fatal("a poll without an answer succeeded")
				}
				want++
			}
			unstored, failing := engine.UnstoredResults()
			if !failing || unstored.Reason != unstoredStorageFull || engine.PollApplyFailures() != want {
				t.Fatalf("unstored=%+v failing=%v failures=%d, want %d failures of a full database", unstored, failing, engine.PollApplyFailures(), want)
			}
			status := engineStatus(t, st, engine)
			if !status.BaselineDegraded || collectorState(t, status, "users").FailureCount != int(want) {
				t.Fatalf("status during both faults: degraded=%v users=%+v", status.BaselineDegraded, collectorState(t, status, "users"))
			}

			// With room again the outage is an ordinary collector failure.
			accept()
			poll()
			if unstored, failing := engine.UnstoredResults(); failing {
				t.Fatalf("a stored failure still counts as unstored: %+v", unstored)
			}
			if users := collectorState(t, engineStatus(t, st, engine), "users"); users.FailureCount != 1 || users.LastError == store.UnstoredResultsError {
				t.Fatalf("users during the outage alone: %+v", users)
			}
			setOutage(false)
			if !poll() || engineStatus(t, st, engine).BaselineDegraded {
				t.Fatal("still degraded after both faults")
			}
		})
	}
}

// TestRefusedFailureDoesNotHideStoredResults covers a poll in which one collector
// answered and another failed for the third time, while the notice that is due
// cannot be queued. That failure is not stored, but the results are, so the poll
// must not be reported or retried as one that was not.
func TestRefusedFailureDoesNotHideStoredResults(t *testing.T) {
	ctx := context.Background()
	api := newVirtualTailnet(t)
	st, settings, db := monitorTestStoreWithDB(t)
	engine := api.engine(st)
	poll := func() pollOutcome {
		return engine.pollWithOutcomes(ctx, api.client(), settings, []string{"users", "webhooks"}, true)
	}
	if !poll().success {
		t.Fatal("baseline poll failed")
	}
	api.set(func(a *virtualTailnet) { a.broken["tailnet/-/webhooks"] = true })
	poll()
	poll()
	refuseWrites(t, db, "outbox")
	if outcome := poll(); !outcome.succeeds([]string{"users"}) || outcome.succeeds([]string{"webhooks"}) {
		t.Fatalf("outcome of a poll with stored results: %+v", outcome)
	}
	if webhooks := collectorState(t, engineStatus(t, st, engine), "webhooks"); webhooks.FailureCount != 2 {
		t.Fatalf("webhooks=%+v, want the third failure refused with its notice", webhooks)
	}
	if unstored, failing := engine.UnstoredResults(); failing || engine.PollApplyFailures() != 0 {
		t.Fatalf("stored results count as unstored: %+v failures=%d", unstored, engine.PollApplyFailures())
	}
}

// TestPendingTriggerAddsNoPollsDuringStorageFault keeps a webhook trigger queued
// while the database refuses results but still accepts the state of the trigger
// and of the collectors. The trigger's retries and those of its collector run on
// separate schedules, and must not add up to more than one poll per retry
// interval. The trigger is completed after the fault.
func TestPendingTriggerAddsNoPollsDuringStorageFault(t *testing.T) {
	for _, test := range []struct {
		name       string
		collectors []string
	}{
		{"for one collector", []string{"users"}},
		// Here the devices are stored and polled apart from the refused users.
		{"for every collector", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				api := newVirtualTailnet(t)
				st, _, db := hourlyStore(t)
				engine := api.engine(st)
				runScheduler(t, engine)
				wait(10 * time.Minute)
				accept := refuseWrites(t, db, "events")
				api.set(func(a *virtualTailnet) { a.username = "bob" })
				hash := strings.Repeat("a", 64)
				trigger, created, err := st.RecordWebhookTrigger(t.Context(), hash, nil, test.collectors)
				if err != nil || !created {
					t.Fatalf("record trigger: created=%v err=%v", created, err)
				}
				engine.Trigger(ReconcileRequest{Collectors: test.collectors, TriggerID: trigger.ID})
				wait(20 * time.Minute)
				polls := api.seen("tailnet/-/users")[1:]
				if len(polls) < 30 {
					t.Fatalf("users were polled %d times in 20 minutes, want a retry every %s", len(polls), collectorRetryInterval)
				}
				for i := 1; i < len(polls); i++ {
					if gap := polls[i] - polls[i-1]; gap < collectorRetryInterval {
						t.Fatalf("polls at %v are %s apart, want at least %s", polls, gap, collectorRetryInterval)
					}
				}

				accept()
				wait(90 * time.Minute)
				if trigger, _, err = st.RecordWebhookTrigger(t.Context(), hash, nil, nil); err != nil || trigger.Status != "processed" {
					t.Fatalf("trigger after the fault: %+v err=%v", trigger, err)
				}
			})
		})
	}
}

// TestRejectedTriggerPollWaitsForTheRetryInterval keeps a webhook trigger from
// polling a collector whose results were refused before that collector's own
// retry. A trigger for collectors that the fault does not affect is still
// served, although both are claimed together.
func TestRejectedTriggerPollWaitsForTheRetryInterval(t *testing.T) {
	ctx := context.Background()
	api := newVirtualTailnet(t)
	st, settings, db := monitorTestStoreWithDB(t)
	engine := api.engine(st)
	if !engine.poll(ctx, api.client(), settings, []string{"devices", "users"}, true) {
		t.Fatal("baseline poll failed")
	}
	refuseWrites(t, db, "events")
	api.set(func(a *virtualTailnet) { a.username = "bob" })
	if engine.poll(ctx, api.client(), settings, []string{"users"}, true) {
		t.Fatal("a poll that was not stored succeeded")
	}
	all, devices := strings.Repeat("a", 64), strings.Repeat("b", 64)
	for hash, collectors := range map[string][]string{all: nil, devices: {"devices"}} {
		if _, created, err := st.RecordWebhookTrigger(ctx, hash, nil, collectors); err != nil || !created {
			t.Fatalf("record trigger: created=%v err=%v", created, err)
		}
	}
	polled := len(api.seen("tailnet/-/users"))
	if !engine.processDurableTriggers(ctx, api.client(), settings) {
		t.Fatal("the triggers were not claimed")
	}
	for hash, want := range map[string]string{all: "pending", devices: "processed"} {
		if trigger, _, err := st.RecordWebhookTrigger(ctx, hash, nil, nil); err != nil || trigger.Status != want {
			t.Fatalf("trigger for %v: %+v err=%v, want it %s", trigger.Collectors, trigger, err, want)
		}
	}
	if got := len(api.seen("tailnet/-/users")); got != polled {
		t.Fatal("users were polled again before their retry")
	}
}
