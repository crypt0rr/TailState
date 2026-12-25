package monitor

import (
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// TestTriggeredPollIsRetriedWithoutWaitingForTheInterval is the documented
// promise that a partial or failed collector is retried after 30 seconds, also
// when a webhook or the administrator started the poll. The scheduled polls are
// an hour apart, so only the retry can explain an earlier request. It must hold
// however the request reaches the scheduler: while it is idle, while it runs
// another poll, or only through the stored event, as after a restart.
func TestTriggeredPollIsRetriedWithoutWaitingForTheInterval(t *testing.T) {
	for _, test := range []struct {
		name, path string
		durable    bool
		collectors []string
		// send hands the request to the scheduler and waits for its poll.
		send func(*virtualTailnet, *Engine, ReconcileRequest)
	}{
		{"partial result of a webhook poll", "device/d2/attributes", true, []string{"device_details"}, sendWhileIdle},
		{"webhook during another poll", "device/d2/attributes", true, []string{"device_details"}, sendDuringPoll},
		{"stored webhook event", "device/d2/attributes", true, []string{"device_details"}, sendNothing},
		{"failed manual poll", "tailnet/-/users", false, nil, sendWhileIdle},
		{"failed manual device poll", "tailnet/-/devices", false, nil, sendWhileIdle},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				api := newVirtualTailnet(t)
				st, _, _ := hourlyStore(t)
				engine := api.engine(st)
				runScheduler(t, engine)
				wait(10 * time.Minute)
				before := len(api.seen(test.path))

				api.set(func(a *virtualTailnet) { a.broken[test.path] = true })
				request := ReconcileRequest{Collectors: test.collectors}
				if test.durable {
					trigger, created, err := st.RecordWebhookTrigger(t.Context(), strings.Repeat("a", 64), nil, test.collectors)
					if err != nil || !created {
						t.Fatalf("record trigger: created=%v err=%v", created, err)
					}
					request.TriggerID = trigger.ID
				}
				test.send(api, engine, request)
				if got := len(api.seen(test.path)); got == before {
					t.Fatal("the trigger started no poll")
				}
				api.set(func(a *virtualTailnet) { a.broken[test.path] = false })
				before = len(api.seen(test.path))

				wait(collectorRetryInterval - time.Second)
				if got := len(api.seen(test.path)); got != before {
					t.Fatalf("%s was requested again before the retry interval", test.path)
				}
				wait(2 * time.Second)
				if got := len(api.seen(test.path)); got == before {
					t.Fatalf("%s was not requested again %s after the triggered poll", test.path, collectorRetryInterval)
				}
				if status, err := st.Status(t.Context()); err != nil || status.BaselineDegraded {
					t.Fatalf("status after the retry: degraded=%v (%s) err=%v", status.BaselineDegraded, status.BaselineReason, err)
				}
			})
		})
	}
}

func sendWhileIdle(_ *virtualTailnet, engine *Engine, request ReconcileRequest) {
	engine.Trigger(request)
	synctest.Wait()
}

// sendDuringPoll sends the request while a poll of another collector runs, so
// it waits in the queue until that poll ends.
func sendDuringPoll(api *virtualTailnet, engine *Engine, request ReconcileRequest) {
	api.set(func(a *virtualTailnet) {
		a.onServe = func(path string) {
			if path == "tailnet/-/webhooks" {
				engine.Trigger(request)
			}
		}
	})
	engine.Trigger(ReconcileRequest{Collectors: []string{"webhooks"}})
	synctest.Wait()
}

// sendNothing leaves only the stored event, which the scheduler looks for at
// this interval.
func sendNothing(*virtualTailnet, *Engine, ReconcileRequest) {
	wait(durableTriggerPollInterval)
}

// TestTriggersDoNotPostponeScheduledPolls sends a trigger for a failing
// collector every minute. The scheduled poll of the other inventory collectors
// must still run on the hour, and the retries of the failing collector must not
// add polls of the others.
func TestTriggersDoNotPostponeScheduledPolls(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := newVirtualTailnet(t)
		st, _, _ := hourlyStore(t)
		engine := api.engine(st)
		runScheduler(t, engine)
		api.set(func(a *virtualTailnet) { a.broken["tailnet/-/users"] = true })
		for range 65 {
			engine.Trigger(ReconcileRequest{Collectors: []string{"users"}})
			wait(time.Minute)
		}
		if got, want := api.seen("tailnet/-/webhooks"), []time.Duration{0, time.Hour}; !slices.Equal(got, want) {
			t.Fatalf("collector without triggers was polled at %v, want %v", got, want)
		}
	})
}

// TestPollTimerOnlyMovesForward covers the rule behind that guarantee.
func TestPollTimerOnlyMovesForward(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		timer := newPollTimer(time.Hour)
		defer timer.Stop()
		due := timer.due
		timer.advance(2 * time.Hour)
		if !timer.due.Equal(due) {
			t.Fatalf("a later deadline moved the timer from %s to %s", due, timer.due)
		}
		timer.advance(time.Minute)
		if want := time.Now().Add(time.Minute); !timer.due.Equal(want) {
			t.Fatalf("timer is due at %s, want %s", timer.due, want)
		}
		// Once the timer has fired, its tick waits for the scheduler and must
		// not be replaced by a new delay.
		time.Sleep(time.Minute + time.Second)
		timer.advance(time.Second)
		select {
		case <-timer.C:
		default:
			t.Fatal("advancing an elapsed timer dropped its tick")
		}
	})
}

// TestFailingCollectorIsNotPolledInATightLoop covers a collector that keeps
// failing while the database refuses the time of its next poll. The stored time
// stays in the past, so the scheduler must space the retries by itself.
func TestFailingCollectorIsNotPolledInATightLoop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := newVirtualTailnet(t)
		st, _, db := hourlyStore(t)
		engine := api.engine(st)
		runScheduler(t, engine)
		if _, err := db.Exec("CREATE TRIGGER refuse_next_poll BEFORE UPDATE OF next_poll ON collector_state BEGIN SELECT RAISE(ABORT, 'refused'); END"); err != nil {
			t.Fatal(err)
		}
		api.set(func(a *virtualTailnet) { a.broken["tailnet/-/users"] = true })
		wait(59 * time.Minute)
		engine.Trigger(ReconcileRequest{Collectors: []string{"users"}})
		wait(20 * time.Minute)
		polls := api.seen("tailnet/-/users")[1:]
		if len(polls) < 3 {
			t.Fatalf("failing collector was polled at %v, want retries", polls)
		}
		for i := 1; i < len(polls); i++ {
			if gap := polls[i] - polls[i-1]; gap < collectorRetryInterval {
				t.Fatalf("polls at %v are %s apart, want at least %s", polls, gap, collectorRetryInterval)
			}
		}
	})
}
