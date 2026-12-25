package monitor

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crypt0rr/tailstate/internal/store"
	"github.com/crypt0rr/tailstate/internal/tailscale"
)

// shutdownAPI is a healthy tailnet API on which the optional endpoints answer
// 404. While stop is set, a request for path calls it, which stands for a
// shutdown that arrives with that request in flight.
type shutdownAPI struct {
	*httptest.Server
	mu   sync.Mutex
	path string
	stop context.CancelFunc
}

func newShutdownAPI(t *testing.T) *shutdownAPI {
	t.Helper()
	api := &shutdownAPI{}
	api.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		api.mu.Lock()
		path, stop := api.path, api.stop
		api.mu.Unlock()
		if stop != nil && r.URL.Path == path {
			// Hold the request until the client gives up on it.
			stop()
			<-r.Context().Done()
			return
		}
		switch r.URL.Path {
		case "/oauth/token":
			_, _ = w.Write([]byte(`{"access_token":"access","expires_in":3600}`))
		case "/api/v2/tailnet/-/devices":
			_, _ = w.Write([]byte(`{"devices":[{"id":"device-1","hostname":"server"}]}`))
		case "/api/v2/tailnet/-/users":
			_, _ = w.Write([]byte(`{"users":[]}`))
		case "/api/v2/device/device-1/attributes", "/api/v2/device/device-1/device-invites":
			_, _ = w.Write([]byte(`{}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(api.Close)
	return api
}

// stopAt sets the request that stands for a shutdown. A nil stop makes the API
// answer every request again.
func (a *shutdownAPI) stopAt(path string, stop context.CancelFunc) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.path, a.stop = path, stop
}

func (a *shutdownAPI) client() *tailscale.Client {
	return tailscale.New(a.URL+"/api/v2", a.URL+"/oauth/token", "test", tailscale.Credentials{Tailnet: "-", ClientID: "client", ClientSecret: "secret"})
}

func (a *shutdownAPI) engine(st *store.Store) *Engine {
	return New(st, a.URL+"/api/v2", a.URL+"/oauth/token", "test", &scriptedSender{})
}

// collectorsWhere returns the names of the stored collectors matching a
// condition on collector_state.
func collectorsWhere(t *testing.T, db *sql.DB, condition string) []string {
	t.Helper()
	rows, err := db.Query("SELECT collector FROM collector_state WHERE " + condition + " ORDER BY collector")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return names
}

// TestInterruptedStartupPollsAreNotCollectorFailures restarts the service three
// times while its startup poll is fetching device details from a healthy API. A
// shutdown says nothing about the API, so no collector may be counted as
// failed, no unsupported collector may turn supported, and nothing may be sent.
func TestInterruptedStartupPollsAreNotCollectorFailures(t *testing.T) {
	for _, test := range []struct {
		name        string
		established bool
	}{
		{"before the first baseline", false},
		{"with an established baseline", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			st, settings, db := monitorTestStoreWithDB(t)
			api := newShutdownAPI(t)
			if test.established {
				if !api.engine(st).poll(ctx, api.client(), settings, allCollectors(), false) {
					t.Fatal("baseline poll failed")
				}
				// Only the collectors with a baseline are due at the next start. The
				// unsupported ones are inside their six-hour window.
				if err := st.SetNextPollErr(ctx, settings.Generation, collectorsWhere(t, db, "supported=1"), time.Now().Add(-time.Minute)); err != nil {
					t.Fatal(err)
				}
			}
			unsupported := collectorsWhere(t, db, "supported=0")
			if test.established && len(unsupported) == 0 {
				t.Fatal("the baseline poll left no unsupported collector to protect")
			}

			for start := 1; start <= 3; start++ {
				runCtx, stop := context.WithCancel(ctx)
				defer stop()
				api.stopAt("/api/v2/device/device-1/attributes", stop)
				done := make(chan struct{})
				go func() {
					api.engine(st).scheduler(runCtx)
					close(done)
				}()
				select {
				case <-done:
				case <-time.After(30 * time.Second):
					t.Fatalf("start %d did not poll device details and stop", start)
				}
			}

			if failed := collectorsWhere(t, db, "failure_count<>0 OR unhealthy_notified<>0 OR last_error LIKE '%cancel%'"); len(failed) != 0 {
				t.Fatalf("interrupted polls were stored as failures of %v", failed)
			}
			if got := collectorsWhere(t, db, "supported=0"); !slices.Equal(got, unsupported) {
				t.Fatalf("unsupported collectors=%v after the interrupted polls, want %v", got, unsupported)
			}
			if queued := renderedOutbox(t, db); len(queued) != 0 {
				t.Fatalf("interrupted polls queued %q", queued)
			}

			// The interrupted collectors are still due, so an ordinary start
			// completes the inventory and the status is healthy.
			api.stopAt("", nil)
			if !api.engine(st).poll(ctx, api.client(), settings, allCollectors(), false) {
				t.Fatal("poll after the interrupted starts failed")
			}
			if status, err := st.Status(ctx); err != nil || status.BaselineAt == nil || status.BaselineDegraded {
				t.Fatalf("status after a healthy start: baseline=%v degraded=%v (%s) err=%v", status.BaselineAt, status.BaselineDegraded, status.BaselineReason, err)
			}
		})
	}
}

// TestInterruptedPollLeavesClaimedTriggersPending interrupts the poll of two
// claimed webhook triggers, one for every collector and one for devices only.
// Nothing that poll collected is stored, so neither trigger may be marked
// processed: not when no collector has answered, and not when devices has.
func TestInterruptedPollLeavesClaimedTriggersPending(t *testing.T) {
	for _, test := range []struct{ name, path string }{
		{"during the first collector", "/api/v2/tailnet/-/devices"},
		{"after devices answered", "/api/v2/tailnet/-/users"},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			st, settings := monitorTestStore(t)
			api := newShutdownAPI(t)
			scopes := [][]string{nil, {"devices"}}
			hashes := make([]string, len(scopes))
			for i, scope := range scopes {
				hashes[i] = fmt.Sprintf("%064x", i+1)
				if _, created, err := st.RecordWebhookTrigger(ctx, hashes[i], nil, scope); err != nil || !created {
					t.Fatalf("record trigger for %v: created=%v err=%v", scope, created, err)
				}
			}
			runCtx, stop := context.WithCancel(ctx)
			defer stop()
			api.stopAt(test.path, stop)
			if !api.engine(st).processDurableTriggers(runCtx, api.client(), settings) {
				t.Fatal("the due triggers were not claimed")
			}
			if runCtx.Err() == nil {
				t.Fatal("the poll was not interrupted")
			}
			for i, scope := range scopes {
				trigger, _, err := st.RecordWebhookTrigger(ctx, hashes[i], nil, nil)
				if err != nil || trigger.Status != "pending" || trigger.Attempts != 1 {
					t.Fatalf("trigger for %v after the interrupted poll: %#v err=%v, want pending after one attempt", scope, trigger, err)
				}
			}
		})
	}
}

// TestPollAfterShutdownAsksNoCollector covers a shutdown that arrives between a
// trigger's claim and its poll: no collector is asked or recorded, and the
// empty result does not count as a reconciliation of any scope. An ordinary
// poll does not read the deadlines either, because a read that the shutdown
// cancels would be counted as a scheduler database error.
func TestPollAfterShutdownAsksNoCollector(t *testing.T) {
	st, settings, db := monitorTestStoreWithDB(t)
	api := newShutdownAPI(t)
	stopped, stop := context.WithCancel(context.Background())
	stop()
	engine := api.engine(st)
	for _, force := range []bool{true, false} {
		outcome := engine.pollWithOutcomes(stopped, api.client(), settings, allCollectors(), force)
		if outcome.success || outcome.succeeds(nil) || outcome.succeeds([]string{"devices"}) {
			t.Fatalf("a poll that asked no collector reports success (force=%v): %+v", force, outcome)
		}
	}
	if got := engine.CollectorDueErrors(); got != 0 {
		t.Fatalf("a poll after shutdown counted %d scheduler database errors, want none", got)
	}
	if stored := collectorsWhere(t, db, "1=1"); len(stored) != 0 {
		t.Fatalf("a poll after shutdown stored collector state for %v", stored)
	}
}

// TestCollectorTimeoutCountsAsFailure keeps a collector that exceeds its own
// poll deadline distinct from a shutdown: the poll carries on with the next
// collector, and the third timeout in a row is reported.
func TestCollectorTimeoutCountsAsFailure(t *testing.T) {
	ctx := context.Background()
	st, settings, db := monitorTestStoreWithDB(t)
	previous := collectorPollTimeout
	collectorPollTimeout = 20 * time.Millisecond
	t.Cleanup(func() { collectorPollTimeout = previous })
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth/token" {
			_, _ = w.Write([]byte(`{"access_token":"access","expires_in":3600}`))
			return
		}
		<-r.Context().Done()
	}))
	defer api.Close()
	engine := New(st, api.URL+"/api/v2", api.URL+"/oauth/token", "test")
	client := tailscale.New(api.URL+"/api/v2", api.URL+"/oauth/token", "test", tailscale.Credentials{Tailnet: "-", ClientID: "client", ClientSecret: "secret"})
	collectors := []string{"devices", "users"}
	for attempt := 1; attempt <= 3; attempt++ {
		if engine.poll(ctx, client, settings, collectors, true) {
			t.Fatalf("poll %d with unresponsive endpoints succeeded", attempt)
		}
	}
	if failed := collectorsWhere(t, db, "failure_count=3 AND unhealthy_notified=1"); !slices.Equal(failed, collectors) {
		t.Fatalf("collectors reported after three timeouts=%v, want %v", failed, collectors)
	}
	queued := renderedOutbox(t, db)
	if len(queued) != 1 || !strings.Contains(queued[0], "`devices`: timeout") || !strings.Contains(queued[0], "`users`: timeout") {
		t.Fatalf("three timeouts queued %q, want one notice naming both collectors", queued)
	}
}
