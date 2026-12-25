package monitor

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crypt0rr/tailstate/internal/model"
	"github.com/crypt0rr/tailstate/internal/store"
	"github.com/crypt0rr/tailstate/internal/tailscale"
)

// setAllDestinations enables or disables every notification destination.
func setAllDestinations(t *testing.T, st *store.Store, enabled bool) {
	t.Helper()
	destinations, err := st.ListDestinations(context.Background())
	if err != nil || len(destinations) == 0 {
		t.Fatalf("destinations=%d err=%v", len(destinations), err)
	}
	for _, destination := range destinations {
		if err := st.SetDestinationEnabled(context.Background(), destination.ID, enabled); err != nil {
			t.Fatal(err)
		}
	}
}

// TestExpiryWarningWaitsForAnEnabledDestination is the operator guarantee that
// pausing every destination while the last warning window comes due does not
// consume the warning: it stays due, is delivered once when a destination is
// enabled again, and is not repeated afterwards.
func TestExpiryWarningWaitsForAnEnabledDestination(t *testing.T) {
	ctx := context.Background()
	st, settings := monitorTestStore(t)
	engine := New(st, "", "", "test")
	now := time.Now().UTC()
	applyExpiryInventory(t, st, settings.Generation, []model.Resource{expiryDevice("n1", "server.example.ts.net", now.Add(60*time.Hour), nil)}, nil)

	setAllDestinations(t, st, false)
	for check := 0; check < 2; check++ {
		report, err := engine.CheckExpiry(ctx, now.Add(time.Duration(check)*expiryRetryInterval))
		if !errors.Is(err, store.ErrNoEnabledDestination) || report != (ExpiryReport{}) {
			t.Fatalf("paused check %d report=%#v err=%v, want the warning left due", check+1, report, err)
		}
	}
	if raw, err := st.ExpiryWarningState(ctx); err != nil || raw != "" {
		t.Fatalf("paused check recorded the warning as sent: state=%q err=%v", raw, err)
	}

	setAllDestinations(t, st, true)
	resumed := now.Add(2 * expiryRetryInterval)
	if report, err := engine.CheckExpiry(ctx, resumed); err != nil || report.Warnings != 1 || report.Items != 1 {
		t.Fatalf("resumed check report=%#v err=%v, want the pending warning", report, err)
	}
	if payloads := pendingPayloads(t, st); len(payloads) != 1 || !strings.Contains(payloads[0], "within 3 days") || !strings.Contains(payloads[0], "**server**") {
		t.Fatalf("resumed payloads=%q, want one 3-day warning", payloads)
	}
	if report, err := engine.CheckExpiry(ctx, resumed.Add(expiryCheckInterval)); err != nil || report.Warnings != 0 {
		t.Fatalf("the delivered warning was repeated: report=%#v err=%v", report, err)
	}
}

// logCapture collects log output written by a running worker.
type logCapture struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logCapture) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logCapture) count(text string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Count(l.buf.String(), text)
}

// TestExpiryWorkerRetriesSoonWhileDestinationsArePaused checks the schedule
// behind that guarantee: the worker looks again after the short retry
// interval, not a day later, and never logs a waiting warning as enqueued.
func TestExpiryWorkerRetriesSoonWhileDestinationsArePaused(t *testing.T) {
	st, settings := monitorTestStore(t)
	engine := New(st, "", "", "test")
	applyExpiryInventory(t, st, settings.Generation, []model.Resource{expiryDevice("n1", "server", time.Now().Add(60*time.Hour), nil)}, nil)
	setAllDestinations(t, st, false)
	previousInitial, previousRetry, previousInterval := expiryInitialDelay, expiryRetryInterval, expiryCheckInterval
	expiryInitialDelay, expiryRetryInterval, expiryCheckInterval = time.Millisecond, 5*time.Millisecond, 24*time.Hour
	logs := &logCapture{}
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	t.Cleanup(func() {
		cancel()
		<-done
		slog.SetDefault(previousLogger)
		expiryInitialDelay, expiryRetryInterval, expiryCheckInterval = previousInitial, previousRetry, previousInterval
	})
	go func() {
		defer close(done)
		engine.expiryWorker(ctx)
	}()
	waitFor := func(text string, times int) {
		t.Helper()
		deadline := time.Now().Add(30 * time.Second)
		for logs.count(text) < times {
			if time.Now().After(deadline) {
				t.Fatalf("worker logged %q %d times, want %d", text, logs.count(text), times)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	waitFor("expiry warnings are waiting", 2)
	if raw, err := st.ExpiryWarningState(ctx); err != nil || raw != "" || logs.count("expiry warnings enqueued") != 0 {
		t.Fatalf("paused worker consumed or reported the warning: state=%q err=%v", raw, err)
	}
	// Without the short retry the next check would be a day away.
	setAllDestinations(t, st, true)
	waitFor("expiry warnings enqueued", 1)
	if payloads := pendingPayloads(t, st); len(payloads) != 1 {
		t.Fatalf("resumed payloads=%d, want 1", len(payloads))
	}
}

// TestUnhealthyNoticeWaitsForAnEnabledDestination covers collector failures
// during a pause of every destination. A collector that recovers within the
// pause sends nothing afterwards, because nobody received the "unhealthy"
// notice. One that still fails after the pause is reported by its next failed
// poll, once, and its recovery is then reported once.
func TestUnhealthyNoticeWaitsForAnEnabledDestination(t *testing.T) {
	ctx := context.Background()
	st, settings, db := monitorTestStoreWithDB(t)
	status := &atomic.Int32{}
	api := monitorTestAPI(t, status)
	defer api.Close()
	client := tailscale.New(api.URL+"/api/v2", api.URL+"/oauth/token", "test", tailscale.Credentials{Tailnet: "-", ClientID: "client", ClientSecret: "secret"})
	engine := New(st, api.URL+"/api/v2", api.URL+"/oauth/token", "test")
	poll := func(code, times int) {
		t.Helper()
		status.Store(int32(code))
		for range times {
			if ok := engine.poll(ctx, client, settings, []string{"users"}, true); ok != (code == http.StatusOK) {
				t.Fatalf("poll answered with HTTP %d reported success=%t", code, ok)
			}
		}
	}
	poll(http.StatusOK, 1)

	setAllDestinations(t, st, false)
	poll(http.StatusInternalServerError, 4)
	setAllDestinations(t, st, true)
	poll(http.StatusOK, 2)
	if queued := renderedOutbox(t, db); len(queued) != 0 {
		t.Fatalf("an unhealthy episode nobody was told about queued %q", queued)
	}

	setAllDestinations(t, st, false)
	poll(http.StatusInternalServerError, 4)
	if queued := renderedOutbox(t, db); len(queued) != 0 {
		t.Fatalf("paused destinations received %q", queued)
	}
	setAllDestinations(t, st, true)
	poll(http.StatusInternalServerError, 3)
	if queued := renderedOutbox(t, db); len(queued) != 1 || !strings.Contains(queued[0], "collector unhealthy") {
		t.Fatalf("still failing collector queued %q, want one unhealthy notice", queued)
	}
	poll(http.StatusOK, 2)
	if queued := renderedOutbox(t, db); len(queued) != 2 || !strings.Contains(queued[1], "collector recovered") {
		t.Fatalf("recovery queued %q, want one recovered notice", queued)
	}
}

// TestUnsupportedNoticeWaitsForAnEnabledDestination covers a baselined
// collector confirmed unsupported during a pause of every destination. Its
// changes stay undetected until it answers again, so the notice is still true
// after the pause and the next recheck reports it once.
func TestUnsupportedNoticeWaitsForAnEnabledDestination(t *testing.T) {
	ctx := context.Background()
	st, settings, db := monitorTestStoreWithDB(t)
	status := &atomic.Int32{}
	api := monitorTestAPI(t, status)
	defer api.Close()
	client := tailscale.New(api.URL+"/api/v2", api.URL+"/oauth/token", "test", tailscale.Credentials{Tailnet: "-", ClientID: "client", ClientSecret: "secret"})
	engine := New(st, api.URL+"/api/v2", api.URL+"/oauth/token", "test")
	poll := func(code, times int) {
		t.Helper()
		status.Store(int32(code))
		for range times {
			if !engine.poll(ctx, client, settings, []string{"users"}, true) {
				t.Fatalf("poll answered with HTTP %d failed", code)
			}
		}
	}
	poll(http.StatusOK, 1)

	setAllDestinations(t, st, false)
	poll(http.StatusForbidden, 3)
	setAllDestinations(t, st, true)
	poll(http.StatusOK, 1)
	if queued := renderedOutbox(t, db); len(queued) != 0 {
		t.Fatalf("an unsupported episode nobody was told about queued %q", queued)
	}

	setAllDestinations(t, st, false)
	poll(http.StatusForbidden, 3)
	setAllDestinations(t, st, true)
	poll(http.StatusForbidden, 2)
	if queued := renderedOutbox(t, db); len(queued) != 1 || !strings.Contains(queued[0], "`users`: unsupported (") {
		t.Fatalf("still unsupported collector queued %q, want one notice", queued)
	}
	poll(http.StatusOK, 2)
	if queued := renderedOutbox(t, db); len(queued) != 2 || !strings.Contains(queued[1], "collector recovered") {
		t.Fatalf("recovery queued %q, want one recovered notice", queued)
	}
}

// TestBatchHealthNoticesCommitWithTheirState is the guarantee behind the
// previous test for a notice that cannot be queued, for example because the
// database reached its limit: a collector confirmed unsupported, and its later
// recovery, count as reported only together with their queued notice. Nothing
// is lost, and no "recovered" notice follows an "unhealthy" one that was never
// queued.
func TestBatchHealthNoticesCommitWithTheirState(t *testing.T) {
	ctx := context.Background()
	st, settings, db := monitorTestStoreWithDB(t)
	status := &atomic.Int32{}
	api := monitorTestAPI(t, status)
	defer api.Close()
	client := tailscale.New(api.URL+"/api/v2", api.URL+"/oauth/token", "test", tailscale.Credentials{Tailnet: "-", ClientID: "client", ClientSecret: "secret"})
	engine := New(st, api.URL+"/api/v2", api.URL+"/oauth/token", "test")
	poll := func(code int, stored bool) {
		t.Helper()
		status.Store(int32(code))
		if ok := engine.poll(ctx, client, settings, []string{"users"}, true); ok != stored {
			t.Fatalf("poll answered with HTTP %d reported success=%t, want %t", code, ok, stored)
		}
	}
	refuse := func(refused bool) {
		t.Helper()
		statement := "DROP TRIGGER refuse_outbox"
		if refused {
			statement = "CREATE TRIGGER refuse_outbox BEFORE INSERT ON outbox BEGIN SELECT RAISE(ABORT, 'refused'); END"
		}
		if _, err := db.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	poll(http.StatusOK, true)
	poll(http.StatusForbidden, true)

	refuse(true)
	poll(http.StatusForbidden, false)
	refuse(false)
	poll(http.StatusForbidden, true)
	poll(http.StatusForbidden, true)
	if queued := renderedOutbox(t, db); len(queued) != 1 || !strings.Contains(queued[0], "`users`: unsupported (") {
		t.Fatalf("unsupported collector queued %q, want one notice", queued)
	}

	refuse(true)
	poll(http.StatusOK, false)
	refuse(false)
	poll(http.StatusOK, true)
	poll(http.StatusOK, true)
	if queued := renderedOutbox(t, db); len(queued) != 2 || !strings.Contains(queued[1], "collector recovered") {
		t.Fatalf("recovery queued %q, want one recovered notice", queued)
	}
}
