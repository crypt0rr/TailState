package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crypt0rr/tailstate/internal/diagnostics"
	"github.com/crypt0rr/tailstate/internal/monitor"
	"github.com/crypt0rr/tailstate/internal/store"
)

// TestUnstoredPollResultsAreVisibleToOperators lets a running engine poll a
// tailnet while the database refuses the results and the state of the
// collectors, so only the engine knows. The readiness probe, the metrics, the
// status page, the API, and the Settings diagnostics must all show it, without
// database error text, and return to normal after the next poll that is stored.
// The engine's polls are requested here, so the test does not wait for a timer.
func TestUnstoredPollResultsAreVisibleToOperators(t *testing.T) {
	var username atomic.Value
	username.Store("alice")
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth/token":
			_, _ = w.Write([]byte(`{"access_token":"access","expires_in":3600}`))
		case "/api/v2/tailnet/-/devices":
			_, _ = w.Write([]byte(`{"devices":[]}`))
		case "/api/v2/tailnet/-/users":
			_, _ = w.Write([]byte(`{"users":[{"id":"u1","loginName":"` + username.Load().(string) + `"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(api.Close)
	server, st, db, cookies := webServerWithDatabase(t)
	server.engine = monitor.New(st, api.URL+"/api/v2", api.URL+"/oauth/token", "test", &recordingSender{})
	configureMonitoring(t, st, "")
	_, token, err := st.CreateAPIToken(context.Background(), "monitoring", []string{store.ScopeStatusRead}, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	server.engine.Run(ctx)
	t.Cleanup(func() { cancel(); server.engine.Wait() })

	type readiness struct {
		Status         string `json:"status"`
		Degraded       bool   `json:"degraded"`
		BaselineReason string `json:"baseline_reason"`
		Collectors     []struct {
			Name   string `json:"name"`
			Reason string `json:"reason"`
		} `json:"collectors"`
	}
	ready := func() (int, readiness) {
		t.Helper()
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		var body readiness
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode readiness: %v", err)
		}
		return response.Code, body
	}
	// waitForStatus is generous: it only bounds how long a broken build hangs.
	waitForStatus := func(want string) {
		t.Helper()
		waitFor(t, time.Minute, func() bool { _, body := ready(); return body.Status == want })
	}
	degradedFinding := func() bool {
		return slices.ContainsFunc(server.diagnosticReport(ctx, nil).Findings, func(finding diagnostics.Finding) bool {
			return finding.Code == "baseline_degraded"
		})
	}
	waitForStatus("ready")
	if got := metricSample(t, scrapeMetrics(t, server).Body.String(), "tailstate_poll_apply_failures_total"); got != 0 {
		t.Fatalf("apply failures before the fault=%v", got)
	}
	const heading = "Poll results cannot be stored"
	if page := authGet(t, server, "/status", cookies).Body.String(); strings.Contains(page, heading) {
		t.Fatal("the status page reports a storage fault before there is one")
	}

	const databaseError = "snapshots: secret-value-7c1 was refused"
	for _, table := range []string{"snapshots", "collector_state"} {
		if _, err := db.Exec("CREATE TRIGGER refuse_" + table + " BEFORE UPDATE ON " + table + " BEGIN SELECT RAISE(ABORT, '" + databaseError + "'); END"); err != nil {
			t.Fatal(err)
		}
	}
	username.Store("bob")
	server.engine.Trigger(monitor.ReconcileRequest{Collectors: []string{"users"}})
	waitForStatus("degraded")

	code, body := ready()
	if code != http.StatusOK || !body.Degraded || !strings.Contains(body.BaselineReason, "poll results cannot be stored") {
		t.Fatalf("readiness during the fault: %d %+v", code, body)
	}
	for _, collector := range body.Collectors {
		if collector.Name == "users" && collector.Reason != "retrying" {
			t.Fatalf("users during the fault: %+v", collector)
		}
	}
	exposition := scrapeMetrics(t, server).Body.String()
	lintExposition(t, exposition)
	if got := metricSample(t, exposition, "tailstate_poll_apply_failures_total"); got < 1 {
		t.Fatalf("apply failures during the fault=%v, want at least 1", got)
	}
	if got := metricSample(t, exposition, "tailstate_baseline_degraded"); got != 1 {
		t.Fatalf("tailstate_baseline_degraded=%v during the fault", got)
	}
	response := authGet(t, server, "/status", cookies)
	page := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(page, heading) || !strings.Contains(page, store.UnstoredResultsError) {
		t.Fatalf("status page during the fault (%d) does not report it and the failing collector: %s", response.Code, page)
	}
	assertAccessiblePage(t, "status", page)
	apiStatus := apiGet(server, "/api/v1/status", token).Body.String()
	if !strings.Contains(apiStatus, `"degraded":true`) {
		t.Fatalf("API status during the fault: %s", apiStatus)
	}
	if !degradedFinding() {
		t.Fatal("the Settings diagnostics do not report the fault")
	}
	for name, text := range map[string]string{"status page": page, "metrics": exposition, "API": apiStatus, "readiness reason": body.BaselineReason} {
		if strings.Contains(text, "secret-value-7c1") || strings.Contains(text, "constraint failed") {
			t.Fatalf("%s shows the database error: %s", name, text)
		}
	}

	if _, err := db.Exec("DROP TRIGGER refuse_snapshots; DROP TRIGGER refuse_collector_state"); err != nil {
		t.Fatal(err)
	}
	server.engine.Trigger(monitor.ReconcileRequest{Collectors: []string{"users"}})
	waitForStatus("ready")
	exposition = scrapeMetrics(t, server).Body.String()
	if got := metricSample(t, exposition, "tailstate_baseline_degraded"); got != 0 {
		t.Fatalf("tailstate_baseline_degraded=%v after the fault", got)
	}
	if got := metricSample(t, exposition, "tailstate_poll_apply_failures_total"); got < 1 {
		t.Fatalf("the counter fell to %v after the fault", got)
	}
	if degradedFinding() {
		t.Fatal("the Settings diagnostics still report the fault after a stored poll")
	}
	if page := authGet(t, server, "/status", cookies).Body.String(); strings.Contains(page, heading) {
		t.Fatal("the status page still reports the fault after a stored poll")
	}
}
