package web

import (
	"context"
	"database/sql"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crypt0rr/tailstate/internal/model"
	"github.com/crypt0rr/tailstate/internal/notify"
	"github.com/crypt0rr/tailstate/internal/store"
)

// anchoredLedger records one ledger entry and sends its checkpoint to a chosen
// destination, whose ID it returns.
func anchoredLedger(t *testing.T, st *store.Store, now time.Time) int64 {
	t.Helper()
	ctx := context.Background()
	destination, err := st.SaveDestination(ctx, store.NotificationDestination{Name: "Anchor", ServiceURL: "mattermost://TailState@example.invalid/anchor", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	generation, err := st.SaveSettings(ctx, store.Settings{Tailnet: "-", OAuthClientID: "client", OAuthClientSecret: "secret", DeviceInterval: time.Minute, InventoryInterval: 5 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"server", "server-new"} {
		if _, err := st.ApplyBatchWithBatch(ctx, generation, []model.Collected{{Collector: "devices", Resources: []model.Resource{{ID: "device-1", Type: "device", Name: name, Data: map[string]any{"hostname": name}}}}}, notify.TextDigest("digest")); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SetEvidenceCheckpointDestination(ctx, destination); err != nil {
		t.Fatal(err)
	}
	sent, err := st.EnqueueLedgerCheckpointIfDue(ctx, now, time.Hour, func(store.LedgerCheckpoint) notify.Message { return notify.Text("checkpoint") })
	if err != nil || !sent {
		t.Fatalf("checkpoint sent=%t err=%v", sent, err)
	}
	return destination
}

func execAll(t *testing.T, db *sql.DB, statements ...string) {
	t.Helper()
	for _, statement := range statements {
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
}

// TestMetricsAndSettingsReportCheckpointState checks that /metrics reports one
// checkpoint state at a time, with the last delivery, and that the diagnostics
// on the Settings page agree. The shipped alert rules must select series that
// the exposition has.
func TestMetricsAndSettingsReportCheckpointState(t *testing.T) {
	server, st, db, cookies := webServerWithDatabase(t)
	rules, err := os.ReadFile("../../docs/prometheus/alerts.yml")
	if err != nil {
		t.Fatal(err)
	}
	const (
		stateFamily     = "tailstate_evidence_checkpoint_state"
		deliveredFamily = "tailstate_evidence_checkpoint_last_delivered_timestamp_seconds"
	)
	check := func(want store.EvidenceCheckpointState, deliveredAt time.Time, sequence int64, finding string) {
		t.Helper()
		body := scrapeMetrics(t, server).Body.String()
		lintExposition(t, body)
		for _, state := range store.EvidenceCheckpointStates {
			value := 0.0
			if state == want {
				value = 1
			}
			if got := metricSample(t, body, stateFamily+`{state="`+string(state)+`"}`); got != value {
				t.Fatalf("state %s=%v while checkpoints are %s", state, got, want)
			}
		}
		if got := metricSample(t, body, deliveredFamily); got != float64(unixSeconds(deliveredAt)) {
			t.Fatalf("last delivery while %s=%v, want %s", want, got, deliveredAt)
		}
		if got := metricSample(t, body, "tailstate_evidence_checkpoint_last_delivered_sequence"); got != float64(sequence) {
			t.Fatalf("last delivered sequence while %s=%v, want %d", want, got, sequence)
		}
		var found string
		for _, item := range server.diagnosticReport(context.Background(), nil).Findings {
			if strings.HasPrefix(item.Code, "evidence_checkpoint_") {
				found = item.Code
			}
		}
		if found != finding {
			t.Fatalf("diagnostic finding while %s=%q, want %q", want, found, finding)
		}
	}
	check(store.EvidenceCheckpointOff, time.Time{}, 0, "")
	sentAt := time.Now().Add(-time.Hour).Truncate(time.Second)
	destination := anchoredLedger(t, st, sentAt)
	check(store.EvidenceCheckpointPending, time.Time{}, 0, "")

	// The delivery worker's own calls complete the notification.
	items, err := st.ClaimDueOutbox(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range items {
		if err := st.DeliveredClaimed(context.Background(), item); err != nil {
			t.Fatal(err)
		}
	}
	health, err := st.EvidenceCheckpointHealth(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if health.DeliveredSequence != 1 || health.DeliveredAt.Before(sentAt) {
		t.Fatalf("health after delivery=%+v", health)
	}
	check(store.EvidenceCheckpointDelivered, health.DeliveredAt, 1, "")

	if err := st.SetDestinationEnabled(context.Background(), destination, false); err != nil {
		t.Fatal(err)
	}
	check(store.EvidenceCheckpointDestinationUnavailable, health.DeliveredAt, 1, "evidence_checkpoint_destination_unavailable")
	if page := authenticatedGet(t, server, "/settings", cookies); !strings.Contains(page.Body.String(), "chosen for evidence ledger checkpoints is disabled or removed") {
		t.Fatal("Settings does not show the checkpoint finding")
	}
	execAll(t, db, "DELETE FROM evidence_ledger")
	check(store.EvidenceCheckpointIntegrityError, health.DeliveredAt, 1, "evidence_checkpoint_integrity_error")

	for _, selector := range []string{stateFamily + `{state="destination_unavailable"} == 1`, stateFamily + `{state="integrity_error"} == 1`, "time() - " + deliveredFamily + " > "} {
		if !strings.Contains(string(rules), selector) {
			t.Fatalf("alerts.yml has no rule using %q", selector)
		}
	}
}

// TestStoppingTheCheckpointDestinationWarns checks that an administrator who
// disables or removes the destination that receives ledger checkpoints is told
// so on the Settings page, in the removal confirmation, and in the result, that
// the change still happens, and that other destinations carry no such warning.
func TestStoppingTheCheckpointDestinationWarns(t *testing.T) {
	server, st, _, cookies := webServerWithDatabase(t)
	ctx := context.Background()
	csrf := coverageCSRF(t, cookies)
	chosen := anchoredLedger(t, st, time.Now())
	other, err := st.SaveDestination(ctx, store.NotificationDestination{Name: "Other", ServiceURL: "mattermost://TailState@example.invalid/other", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	const (
		marker  = "Receives the evidence ledger checkpoints."
		confirm = "This destination receives the evidence ledger checkpoints."
		stopped = "This destination was chosen to receive the evidence ledger checkpoints. It is disabled"
		warning = "Warning: it was chosen to receive evidence ledger checkpoints"
	)
	post := func(path string, id int64, form url.Values) string {
		t.Helper()
		form.Set("_csrf", csrf)
		form.Set("id", strconv.FormatInt(id, 10))
		response := coveragePost(t, server, path, form, cookies)
		if response.Code != http.StatusSeeOther {
			t.Fatalf("%s returned %d", path, response.Code)
		}
		return followFlash(t, server, cookies, response)
	}
	page := authenticatedGet(t, server, "/settings", cookies).Body.String()
	if strings.Count(page, marker) != 1 || strings.Count(page, confirm) != 1 || strings.Contains(page, stopped) {
		t.Fatal("Settings does not mark exactly the checkpoint destination")
	}
	if page := post("/settings/destinations/disable", other, url.Values{}); !strings.Contains(page, "Notification destination disabled") || strings.Contains(page, warning) {
		t.Fatal("disabling another destination warned about checkpoints")
	}
	if page := post("/settings/destinations/disable", chosen, url.Values{}); !strings.Contains(page, "Notification destination disabled") || !strings.Contains(page, warning) || !strings.Contains(page, stopped) {
		t.Fatal("disabling the checkpoint destination did not warn")
	}
	if page := post("/settings/destinations/enable", chosen, url.Values{}); strings.Contains(page, warning) || strings.Contains(page, stopped) || !strings.Contains(page, marker) {
		t.Fatal("the warning remained after the checkpoint destination was enabled")
	}
	// An edit that turns the destination off has the same effect as Disable.
	if page := post("/settings/destinations", chosen, url.Values{"action": {"save"}, "name": {"Anchor"}, "enabled": {""}}); !strings.Contains(page, "Notification destination saved.") || !strings.Contains(page, warning) {
		t.Fatal("an edit that disables the checkpoint destination did not warn")
	}
	if page := post("/settings/destinations/delete", other, url.Values{"confirm": {"remove"}}); !strings.Contains(page, "Removed Other") || strings.Contains(page, warning) {
		t.Fatal("removing another destination warned about checkpoints")
	}
	if page := post("/settings/destinations/delete", chosen, url.Values{"confirm": {"remove"}}); !strings.Contains(page, "Removed Anchor") || !strings.Contains(page, warning+", so none are sent until you choose another destination") {
		t.Fatal("removing the checkpoint destination did not warn, or offered to enable it again")
	}
	if active, err := st.ListDestinations(ctx); err != nil || len(active) != 0 {
		t.Fatalf("destinations after removal=%d err=%v", len(active), err)
	}
}
