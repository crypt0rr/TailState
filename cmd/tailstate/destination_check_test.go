package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/crypt0rr/tailstate/internal/diagnostics"
	"github.com/crypt0rr/tailstate/internal/monitor"
	"github.com/crypt0rr/tailstate/internal/notify"
	"github.com/crypt0rr/tailstate/internal/store"
)

// storeRejectedDestination leaves an enabled destination named "Team alerts"
// whose stored URL an older release accepted and this one does not: a Teams
// workflow URL without its signature. Every secret part contains "hidden".
func storeRejectedDestination(t *testing.T, dataDir string) {
	t.Helper()
	ctx := context.Background()
	_, st, err := load()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.SaveDestination(ctx, store.NotificationDestination{Name: "Healthy hook", ServiceURL: "generic://hidden-healthy.example/path", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	id, err := st.SaveDestination(ctx, store.NotificationDestination{Name: "Team alerts", ServiceURL: "generic://hidden.example/path", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	box, err := storeBoxFromCommandKey(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := box.Seal(fmt.Sprintf("notification_destinations.service_url_enc:%d", id), "teams://?host=https%3A%2F%2Fhidden.logic.azure.com%2Fworkflows%2Fhidden%2Finvoke")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := commandDB(t, dataDir).ExecContext(ctx, "UPDATE notification_destinations SET service_url_enc=? WHERE id=?", sealed, id); err != nil {
		t.Fatal(err)
	}
}

// TestDoctorNamesDestinationsWithARejectedURL covers an upgrade to a stricter
// Shoutrrr release: both report formats name the destination and the fixed
// reason, and neither holds any part of a URL.
func TestDoctorNamesDestinationsWithARejectedURL(t *testing.T) {
	dataDir := t.TempDir()
	configureCommandEnvironment(t, dataDir)
	storeRejectedDestination(t, dataDir)

	text, err := captureStdout(t, func() error { return doctor(nil) })
	if err != nil {
		t.Fatalf("doctor returned %v", err)
	}
	if want := `WARNING [notification_destination_unusable] Notification destination "Team alerts" cannot deliver: ` + notify.DestinationURLRejected; !strings.Contains(text, want) {
		t.Fatalf("doctor text=%q, want %q", text, want)
	}
	encoded, err := captureStdout(t, func() error { return doctor([]string{"-json"}) })
	if err != nil {
		t.Fatalf("doctor -json returned %v", err)
	}
	var report diagnostics.Report
	if err := json.Unmarshal([]byte(encoded), &report); err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, finding := range report.Findings {
		if finding.Code == "notification_destination_unusable" {
			found = append(found, finding.Summary)
		}
	}
	if len(found) != 1 || !strings.Contains(found[0], `"Team alerts"`) || !strings.Contains(found[0], notify.DestinationURLRejected) {
		t.Fatalf("doctor -json findings=%q", found)
	}
	if strings.Contains(text+encoded, "hidden") {
		t.Fatalf("doctor leaked a destination URL: %s %s", text, encoded)
	}
}

// TestServeLogsDestinationsWithARejectedURL guards that one bad destination
// is named in the startup log and never stops the service.
func TestServeLogsDestinationsWithARejectedURL(t *testing.T) {
	dataDir := t.TempDir()
	configureCommandEnvironment(t, dataDir)
	storeRejectedDestination(t, dataDir)
	var logs bytes.Buffer
	originalLogger := slog.Default()
	t.Cleanup(func() { slog.SetDefault(originalLogger) })
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	originalStart := startEngine
	t.Cleanup(func() { startEngine = originalStart })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := false
	startEngine = func(context.Context, *monitor.Engine) {
		started = true
		cancel()
	}
	if err := serveContext(ctx); err != nil {
		t.Fatalf("serve returned %v", err)
	}
	if !started {
		t.Fatal("a rejected destination URL stopped the engine from starting")
	}
	output := logs.String()
	if strings.Count(output, "notification destination cannot deliver") != 1 || !strings.Contains(output, `destination="Team alerts"`) || !strings.Contains(output, notify.DestinationURLRejected) {
		t.Fatalf("startup log=%s", output)
	}
	if strings.Contains(output, "hidden") {
		t.Fatalf("startup log leaked a destination URL: %s", output)
	}
}
