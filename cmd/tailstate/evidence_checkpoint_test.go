package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crypt0rr/tailstate/internal/diagnostics"
	"github.com/crypt0rr/tailstate/internal/model"
	"github.com/crypt0rr/tailstate/internal/notify"
	"github.com/crypt0rr/tailstate/internal/store"
)

// TestEvidenceAuditCheckpointFlagsFailTruncatedLedger anchors the ledger head
// with a checkpoint and audits with its sequence and head. The untouched ledger
// passes. After the tail is removed and its stored head rewritten, the same
// audit exits with the findings code, while the database-only audit still
// passes, which is why the checkpoint has to be kept outside the database.
func TestEvidenceAuditCheckpointFlagsFailTruncatedLedger(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	configureCommandEnvironment(t, dataDir)
	_, st, err := load()
	if err != nil {
		t.Fatal(err)
	}
	generation, err := st.SaveSettings(ctx, store.Settings{Tailnet: "-", OAuthClientID: "client", OAuthClientSecret: "secret", MattermostURL: "https://mattermost.example/hooks/x", DeviceInterval: time.Minute, InventoryInterval: 5 * time.Minute})
	if err != nil {
		st.Close()
		t.Fatal(err)
	}
	for index := 0; index < 4; index++ {
		name := fmt.Sprintf("server-%d", index)
		collected := []model.Collected{{Collector: "devices", Resources: []model.Resource{{ID: "device-1", Type: "device", Name: name, Data: map[string]any{"hostname": name}}}}}
		if _, err := st.ApplyBatchWithBatch(ctx, generation, collected, notify.TextDigest(name)); err != nil {
			st.Close()
			t.Fatal(err)
		}
	}
	destinationID, err := st.SaveDestination(ctx, store.NotificationDestination{Name: "Ops", ServiceURL: "mattermost://TailState@example.invalid/ops", Enabled: true})
	if err != nil {
		st.Close()
		t.Fatal(err)
	}
	if err := st.SetEvidenceCheckpointDestination(ctx, destinationID); err != nil {
		st.Close()
		t.Fatal(err)
	}
	if sent, err := st.EnqueueLedgerCheckpointIfDue(ctx, time.Now().UTC(), time.Hour, func(store.LedgerCheckpoint) notify.Message {
		return notify.Text("checkpoint")
	}); !sent || err != nil {
		st.Close()
		t.Fatalf("checkpoint sent=%t err=%v", sent, err)
	}
	status, err := st.EvidenceCheckpointStatus(ctx)
	if err != nil {
		st.Close()
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	sequence := strconv.FormatInt(status.LastSequence, 10)
	out, err := captureStdout(t, func() error {
		return evidenceAudit([]string{"-min-sequence", sequence, "-expect-head", status.LastHead})
	})
	if err != nil || !strings.Contains(out, "checkpoint_sequence="+sequence) || !strings.Contains(out, "checkpoint_head=matched") {
		t.Fatalf("untouched ledger audit out=%q err=%v", out, err)
	}
	db := commandDB(t, dataDir)
	if _, err := db.Exec("DELETE FROM evidence_ledger WHERE sequence>=?", status.LastSequence); err != nil {
		t.Fatal(err)
	}
	var tail string
	if err := db.QueryRow("SELECT entry_hash FROM evidence_ledger ORDER BY sequence DESC LIMIT 1").Scan(&tail); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE meta SET value=? WHERE key='evidence_ledger_head'", tail); err != nil {
		t.Fatal(err)
	}
	if err := evidenceAudit(nil); err != nil {
		t.Fatalf("database-only audit of the truncated ledger failed: %v", err)
	}
	if err := evidenceAudit([]string{"-min-sequence", sequence, "-expect-head", status.LastHead}); exitCode(err) != exitFindings {
		t.Fatalf("truncated ledger audit exit=%d err=%v, want %d", exitCode(err), err, exitFindings)
	}
	for _, args := range [][]string{
		{"-expect-head", status.LastHead},
		{"-min-sequence", "-1"},
		{"-min-sequence", sequence, "-expect-head", "not-a-head"},
	} {
		if err := evidenceAudit(args); exitCode(err) != exitUsage {
			t.Fatalf("evidence audit %v exit=%d err=%v, want usage error", args, exitCode(err), err)
		}
	}
}

// TestEvidenceCheckpointCommandChoosesAndClearsDestination checks that the
// checkpoint command chooses an enabled destination by ID, refuses disabled or
// unknown ones, reports its status, and turns checkpoints off again.
func TestEvidenceCheckpointCommandChoosesAndClearsDestination(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	configureCommandEnvironment(t, dataDir)
	_, st, err := load()
	if err != nil {
		t.Fatal(err)
	}
	enabledID, err := st.SaveDestination(ctx, store.NotificationDestination{Name: "Ops", ServiceURL: "mattermost://TailState@example.invalid/ops", Enabled: true})
	if err != nil {
		st.Close()
		t.Fatal(err)
	}
	disabledID, err := st.SaveDestination(ctx, store.NotificationDestination{Name: "Spare", ServiceURL: "mattermost://TailState@example.invalid/spare", Enabled: false})
	if err != nil {
		st.Close()
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	chosen := strconv.FormatInt(enabledID, 10)
	if err := evidenceCheckpoint([]string{"-destination-id", chosen}); err != nil {
		t.Fatalf("choose destination: %v", err)
	}
	out, err := captureStdout(t, func() error { return evidenceCheckpoint(nil) })
	if want := fmt.Sprintf("Ledger checkpoints: destination %s \"Ops\" (enabled)", chosen); err != nil || !strings.Contains(out, want) || !strings.Contains(out, "(receives checkpoints)") {
		t.Fatalf("status out=%q err=%v, want %q", out, err, want)
	}
	if err := evidenceCheckpoint([]string{"-destination-id", strconv.FormatInt(disabledID, 10)}); exitCode(err) != exitRuntime {
		t.Fatalf("disabled destination exit=%d err=%v", exitCode(err), err)
	}
	if err := evidenceCheckpoint([]string{"-destination-id", "999"}); exitCode(err) != exitRuntime {
		t.Fatalf("unknown destination exit=%d err=%v", exitCode(err), err)
	}
	for _, args := range [][]string{{"-clear", "-destination-id", chosen}, {"-destination-id", "-3"}} {
		if err := evidenceCheckpoint(args); exitCode(err) != exitUsage {
			t.Fatalf("evidence checkpoint %v exit=%d err=%v, want usage error", args, exitCode(err), err)
		}
	}
	if err := evidenceCheckpoint([]string{"-clear"}); err != nil {
		t.Fatalf("clear: %v", err)
	}
	out, err = captureStdout(t, func() error { return evidenceCheckpoint(nil) })
	if err != nil || !strings.Contains(out, "Ledger checkpoints: off") {
		t.Fatalf("cleared status out=%q err=%v", out, err)
	}
}

// TestEvidenceCheckpointStatusShowsDelivery checks that the status output says
// what happened to the last checkpoint, so a checkpoint that was only queued or
// has failed is not mistaken for one that arrived.
func TestEvidenceCheckpointStatusShowsDelivery(t *testing.T) {
	sent := time.Date(2026, 10, 23, 0, 0, 0, 0, time.UTC)
	for delivery, want := range map[store.EvidenceCheckpointState]string{
		store.EvidenceCheckpointPending:   "Last checkpoint delivery: pending",
		store.EvidenceCheckpointDelivered: "Last checkpoint delivery: delivered\n",
		store.EvidenceCheckpointFailed:    "Last checkpoint delivery: failed",
		store.EvidenceCheckpointUnknown:   "Last checkpoint delivery: unknown",
	} {
		var out bytes.Buffer
		printEvidenceCheckpointStatus(&out, store.EvidenceCheckpointStatus{DestinationID: 1, LastSequence: 3, LastHead: "abc", LastSentAt: sent, LastDelivery: delivery})
		if !strings.Contains(out.String(), "Last checkpoint: sequence 3, head abc, recorded 2026-10-23T00:00:00Z\n") || !strings.Contains(out.String(), want) {
			t.Fatalf("%s status=%q, want %q", delivery, out.String(), want)
		}
	}
	var out bytes.Buffer
	printEvidenceCheckpointStatus(&out, store.EvidenceCheckpointStatus{DestinationID: 1})
	if !strings.Contains(out.String(), "Last checkpoint: none\n") || strings.Contains(out.String(), "Last checkpoint delivery") {
		t.Fatalf("status without a checkpoint=%q", out.String())
	}
	// A failed checkpoint does not hide the older one that arrived.
	out.Reset()
	printEvidenceCheckpointStatus(&out, store.EvidenceCheckpointStatus{DestinationID: 1, LastSequence: 3, LastHead: "abc", LastSentAt: sent, LastDelivery: store.EvidenceCheckpointFailed, Health: store.EvidenceCheckpointHealth{State: store.EvidenceCheckpointFailed, DeliveredSequence: 2, DeliveredAt: sent}})
	if want := "Last delivered checkpoint: sequence 2, delivered 2026-10-23T00:00:00Z\n"; !strings.Contains(out.String(), want) {
		t.Fatalf("status=%q, want %q", out.String(), want)
	}
}

// TestEvidenceCheckpointCommandSetsRepeatAndLeavesAuditRecords checks the repeat
// option, and that the audit trail holds one record from the command line for
// each change of destination and none for the repeat, a status call, or a change
// that was refused.
func TestEvidenceCheckpointCommandSetsRepeatAndLeavesAuditRecords(t *testing.T) {
	dataDir := t.TempDir()
	configureCommandEnvironment(t, dataDir)
	_, st, err := load()
	if err != nil {
		t.Fatal(err)
	}
	destinationID, err := st.SaveDestination(context.Background(), store.NotificationDestination{Name: "Ops", ServiceURL: "mattermost://TailState@example.invalid/ops", Enabled: true})
	if err != nil {
		st.Close()
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	chosen := strconv.FormatInt(destinationID, 10)
	status := func(want ...string) {
		t.Helper()
		out, err := captureStdout(t, func() error { return evidenceCheckpoint(nil) })
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range want {
			if !strings.Contains(out, line) {
				t.Fatalf("status lacks %q:\n%s", line, out)
			}
		}
	}
	run := func(args ...string) {
		t.Helper()
		if err := evidenceCheckpoint(args); err != nil {
			t.Fatalf("evidence checkpoint %v: %v", args, err)
		}
	}
	status("Checkpoint state: off\n", "Repeat while the ledger is idle: off\n")
	run("-destination-id", chosen, "-repeat-days", "7")
	status("Checkpoint state: none_sent", "Repeat while the ledger is idle: after 7 day(s) without a new checkpoint\n")
	run("-repeat-days", "0")
	status("Repeat while the ledger is idle: off\n")
	for _, args := range [][]string{{"-repeat-days", "-1"}, {"-repeat-days", "366"}, {"-repeat-days", "7", "-clear"}} {
		if err := evidenceCheckpoint(args); exitCode(err) != exitUsage {
			t.Fatalf("evidence checkpoint %v exit=%d err=%v, want usage error", args, exitCode(err), err)
		}
	}
	if err := evidenceCheckpoint([]string{"-destination-id", "999"}); err == nil {
		t.Fatal("unknown destination was accepted")
	}
	run("-clear")

	rows, err := commandDB(t, dataDir).Query("SELECT event,outcome,session_ref,client_ip,target FROM admin_audit ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var records []string
	for rows.Next() {
		var event, outcome, actor, client, target string
		if err := rows.Scan(&event, &outcome, &actor, &client, &target); err != nil {
			t.Fatal(err)
		}
		records = append(records, strings.Join([]string{event, outcome, actor, client, target}, " "))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"checkpoint_destination_chosen success command-line  destination:" + chosen,
		"checkpoints_turned_off success command-line  destination:" + chosen,
	}
	if !slices.Equal(records, want) {
		t.Fatalf("audit records=%q, want %q", records, want)
	}
}

// TestDoctorReportsStoppedCheckpoints checks that doctor reports checkpoints
// that stopped, as text and as JSON, and exits with the findings code when the
// ledger no longer holds the last checkpointed entry.
func TestDoctorReportsStoppedCheckpoints(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	configureCommandEnvironment(t, dataDir)
	_, st, err := load()
	if err != nil {
		t.Fatal(err)
	}
	destinationID, err := st.SaveDestination(ctx, store.NotificationDestination{Name: "Ops", ServiceURL: "mattermost://TailState@example.invalid/ops", Enabled: true})
	if err == nil {
		err = st.SetEvidenceCheckpointDestination(ctx, destinationID)
	}
	if closeErr := st.Close(); err != nil || closeErr != nil {
		t.Fatal(err, closeErr)
	}
	report := func(code, severity string, exit int) {
		t.Helper()
		text, textErr := captureStdout(t, func() error { return doctor(nil) })
		output, jsonErr := captureStdout(t, func() error { return doctor([]string{"-json"}) })
		if exitCode(textErr) != exit || exitCode(jsonErr) != exit {
			t.Fatalf("doctor exits=%d and %d, want %d (%v)", exitCode(textErr), exitCode(jsonErr), exit, textErr)
		}
		var decoded diagnostics.Report
		if err := json.Unmarshal([]byte(output), &decoded); err != nil {
			t.Fatal(err)
		}
		var codes []string
		for _, finding := range decoded.Findings {
			if strings.HasPrefix(finding.Code, "evidence_checkpoint_") {
				codes = append(codes, finding.Code)
			}
		}
		if code == "" {
			if len(codes) != 0 || strings.Contains(text, "evidence_checkpoint_") {
				t.Fatalf("doctor reported %v for working checkpoints", codes)
			}
			return
		}
		if !slices.Equal(codes, []string{code}) || !strings.Contains(text, severity+" ["+code+"]") {
			t.Fatalf("doctor findings=%v text=%q, want %s %s", codes, text, severity, code)
		}
	}
	report("", "", exitOK)
	db := commandDB(t, dataDir)
	if _, err := db.Exec("UPDATE notification_destinations SET enabled=0 WHERE id=?", destinationID); err != nil {
		t.Fatal(err)
	}
	report("evidence_checkpoint_destination_unavailable", "WARNING", exitOK)
	// A record of a sent checkpoint whose ledger entry does not exist.
	if _, err := db.Exec(`INSERT INTO meta(key,value) VALUES('evidence_checkpoint_state','{"sequence":3,"head":"abc","sent_at":"2026-10-23T00:00:00Z"}')`); err != nil {
		t.Fatal(err)
	}
	report("evidence_checkpoint_integrity_error", "ERROR", exitFindings)
}
