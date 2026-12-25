package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/crypt0rr/tailstate/internal/model"
	"github.com/crypt0rr/tailstate/internal/notify"
	"github.com/crypt0rr/tailstate/internal/secret"
)

// muteOutcome is what the live mute logic did to a recorded history.
type muteOutcome struct {
	muted, partly                 int
	mutedSeverity, partlySeverity model.Severity
}

// previewHistoryChanges is the number of changes previewHistory records.
const previewHistoryChanges = 19

// previewHistory is a fixed series of poll results with whole, partial, and
// tag-dependent matches: field changes of tagged and untagged devices, a
// re-tagged and a new device, a removal, posture and share changes, and other
// collectors.
func previewHistory() [][]model.Collected {
	device := func(id, version, os string, keyExpiryDisabled bool, tags ...any) model.Resource {
		return model.Resource{ID: id, Type: "device", Name: id + ".example", Data: map[string]any{"name": id + ".example", "clientVersion": version, "os": os, "keyExpiryDisabled": keyExpiryDisabled, "tags": tags}}
	}
	poll := func(magicDNS bool, policy string, devices, details []model.Resource) []model.Collected {
		return []model.Collected{
			{Collector: "devices", Resources: devices},
			{Collector: "device_details", Resources: details},
			{Collector: "dns", Resources: []model.Resource{{ID: "dns", Type: "dns", Name: "dns", Data: map[string]any{"magicDNS": magicDNS}}}},
			{Collector: "policy", Resources: []model.Resource{{ID: "policy", Type: "policy", Name: "policy", Data: map[string]any{"acls": []any{policy}}}}},
		}
	}
	return [][]model.Collected{
		poll(true, "a",
			[]model.Resource{device("runner", "1", "linux", false, "tag:ci"), device("server", "1", "linux", false, "tag:prod"), device("mixed", "1", "linux", false, "tag:ci"), device("laptop", "1", "macOS", false)},
			[]model.Resource{deviceDetails("runner", "silver"), deviceDetails("server", "silver")}),
		poll(false, "a",
			[]model.Resource{device("runner", "2", "linux", false, "tag:ci"), device("server", "2", "debian", false, "tag:prod"), device("mixed", "1", "linux", false, "tag:prod"), device("laptop", "2", "macOS", false)},
			[]model.Resource{deviceDetails("runner", "gold"), deviceDetails("server", "gold")}),
		poll(false, "b",
			[]model.Resource{device("runner", "3", "debian", false, "tag:ci"), device("server", "3", "debian", true, "tag:prod"), device("mixed", "2", "linux", false, "tag:prod"), device("joiner", "1", "linux", false, "tag:ci")},
			[]model.Resource{deviceDetails("runner", "bronze", "guest"), deviceDetails("server", "gold", "guest")}),
		poll(true, "b",
			[]model.Resource{device("runner", "3", "debian", false, "tag:ci"), device("server", "3", "debian", true, "tag:prod"), device("mixed", "2", "linux", false, "tag:prod"), device("joiner", "2", "linux", false, "tag:ci")},
			[]model.Resource{deviceDetails("runner", "gold", "guest"), deviceDetails("server", "silver", "guest")}),
	}
}

// replayHistory applies previewHistory to a new store that already has the
// given mute rules, and reports what those rules muted.
func replayHistory(t *testing.T, rules ...MuteRule) (*Store, muteOutcome) {
	t.Helper()
	ctx := context.Background()
	st := testStore(t)
	generation, err := st.SaveSettings(ctx, settings())
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range rules {
		if _, err := st.AddMuteRule(ctx, rule.Kind, rule.Value); err != nil {
			t.Fatal(err)
		}
	}
	var outcome muteOutcome
	for _, results := range previewHistory() {
		notified := map[string]int{}
		batch, err := st.ApplyBatchWithBatch(ctx, generation, results, func(input notify.DigestInput) notify.Message {
			for _, change := range input.Changes {
				notified[change.Collector+"/"+change.ResourceID] = len(change.Fields)
			}
			return notify.Context{}.Digest(input)
		})
		if err != nil {
			t.Fatal(err)
		}
		if batch.ID == 0 {
			continue
		}
		muted := mutedByResource(t, st, batch.ID)
		for _, change := range batch.Changes {
			id, severity := change.Collector+"/"+change.ResourceID, model.Classify(change)
			if muted[id] {
				outcome.muted++
				outcome.mutedSeverity = higherSeverity(outcome.mutedSeverity, severity)
			} else if fields, ok := notified[id]; !ok {
				t.Fatalf("%s was neither muted nor notified", id)
			} else if fields < len(change.Fields) {
				outcome.partly++
				outcome.partlySeverity = higherSeverity(outcome.partlySeverity, severity)
			}
		}
	}
	return st, outcome
}

// TestMutePreviewMatchesTheLiveMuteLogic replays one history with and without
// each rule: the preview over the unmuted History must report exactly what the
// rule does when it is in force while the same changes are recorded.
func TestMutePreviewMatchesTheLiveMuteLogic(t *testing.T) {
	ctx := context.Background()
	unmuted, _ := replayHistory(t)
	for _, test := range []struct {
		kind, value string
		want        muteOutcome
		approximate bool
	}{
		{MuteCollector, "dns", muteOutcome{muted: 2, mutedSeverity: model.SeverityMedium}, false},
		{MuteCollector, "policy", muteOutcome{muted: 1, mutedSeverity: model.SeverityHigh}, false},
		{MuteField, "devices.clientVersion", muteOutcome{muted: 4, partly: 3, mutedSeverity: model.SeverityLow, partlySeverity: model.SeverityHigh}, false},
		{MuteField, "device_details.postureAttributes", muteOutcome{muted: 4, partly: 1, mutedSeverity: model.SeverityMedium, partlySeverity: model.SeverityMedium}, false},
		{MuteField, "device_details.postureAttributes.custom:tier", muteOutcome{}, false},
		{MuteTag, "tag:ci", muteOutcome{muted: 6, partly: 1, mutedSeverity: model.SeverityHigh, partlySeverity: model.SeverityMedium}, true},
		{MuteTag, "tag:unused", muteOutcome{}, true},
		{MuteResource, "server.example", muteOutcome{muted: 2, mutedSeverity: model.SeverityHigh}, false},
		{MuteResource, "SERVER", muteOutcome{muted: 5, mutedSeverity: model.SeverityHigh}, false},
	} {
		t.Run(test.kind+" "+test.value, func(t *testing.T) {
			muted, live := replayHistory(t, MuteRule{Kind: test.kind, Value: test.value})
			if live != test.want {
				t.Fatalf("live outcome=%+v, want %+v", live, test.want)
			}
			preview, err := unmuted.PreviewMuteRule(ctx, test.kind, test.value, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			if got := (muteOutcome{preview.Muted, preview.PartlyMuted, preview.MutedSeverity, preview.PartlyMutedSeverity}); got != live {
				t.Fatalf("preview=%+v, live outcome=%+v", got, live)
			}
			if preview.Examined != previewHistoryChanges || preview.Approximate != test.approximate || preview.AlreadyMuted != 0 || preview.Unknown != 0 || preview.Incomplete {
				t.Fatalf("preview=%+v", preview)
			}
			// Where the rule was already in force, its whole matches are
			// reported as muted before.
			again, err := muted.PreviewMuteRule(ctx, test.kind, test.value, time.Minute)
			if err != nil || again.Muted != live.muted || again.AlreadyMuted != live.muted {
				t.Fatalf("preview over muted changes=%+v err=%v", again, err)
			}
		})
	}
	if _, err := unmuted.PreviewMuteRule(ctx, "owner", "alice", time.Minute); err == nil {
		t.Fatal("an invalid rule was previewed")
	}
}

// TestMutePreviewStopsAtItsBounds keeps the preview from delaying a save: it
// ends at its row limit or time budget with what it counted so far, says that
// it is incomplete, and never waits for the writer.
func TestMutePreviewStopsAtItsBounds(t *testing.T) {
	ctx := context.Background()
	st, _ := replayHistory(t)
	writer, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Rollback()
	for _, test := range []struct {
		name       string
		limit      int
		budget     time.Duration
		examined   int
		incomplete bool
	}{
		{"every change", previewHistoryChanges, time.Minute, previewHistoryChanges, false},
		{"row limit", 5, time.Minute, 5, true},
		{"time budget", previewHistoryChanges, 0, 0, true},
	} {
		preview, err := st.previewMuteRule(ctx, MuteTag, "tag:ci", test.limit, test.budget)
		if err != nil || preview.Examined != test.examined || preview.Incomplete != test.incomplete {
			t.Fatalf("%s: preview=%+v err=%v", test.name, preview, err)
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := st.PreviewMuteRule(canceled, MuteTag, "tag:ci", time.Minute); err == nil {
		t.Fatal("a canceled request returned a preview")
	}
}

// TestMutePreviewCountsUnknownTags covers changes whose tags History cannot
// show: a value stored as a truncation marker, and the posture of a device
// that has left the inventory. They are neither matches nor misses.
func TestMutePreviewCountsUnknownTags(t *testing.T) {
	ctx := context.Background()
	box, err := secret.NewBox(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	st, err := OpenWithLimits(filepath.Join(t.TempDir(), "tailstate.db"), box, StorageLimits{EventValueBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	generation, err := st.SaveSettings(ctx, settings())
	if err != nil {
		t.Fatal(err)
	}
	routes := make([]any, 0, 100)
	for range 100 {
		routes = append(routes, "192.0.2.0/24")
	}
	device := func(version string) model.Collected {
		return model.Collected{Collector: "devices", Resources: []model.Resource{{ID: "router", Type: "device", Name: "router", Data: map[string]any{"clientVersion": version, "tags": []any{"tag:ci"}, "advertisedRoutes": routes}}}}
	}
	details := func(tier string) model.Collected {
		return model.Collected{Collector: "device_details", Resources: []model.Resource{deviceDetails("gone", tier)}}
	}
	for _, results := range [][]model.Collected{{device("1"), details("silver")}, {device("2"), details("gold")}} {
		if _, err := st.ApplyBatchWithBatch(ctx, generation, results, notify.Context{}.Digest); err != nil {
			t.Fatal(err)
		}
	}
	preview, err := st.PreviewMuteRule(ctx, MuteTag, "tag:ci", time.Minute)
	if err != nil || preview.Examined != 2 || preview.Unknown != 2 || preview.Muted != 0 || preview.PartlyMuted != 0 {
		t.Fatalf("preview=%+v err=%v", preview, err)
	}
	if preview, err = st.PreviewMuteRule(ctx, MuteField, "devices.clientVersion", time.Minute); err != nil || preview.Muted != 1 || preview.Unknown != 0 {
		t.Fatalf("field rule preview=%+v err=%v", preview, err)
	}
}
