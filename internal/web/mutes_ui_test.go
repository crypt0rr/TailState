package web

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/crypt0rr/tailstate/internal/model"
	"github.com/crypt0rr/tailstate/internal/notify"
	"github.com/crypt0rr/tailstate/internal/store"
)

// TestMuteRulesAreManagedInSettingsWithCSRF guards E-009: mute rules are
// added and removed from Settings behind CSRF, validated, and muted changes
// are shown (flagged) in History.
func TestMuteRulesAreManagedInSettingsWithCSRF(t *testing.T) {
	server, st, token := testServer(t)
	cookies := claimCoverageAdmin(t, server, token)
	csrf := coverageCSRF(t, cookies)
	ctx := context.Background()

	add := url.Values{"action": {"add"}, "current_password": {testAdminPassword}, "kind": {"field"}, "value": {"devices.clientVersion"}}
	if forged := coveragePost(t, server, "/settings/mutes", add, cookies); forged.Code != http.StatusForbidden {
		t.Fatalf("mute rule without CSRF status=%d", forged.Code)
	}
	add.Set("_csrf", csrf)
	if saved := coveragePost(t, server, "/settings/mutes", add, cookies); saved.Code != http.StatusSeeOther {
		t.Fatalf("mute rule save status=%d body=%s", saved.Code, saved.Body.String())
	}
	if duplicate := followFlash(t, server, cookies, coveragePost(t, server, "/settings/mutes", add, cookies)); !strings.Contains(duplicate, "an identical rule already exists") {
		t.Fatalf("duplicate rule response: %s", duplicate)
	}
	for _, invalid := range []url.Values{
		{"_csrf": {csrf}, "action": {"add"}, "current_password": {testAdminPassword}, "kind": {"collector"}, "value": {"nonsense"}},
		{"_csrf": {csrf}, "action": {"add"}, "current_password": {testAdminPassword}, "kind": {"field"}, "value": {"nonsense.field"}},
		{"_csrf": {csrf}, "action": {"add"}, "current_password": {testAdminPassword}, "kind": {"tag"}, "value": {"ci"}},
	} {
		response := coveragePost(t, server, "/settings/mutes", invalid, cookies)
		if body := followFlash(t, server, cookies, response); response.Code != http.StatusSeeOther || !strings.Contains(body, "Mute rule was not saved") {
			t.Fatalf("invalid rule %v status=%d body=%s", invalid, response.Code, body)
		}
	}
	page := authenticatedGet(t, server, "/settings", cookies).Body.String()
	if !strings.Contains(page, "Noise controls") || !strings.Contains(page, "<code>devices.clientVersion</code>") {
		t.Fatalf("settings page does not list the mute rule: %s", page)
	}

	generation, err := st.SaveSettings(ctx, store.Settings{Tailnet: "-", OAuthClientID: "client", OAuthClientSecret: "secret", MattermostURL: "https://mattermost.example/hooks/token", DeviceInterval: time.Minute, InventoryInterval: 5 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []string{"1.0", "1.1"} {
		if _, err := st.ApplyBatchWithBatch(ctx, generation, []model.Collected{{Collector: "devices", Resources: []model.Resource{{ID: "device-1", Type: "device", Name: "server", Data: map[string]any{"clientVersion": version}}}}}, notify.Context{}.Digest); err != nil {
			t.Fatal(err)
		}
	}
	history := authenticatedGet(t, server, "/history", cookies).Body.String()
	if !strings.Contains(history, `class="muted-flag"`) {
		t.Fatalf("History does not flag the muted change: %s", history)
	}

	rules, err := st.ListMuteRules(ctx)
	if err != nil || len(rules) != 1 {
		t.Fatalf("rules=%+v err=%v", rules, err)
	}
	remove := url.Values{"_csrf": {csrf}, "action": {"delete"}, "id": {fmt.Sprint(rules[0].ID)}}
	removed := coveragePost(t, server, "/settings/mutes", remove, cookies)
	if body := followFlash(t, server, cookies, removed); removed.Code != http.StatusSeeOther || !strings.Contains(body, "Mute rule removed.") {
		t.Fatalf("remove status=%d body=%s", removed.Code, body)
	}
	missing := coveragePost(t, server, "/settings/mutes", remove, cookies)
	if body := followFlash(t, server, cookies, missing); missing.Code != http.StatusSeeOther || !strings.Contains(body, "Mute rule not found.") || !strings.Contains(body, `role="alert"`) {
		t.Fatalf("removing a missing rule status=%d body=%s", missing.Code, body)
	}
	if unknown := coveragePost(t, server, "/settings/mutes", url.Values{"_csrf": {csrf}, "action": {"rename"}}, cookies); unknown.Code != http.StatusBadRequest {
		t.Fatalf("unknown action status=%d", unknown.Code)
	}
}

// TestMuteRuleSaveReportsItsEffectOnHistory guards the feedback after adding a
// mute rule: how much of the recorded history it covers, that it matches
// nothing, or that this could not be determined. The rule is saved in every
// case, and its value is never repeated in the message.
func TestMuteRuleSaveReportsItsEffectOnHistory(t *testing.T) {
	server, st, db, cookies := webServerWithDatabase(t)
	if server.mutePreviewBudget <= 0 {
		t.Fatal("a new server gives the preview no time")
	}
	// A slow machine can need longer than the default for the first read.
	server.mutePreviewBudget = time.Minute
	ctx := context.Background()
	csrf := coverageCSRF(t, cookies)
	saved := 0
	add := func(kind, value string) string {
		t.Helper()
		page := followFlash(t, server, cookies, coveragePost(t, server, "/settings/mutes", url.Values{"_csrf": {csrf}, "action": {"add"}, "current_password": {testAdminPassword}, "kind": {kind}, "value": {value}}, cookies))
		saved++
		if rules, err := st.ListMuteRules(ctx); err != nil || len(rules) != saved {
			t.Fatalf("rules after adding %s %s=%+v err=%v", kind, value, rules, err)
		}
		_, message, _ := strings.Cut(page, `<div class="success" role="status">`)
		message, _, _ = strings.Cut(message, "</div>")
		return html.UnescapeString(message)
	}
	if got := add("collector", "keys"); got != "Mute rule added. History has no recorded changes yet to compare it with." {
		t.Fatalf("message without History=%q", got)
	}
	generation, err := st.SaveSettings(ctx, store.Settings{Tailnet: "-", OAuthClientID: "client", OAuthClientSecret: "secret", MattermostURL: "https://mattermost.example/hooks/token", DeviceInterval: time.Minute, InventoryInterval: 5 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []struct{ version, os string }{{"1.0", "linux"}, {"1.1", "linux"}, {"1.2", "debian"}} {
		if _, err := st.ApplyBatchWithBatch(ctx, generation, []model.Collected{{Collector: "devices", Resources: []model.Resource{{ID: "device-1", Type: "device", Name: "server", Data: map[string]any{"clientVersion": state.version, "os": state.os}}}}}, notify.Context{}.Digest); err != nil {
			t.Fatal(err)
		}
	}
	if got := add("field", "devices.clientVersion"); got != "Mute rule added. It would have muted 1 of the 2 changes in History (highest severity: low). In addition, 1 change would have been notified without some fields (highest severity: low)." {
		t.Fatalf("message for a matching rule=%q", got)
	}
	if got := add("field", "devices.clientVerison"); got != "Mute rule added. It matches none of the 2 changes in History. If you expected a match, check its value." {
		t.Fatalf("message for a rule without matches=%q", got)
	}
	if got := add("resource", "<b>nobody</b>"); strings.Contains(got, "nobody") {
		t.Fatalf("message repeats the rule's value: %q", got)
	}
	if _, err := db.ExecContext(ctx, "UPDATE events SET changes_json='{'"); err != nil {
		t.Fatal(err)
	}
	if got := add("collector", "devices"); got != "Mute rule added. Its effect on the changes in History could not be determined." {
		t.Fatalf("message after a failed preview=%q", got)
	}
}

func TestMutePreviewMessage(t *testing.T) {
	for _, test := range []struct {
		preview store.MutePreview
		want    string
	}{
		{store.MutePreview{Incomplete: true}, "History could not be read in time, so its effect on recorded changes is not known."},
		// The changes with unknown tags are among the examined ones.
		{store.MutePreview{Examined: 2, Unknown: 2}, "It matches none of the 2 changes in History. If you expected a match, check its value. The tags of 2 changes are not known."},
		{store.MutePreview{Examined: 4, PartlyMuted: 2, PartlyMutedSeverity: model.SeverityHigh}, "It would have fully muted none of the 4 changes in History, but 2 changes would have been notified without some fields (highest severity: high)."},
		{
			store.MutePreview{Examined: 1000, Muted: 1000, MutedSeverity: model.SeverityMedium, PartlyMuted: 1000, PartlyMutedSeverity: model.SeverityMedium, AlreadyMuted: 1000, Unknown: 1000, Approximate: true, Incomplete: true},
			"It would have muted 1000 of the newest 1000 changes in History (highest severity: medium). In addition, 1000 changes would have been notified without some fields (highest severity: medium). Of these, 1000 had already been muted. The tags of 1000 changes are not known. Approximate: device_details changes are matched by each device's current tags. Older changes were not checked.",
		},
	} {
		got := mutePreviewMessage(test.preview)
		if got != test.want {
			t.Fatalf("message for %+v\n got: %q\nwant: %q", test.preview, got, test.want)
		}
		if whole := "Mute rule added. " + got; len(whole) > flashMaxMessage {
			t.Fatalf("message of %d bytes does not fit the flash cookie: %q", len(whole), whole)
		}
	}
}
