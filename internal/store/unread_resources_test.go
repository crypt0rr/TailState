package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/crypt0rr/tailstate/internal/model"
	"github.com/crypt0rr/tailstate/internal/notify"
)

// detailPolls applies device_details polls fetched at chosen times, each with
// a value per returned device, and records the audit windows they search.
type detailPolls struct {
	t          *testing.T
	st         *Store
	generation int64
	lookup     *recordingLookup
}

func newDetailPolls(t *testing.T) *detailPolls {
	t.Helper()
	st := testStore(t)
	generation, err := st.SaveSettings(context.Background(), settings())
	if err != nil {
		t.Fatal(err)
	}
	return &detailPolls{t: t, st: st, generation: generation, lookup: &recordingLookup{status: AttributionComplete}}
}

func (p *detailPolls) poll(fetched time.Time, partial bool, devices map[string]string) ChangeBatchResult {
	p.t.Helper()
	result := model.Collected{Collector: "device_details", ObservedAt: fetched, Partial: partial}
	for id, value := range devices {
		result.Resources = append(result.Resources, model.Resource{ID: id, Type: "device_details", Name: id, Data: map[string]any{"postureAttributes": map[string]any{"custom:tier": value}}})
	}
	batch, err := p.st.ApplyBatchWithOptions(context.Background(), p.generation, []model.Collected{result}, notify.Context{}.Digest, BatchOptions{Attribute: p.lookup.lookup})
	if err != nil {
		p.t.Fatal(err)
	}
	return batch
}

func (p *detailPolls) lastWindow() AttributionWindow {
	p.t.Helper()
	if p.lookup.calls() == 0 {
		p.t.Fatal("no poll looked up the audit log")
	}
	return p.lookup.windows[p.lookup.calls()-1]
}

// unread returns the stored list of left-out devices, or nil when there is none.
func (p *detailPolls) unread() []string {
	p.t.Helper()
	var raw string
	err := p.st.db.QueryRow("SELECT value FROM meta WHERE key='partial_unread:device_details'").Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		p.t.Fatal(err)
	}
	var record unreadRecord
	if err := json.Unmarshal([]byte(raw), &record); err != nil {
		p.t.Fatal(err)
	}
	var ids []string
	for _, listed := range record.Since {
		ids = append(ids, listed...)
	}
	slices.Sort(ids)
	return ids
}

func postureEdit(login, device string, at time.Time) model.AuditEntry {
	return nodeEntry(login, device, "UPDATE", "ATTRIBUTES", at)
}

// TestChangeOnSkippedDeviceIsAttributed is the operator guarantee that partial
// polls do not hide who changed a device they could not read: the change is
// searched from the last poll that did read the device, however many partial
// polls came between, and whether a complete or a partial poll finally reads it.
func TestChangeOnSkippedDeviceIsAttributed(t *testing.T) {
	for _, partials := range []int{0, 1, 3} {
		for _, finalPartial := range []bool{false, true} {
			t.Run(fmt.Sprintf("partials=%d final_partial=%t", partials, finalPartial), func(t *testing.T) {
				polls := newDetailPolls(t)
				now := time.Now().UTC()
				full := now.Add(-30 * time.Minute)
				polls.poll(full, false, map[string]string{"d1": "a", "d2": "a", "d3": "a"})
				polls.lookup.entries = []model.AuditEntry{postureEdit("alice", "d2", now.Add(-12*time.Minute))}
				for skipped := range partials {
					polls.poll(now.Add(time.Duration(2*skipped-9)*time.Minute), true, map[string]string{"d1": "a", "d3": "a"})
					if got := polls.unread(); !slices.Equal(got, []string{"d2"}) {
						t.Fatalf("unread devices after partial poll %d=%v, want only d2", skipped+1, got)
					}
				}
				final := map[string]string{"d1": "a", "d2": "b"}
				if !finalPartial {
					final["d3"] = "a"
				}
				batch := polls.poll(now, finalPartial, final)
				if got := eventChangedBy(t, polls.st, batch.ID)["d2"]; got != "alice via admin console" {
					t.Fatalf("changed by=%q, want the edit made after the last read", got)
				}
				if start := polls.lastWindow().Start; !start.Equal(full.Add(-AttributionClockSkew)) {
					t.Fatalf("window start=%s, want the last read %s minus the skew", start, full)
				}
				want := []string(nil)
				if finalPartial {
					want = []string{"d3"}
				}
				if got := polls.unread(); !slices.Equal(got, want) {
					t.Fatalf("unread devices after the final poll=%v, want %v", got, want)
				}
			})
		}
	}
}

// TestDeviceReadByEveryPollIsNotCreditedWithAnOldEdit guards the other
// direction. One device is never read and keeps the audit window hours wide,
// while another is read by every poll and had an edit that was reported long
// ago. When an integration changes that second device, the change must stay
// "actor unknown" instead of naming whoever made the old edit, also when the
// same poll finds a change on the unread device.
func TestDeviceReadByEveryPollIsNotCreditedWithAnOldEdit(t *testing.T) {
	for _, withUnread := range []bool{false, true} {
		t.Run(fmt.Sprintf("with_unread_change=%t", withUnread), func(t *testing.T) {
			polls := newDetailPolls(t)
			now := time.Now().UTC()
			polls.poll(now.Add(-20*time.Hour), false, map[string]string{"read": "a", "unread": "a"})
			polls.lookup.entries = []model.AuditEntry{
				postureEdit("bob", "unread", now.Add(-15*time.Hour)),
				postureEdit("alice", "read", now.Add(-10*time.Hour)),
			}
			reported := polls.poll(now.Add(-9*time.Hour), true, map[string]string{"read": "b"})
			if got := eventChangedBy(t, polls.st, reported.ID)["read"]; got != "alice via admin console" {
				t.Fatalf("the edit itself was changed by=%q", got)
			}
			for _, ago := range []time.Duration{time.Hour, 5 * time.Minute} {
				polls.poll(now.Add(-ago), true, map[string]string{"read": "b"})
			}

			devices, wantStart := map[string]string{"read": "c"}, now.Add(-5*time.Minute)
			if withUnread {
				devices["unread"], wantStart = "c", now.Add(-20*time.Hour)
			}
			batch := polls.poll(now, true, devices)
			changedBy := eventChangedBy(t, polls.st, batch.ID)
			if got := changedBy["read"]; got != model.ActorUnknown {
				t.Fatalf("a later change was credited to an edit from before the last read: %q", got)
			}
			if got := changedBy["unread"]; withUnread && got != "bob via admin console" {
				t.Fatalf("change on the unread device changed by=%q", got)
			}
			if start := polls.lastWindow().Start; !start.Equal(wantStart.Add(-AttributionClockSkew)) {
				t.Fatalf("window start=%s, want %s minus the skew", start, wantStart)
			}
		})
	}
}

// TestAttributionBoundIsPerCollector checks the same rule across collectors in
// one poll: a collector that was last polled hours ago widens the lookup, but
// an edit from before the last devices poll still explains no device change.
func TestAttributionBoundIsPerCollector(t *testing.T) {
	ctx := context.Background()
	polls := newDetailPolls(t)
	now := time.Now().UTC()
	policy := func(hash string, fetched time.Time) model.Collected {
		return model.Collected{Collector: "policy", ObservedAt: fetched, Resources: []model.Resource{{ID: "policy", Type: "policy", Name: "policy", Data: map[string]any{"acls": hash}}}}
	}
	devices := func(tag string, fetched time.Time) model.Collected {
		return model.Collected{Collector: "devices", ObservedAt: fetched, Resources: []model.Resource{attributedDevice("d1", "n1", "db-01", tag)}}
	}
	polls.lookup.entries = []model.AuditEntry{
		{EventTime: now.Add(-4 * time.Hour), Origin: "ADMIN_CONSOLE", ActorType: "USER", ActorLogin: "bob", TargetType: "TAILNET", TargetID: "T1", Action: "UPDATE", Property: "ACL"},
		nodeEntry("alice", "n1", "UPDATE", "ACL_TAGS", now.Add(-3*time.Hour)),
	}
	var batch ChangeBatchResult
	for _, results := range [][]model.Collected{
		{policy("a", now.Add(-6*time.Hour)), devices("tag:a", now.Add(-5*time.Minute))},
		{policy("b", now), devices("tag:b", now)},
	} {
		var err error
		if batch, err = polls.st.ApplyBatchWithOptions(ctx, polls.generation, results, notify.Context{}.Digest, BatchOptions{Attribute: polls.lookup.lookup}); err != nil {
			t.Fatal(err)
		}
	}
	changedBy := eventChangedBy(t, polls.st, batch.ID)
	if changedBy["policy"] != "bob via admin console" || changedBy["d1"] != model.ActorUnknown {
		t.Fatalf("changed by=%v, want bob for the policy and an unknown actor for the device", changedBy)
	}
}

// TestRemovalDoesNotWidenTheBoundOfOtherChanges checks the rule within one
// collector: a confirmed removal is searched from one polling interval earlier,
// but an edit the previous poll already reported explains no later change on a
// device that poll did return.
func TestRemovalDoesNotWidenTheBoundOfOtherChanges(t *testing.T) {
	polls := newDetailPolls(t)
	now := time.Now().UTC()
	edited := now.Add(-15 * time.Minute)
	polls.lookup.entries = []model.AuditEntry{
		nodeEntry("alice", "n1", "UPDATE", "ACL_TAGS", edited),
		nodeEntry("bob", "n2", "DELETE", "", edited),
	}
	poll := func(fetched time.Time, resources ...model.Resource) map[string]string {
		t.Helper()
		results := []model.Collected{{Collector: "devices", ObservedAt: fetched, Resources: resources}}
		batch, err := polls.st.ApplyBatchWithOptions(context.Background(), polls.generation, results, notify.Context{}.Digest, BatchOptions{Attribute: polls.lookup.lookup, RemovalLookback: 10 * time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		if len(batch.Changes) == 0 {
			return nil
		}
		return eventChangedBy(t, polls.st, batch.ID)
	}
	poll(now.Add(-20*time.Minute), attributedDevice("d1", "n1", "db-01", "tag:a"), attributedDevice("d2", "n2", "web-01"))
	if got := poll(now.Add(-10*time.Minute), attributedDevice("d1", "n1", "db-01", "tag:b"))["d1"]; got != "alice via admin console" {
		t.Fatalf("the edit itself was changed by=%q", got)
	}
	changedBy := poll(now, attributedDevice("d1", "n1", "db-01", "tag:c"))
	if changedBy["d1"] != model.ActorUnknown || changedBy["d2"] != "bob via admin console" {
		t.Fatalf("changed by=%v, want an unknown actor for the later change and bob for the removal", changedBy)
	}
}

// TestUnknownLastReadKeepsTheNarrowWindow covers every way the last read of a
// device can be unknown. The change is then searched from the collector's last
// success, so an edit from before it is not credited.
func TestUnknownLastReadKeepsTheNarrowWindow(t *testing.T) {
	const key = "partial_unread:device_details"
	for name, damage := range map[string]func(*detailPolls, time.Time) error{
		// After an image rollback the older release reads devices and moves the
		// last success, but it does not update the list.
		"polled by an older release": func(p *detailPolls, last time.Time) error {
			_, err := p.st.db.Exec("UPDATE collector_state SET last_success=? WHERE collector='device_details'", formatTimestamp(last.Add(time.Second)))
			return err
		},
		"other generation": func(p *detailPolls, _ time.Time) error {
			_, err := p.st.db.Exec("UPDATE meta SET value=json_set(value,'$.generation',?) WHERE key=?", p.generation+1, key)
			return err
		},
		"unreadable list": func(p *detailPolls, _ time.Time) error {
			_, err := p.st.db.Exec("UPDATE meta SET value='{' WHERE key=?", key)
			return err
		},
		"unreadable time": func(p *detailPolls, last time.Time) error {
			raw, err := json.Marshal(unreadRecord{Generation: p.generation, LastSuccess: formatTimestamp(last), Since: map[string][]string{"yesterday": {"d2"}}})
			if err == nil {
				_, err = p.st.db.Exec("UPDATE meta SET value=? WHERE key=?", string(raw), key)
			}
			return err
		},
		"missing list": func(p *detailPolls, _ time.Time) error {
			_, err := p.st.db.Exec("DELETE FROM meta WHERE key=?", key)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			polls := newDetailPolls(t)
			now := time.Now().UTC()
			last := now.Add(-5 * time.Minute)
			polls.poll(now.Add(-30*time.Minute), false, map[string]string{"d1": "a", "d2": "a"})
			polls.lookup.entries = []model.AuditEntry{postureEdit("alice", "d2", now.Add(-12*time.Minute))}
			polls.poll(last, true, map[string]string{"d1": "a"})
			if err := damage(polls, last); err != nil {
				t.Fatal(err)
			}
			batch := polls.poll(now, false, map[string]string{"d1": "a", "d2": "b"})
			if got := eventChangedBy(t, polls.st, batch.ID)["d2"]; got != model.ActorUnknown {
				t.Fatalf("changed by=%q without a known last read", got)
			}
			if start := polls.lastWindow().Start; start.Before(last.Add(-AttributionClockSkew)) {
				t.Fatalf("window start=%s, want no earlier than the last success %s minus the skew", start, last)
			}
		})
	}
}

// TestUnreadDevicesStayWithinTheWindowCap checks that a device that partial
// polls have left out for days is still searched for at most 24 hours.
func TestUnreadDevicesStayWithinTheWindowCap(t *testing.T) {
	polls := newDetailPolls(t)
	now := time.Now().UTC()
	polls.poll(now.Add(-72*time.Hour), false, map[string]string{"d1": "a", "d2": "a"})
	polls.poll(now.Add(-5*time.Minute), true, map[string]string{"d1": "a"})
	polls.lookup.entries = []model.AuditEntry{postureEdit("alice", "d2", now.Add(-30*time.Hour))}
	batch := polls.poll(now, false, map[string]string{"d1": "a", "d2": "b"})
	if window := polls.lastWindow(); window.End.Sub(window.Start) != MaxAttributionWindow {
		t.Fatalf("window span=%s, want %s", window.End.Sub(window.Start), MaxAttributionWindow)
	}
	if got := eventChangedBy(t, polls.st, batch.ID)["d2"]; got != model.ActorUnknown {
		t.Fatalf("changed by=%q, want no entry from outside the window", got)
	}
}

// TestUnreadListFollowsTheSnapshots checks that the list is dropped with the
// settings generation it describes and that it stays bounded.
func TestUnreadListFollowsTheSnapshots(t *testing.T) {
	ctx := context.Background()
	polls := newDetailPolls(t)
	now := time.Now().UTC()
	polls.poll(now.Add(-time.Hour), false, map[string]string{"d1": "a", "d2": "a"})
	polls.poll(now, true, map[string]string{"d1": "a"})
	if got := polls.unread(); !slices.Equal(got, []string{"d2"}) {
		t.Fatalf("unread devices=%v, want d2", got)
	}
	same := settings()
	same.DeviceInterval = 2 * time.Minute
	if _, err := polls.st.SaveSettings(ctx, same); err != nil {
		t.Fatal(err)
	}
	if got := polls.unread(); len(got) != 1 {
		t.Fatalf("a settings change within the generation dropped the list: %v", got)
	}
	other := settings()
	other.Tailnet = "other.example.com"
	if _, err := polls.st.SaveSettings(ctx, other); err != nil {
		t.Fatal(err)
	}
	if got := polls.unread(); got != nil {
		t.Fatalf("the list %v outlived its settings generation", got)
	}

	// Every device of a collection at its item limit fits, and a longer list
	// keeps the devices that have waited longest.
	ids := make([]string, 10_000)
	for index := range ids {
		ids[index] = fmt.Sprintf("%017d", index)
	}
	since := map[string][]string{"2026-01-01T00:00:00Z": ids[:5_000], "2026-01-02T00:00:00Z": ids[5_000:]}
	if kept := boundUnread(since, maxUnreadBytes); len(kept["2026-01-01T00:00:00Z"])+len(kept["2026-01-02T00:00:00Z"]) != len(ids) {
		t.Fatal("a collection at its item limit does not fit")
	}
	kept := boundUnread(since, 60_000)
	raw, err := json.Marshal(kept)
	if err != nil || len(raw) > 60_000 || len(kept["2026-01-01T00:00:00Z"]) == 0 || len(kept["2026-01-02T00:00:00Z"]) != 0 {
		t.Fatalf("bounded list has %d bytes, %d old and %d new devices, err=%v", len(raw), len(kept["2026-01-01T00:00:00Z"]), len(kept["2026-01-02T00:00:00Z"]), err)
	}
}
